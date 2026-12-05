"use strict";

// Value-Provenance Graph (v3 M8). Which response produced the value a later
// request sent: "GET /api/articles -> $.articles[].slug flows into path
// segment 3 of GET /api/articles/{slug}". Joins per-run keyed fingerprints
// (never values) of
//   producers: response body leaves (shapes), Set-Cookie values, Location
//              query values, token response headers;
//   consumers: path segments, query values, anti-CSRF headers, request body
//              leaves (request shapes).
// within one pass, producer before consumer. Labels: CONFIRMED when the
// value carries >= 64 bits (a coincidence is implausible), INFERRED for a
// lower-entropy value whose names agree, otherwise dropped.
// Patterns: CSRF double-submit cookie, synchronizer token, OAuth state round
// trip, cursor pagination, session-cookie mints. Output: chains, a Mermaid
// flowchart, OpenAPI link hints and knowledge-graph edges. Pure.

const { sampleOf } = require("./api");
const { passRole, isLeakPass } = require("../model/evidence");
const { templatePath } = require("../model/ids");
const { mayPublishIdentifier } = require("../redact/publish");

const MAX_EDGES = 400;

// fps inside a shape: [{ path: "$.a[].b", fp }]
function shapeFps(shape, out, path, depth) {
  if (!shape || depth > 24 || out.length > 2000) return out;
  if (shape.fps) for (const fp of shape.fps) out.push({ path, fp });
  if (shape.t === "object") for (const [k, v] of Object.entries(shape.k || {})) shapeFps(v, out, path + "." + k, depth + 1);
  else if (shape.t === "array") shapeFps(shape.of, out, path + "[]", depth + 1);
  else if (shape.t === "map") shapeFps(shape.of, out, path + "{}", depth + 1);
  else if (shape.t === "union") for (const x of shape.of || []) shapeFps(x, out, path, depth + 1);
  return out;
}

const leaf = (p) => String(p).replace(/\[\]|\{\}/g, "").split(/[.:]/).filter(Boolean).pop() || "";
const words = (s) => String(s).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter((w) => w && !/^(x|id|ids|api|v\d|get|the)$/.test(w));
// Do the producer field and the consumer slot name the same thing?
function namesAgree(prodAt, consAt, consTemplate, prodTemplate) {
  // A list's "id" flowing into the path slot right after the same collection
  // name: GET /api/v1/stores -> $.items[].id -> /api/v1/stores/{id}.
  if (/^path:\d+$/.test(consAt) && consTemplate && prodTemplate && /(^|\.|\[\])(id|_id|uuid|slug|key)$/i.test(String(prodAt).replace(/\[\]$/, ""))) {
    const i = parseInt(consAt.split(":")[1], 10);
    const coll = String(consTemplate).split("/")[i - 1];
    const last = String(prodTemplate).split("/").filter(Boolean).pop();
    if (coll && last && coll === last && !/^\{/.test(coll)) return true;
  }
  const a = words(leaf(prodAt)), b = words(leaf(consAt).replace(/^\d+$/, ""));
  if (/^path:\d+$/.test(consAt) && consTemplate) {
    const i = parseInt(consAt.split(":")[1], 10);
    const segs = String(consTemplate).split("/");
    b.push(...words(segs[i - 1] || ""), ...words(segs[i] || ""));
  }
  const sing = (w) => w.replace(/ies$/, "y").replace(/s$/, "");
  const SYN = [/^(username|handle|login|user|profile|author|member)$/, /^(slug|permalink|path)$/, /^(cursor|next|after|token|continuation|page)$/, /^(uuid|key|ref|code)$/];
  const syn = (x, y) => SYN.some((re) => re.test(x) && re.test(y));
  return a.some((x) => b.some((y) => sing(x) === sing(y) || syn(sing(x), sing(y))));
}
// The producer is the list of the consumer's own collection: GET /x/items
// returned $.<list>[].<id>, and the value goes into the last path segment
// of GET /x/items/{id}.
function collectionParent(pr, op, c) {
  if (!/^path:/.test(c.at) || !/\[\]\.[^.]+$/.test(pr.at)) return false;
  const leaf = pr.at.split(".").pop();
  if (!/^(id|Id|ID|_id|uuid|slug|key|code|handle|username)$/.test(leaf)) return false;
  const ct = String(op.template || ""), pt = String(pr.op.template || "");
  return ct.startsWith(pt + "/") && ct.slice(pt.length + 1).split("/").length === 1 && String(pr.op.key).split(" ")[0] === "GET";
}
const safe = (s) => String(s).split(/[.:[\]{}]/).filter(Boolean).every((x) => mayPublishIdentifier(x) || /^\d+$/.test(x));

function run(view) {
  const bundle = view.bundle, facts = view.facts || {};
  const ops = (facts.api && facts.api.operations) || [];
  const opOf = (p, r) => {
    const s = sampleOf(p, r, bundle);
    if (s) { const o = require("../model/ids").findOperation(ops, s.method, s.host, s.path); if (o) return { key: o.method + " " + o.host + o.template, template: o.template, firstParty: !!o.firstParty }; }
    try { const u = new URL(r.url); return { key: (r.method || "GET") + " " + u.host + templatePath(u.pathname), template: templatePath(u.pathname), firstParty: null }; } catch (e) { return null; }
  };
  const edges = new Map(), echoes = new Map(), mints = new Map();
  let consumersSeen = 0, producersSeen = 0, joined = 0, dropped = 0;
  for (const p of bundle.passes || []) {
    if (isLeakPass(p, bundle)) continue;
    const reqs = (p.evidence.requests || []).slice().sort((a, b) => (a.startedAt || 0) - (b.startedAt || 0));
    const producers = new Map(); // fp -> [{ op, at, t }]
    const consumed = new Map();  // fp -> [{ op, at, t }]  (consumer-consumer echoes)
    for (const r of reqs) {
      const op = opOf(p, r);
      if (!op) continue;
      const t = r.startedAt || 0;
      // Consumers first (a request consumes before its own response produces).
      const cons = ((r.vp && r.vp.consumers) || []).slice();
      if (r.reqShape && r.reqShape.shape) for (const x of shapeFps(r.reqShape.shape, [], "$", 0)) cons.push({ at: "body:" + x.path.replace(/^\$\.?/, ""), fp: x.fp, bits: null });
      for (const c of cons) {
        consumersSeen++;
        // Every earlier response field that carried this value is a candidate
        // producer. With several distinct candidates the source is ambiguous:
        // only a unique structural best (the parent collection's list of this
        // item path, then a name match) may stay CONFIRMED; the others are
        // INFERRED alternatives.
        const cands = [];
        const seenCand = new Set();
        for (const pr of producers.get(c.fp) || []) {
          if (pr.op.key === op.key && pr.at === c.at) continue;
          const ck = pr.op.key + "|" + pr.at;
          if (seenCand.has(ck)) continue;
          seenCand.add(ck);
          const agree = namesAgree(pr.at, c.at, op.template, pr.op.template);
          cands.push({ pr, agree, rank: collectionParent(pr, op, c) ? 2 : agree ? 1 : 0 });
        }
        const top = cands.reduce((m, x) => Math.max(m, x.rank), 0);
        const best = cands.filter((x) => x.rank === top);
        for (const { pr, agree, rank } of cands) {
          const bits = c.bits != null ? c.bits : pr.bits;
          const ambiguous = cands.length > 1 && !(best.length === 1 && rank === top);
          const label = bits >= 64 && !ambiguous ? "CONFIRMED" : agree || bits >= 64 ? "INFERRED" : null;
          if (!label) { dropped++; continue; }
          joined++;
          const k = pr.op.key + "|" + pr.at + "|" + op.key + "|" + c.at;
          const e = edges.get(k) || { from: { op: pr.op.key, at: pr.at }, to: { op: op.key, at: c.at, template: op.template }, count: 0, label, passes: new Set(), ev: [] };
          e.count++; e.passes.add(p.label); if (label === "CONFIRMED") e.label = "CONFIRMED";
          if (cands.length > 1) e.candidates = Math.max(e.candidates || 0, cands.length);
          if (e.ev.length < 3) e.ev.push({ t: "req", pass: p.label, id: r.requestId });
          if (edges.size < MAX_EDGES || edges.has(k)) edges.set(k, e);
        }
        const prev = consumed.get(c.fp);
        if (prev && /^query:/.test(c.at)) for (const q of prev) if (q.op.key !== op.key && q.at === c.at) {
          const k = q.op.key + "|" + op.key + "|" + c.at;
          const e = echoes.get(k) || { first: q.op.key, then: op.key, at: c.at, count: 0, ev: [] };
          e.count++; if (e.ev.length < 2) e.ev.push({ t: "req", pass: p.label, id: r.requestId });
          echoes.set(k, e);
        }
        (consumed.get(c.fp) || consumed.set(c.fp, []).get(c.fp)).push({ op, at: c.at, t });
      }
      // Producers of this response.
      const prods = ((r.vp && r.vp.producers) || []).slice();
      if (r.respShape && r.respShape.shape) for (const x of shapeFps(r.respShape.shape, [], "$", 0)) prods.push({ at: x.path, fp: x.fp, bits: null });
      for (const pr of prods) {
        producersSeen++;
        (producers.get(pr.fp) || producers.set(pr.fp, []).get(pr.fp)).push({ op, at: pr.at, bits: pr.bits || 0, t });
        if (/^set-cookie:/.test(pr.at)) { const m = mints.get(pr.at) || { cookie: pr.at.slice(11), ops: new Set() }; m.ops.add(op.key); mints.set(pr.at, m); }
      }
    }
  }
  // Publishable edges only (field paths and names that pass the policy).
  const list = Array.from(edges.values()).filter((e) => safe(e.from.at) && safe(e.to.at)).map((e) => Object.assign(e, { passes: Array.from(e.passes) }));
  list.sort((a, b) => (a.label === b.label ? b.count - a.count : a.label === "CONFIRMED" ? -1 : 1));
  // Patterns.
  const patterns = [];
  for (const e of list) {
    if (/^set-cookie:.*(csrf|xsrf)/i.test(e.from.at) && /^header:.*(csrf|xsrf)/i.test(e.to.at)) patterns.push({ kind: "csrf-double-submit", label: e.label, detail: "cookie " + e.from.at.slice(11) + " is echoed in header " + e.to.at.slice(7) + " (" + e.to.op + ")", ev: e.ev });
    else if (!/^set-cookie:/.test(e.from.at) && /^header:.*(csrf|xsrf)/i.test(e.to.at)) patterns.push({ kind: "csrf-synchronizer-token", label: e.label, detail: "a token from " + e.from.op + " (" + e.from.at + ") is sent in header " + e.to.at.slice(7), ev: e.ev });
    else if (/cursor|next|after|continuation|page_?token/i.test(leaf(e.from.at)) && /^query:/.test(e.to.at)) patterns.push({ kind: "cursor-pagination", label: e.label, detail: e.from.op + " returns " + e.from.at + ", the next call sends it as ?" + e.to.at.slice(6), ev: e.ev });
  }
  for (const e of echoes.values()) if (/^query:(state|nonce)$/.test(e.at)) patterns.push({ kind: "oauth-state-round-trip", label: "CONFIRMED", detail: "the same " + e.at.slice(6) + " value goes out with " + e.first + " and comes back with " + e.then, ev: e.ev });
  const sessionMints = Array.from(mints.values()).filter((m) => /sess|sid|auth|token|jwt/i.test(m.cookie) && !/csrf|xsrf/i.test(m.cookie) && mayPublishIdentifier(m.cookie)).map((m) => ({ cookie: m.cookie, setBy: Array.from(m.ops).slice(0, 4) }));
  // Mermaid flowchart (operations as nodes; edge labels are the slots).
  const nid = new Map(); const id = (k) => { if (!nid.has(k)) nid.set(k, "n" + nid.size); return nid.get(k); };
  const esc = (s) => String(s).replace(/["\\]/g, "'").replace(/[{}]/g, (c) => (c === "{" ? "(" : ")")).slice(0, 80);
  const mm = ["flowchart LR"];
  for (const e of list.slice(0, 80)) { id(e.from.op); id(e.to.op); }
  for (const [k, v] of nid) mm.push("  " + v + "[\"" + esc(k) + "\"]");
  for (const e of list.slice(0, 80)) mm.push("  " + id(e.from.op) + " -- \"" + esc(e.from.at + " -> " + e.to.at) + "\" " + (e.label === "CONFIRMED" ? "-->" : "-.->") + " " + id(e.to.op));
  // OpenAPI link hints: body field -> path / query parameter.
  const links = list.filter((e) => /^\$/.test(e.from.at) && /^(path|query):/.test(e.to.at)).map((e) => ({ from: e.from.op, pointer: "#/" + e.from.at.replace(/^\$\.?/, "").replace(/\[\]/g, "/0").split(".").join("/"), to: e.to.op, slot: e.to.at, label: e.label }));
  const graph = { nodes: [], edges: list.slice(0, 300).map((e) => ({ type: "produces", from: { type: "Endpoint", key: e.from.op }, to: { type: "Endpoint", key: e.to.op }, attrs: { field: e.from.at, slot: e.to.at, count: e.count }, claims: [{ signal: "value-provenance", w: e.label === "CONFIRMED" ? 8 : 3, direct: e.label === "CONFIRMED", ev: e.ev, family: "provenance" }] })), attrs: [] };
  return { findings: [], facts: { provenance: { edges: list.slice(0, 200), patterns, sessionMints, links: links.slice(0, 100), mermaid: mm.join("\n"), stats: { consumers: consumersSeen, producers: producersSeen, joined, droppedLowEntropy: dropped, edges: list.length, truncated: edges.size >= MAX_EDGES }, graph } } };
}

module.exports = { run, shapeFps, namesAgree };
