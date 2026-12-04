"use strict";

// JS code intelligence (v3 M5), pure. Aggregates the AST stage records
// (requests[].jsintel, value-free, journaled as rs.jsintel) into
// facts.jsintel:
//   - the API surface decoded from client code: method + path template +
//     query / path parameter names + body keys + operationIds, each joined
//     with network observations: "called" (seen in this scan's traffic)
//     or "in code only" (never requested; the tool never requests it),
//   - the GraphQL schema mirror: operations (type, variables + types, root
//     fields), types and their selected fields, persisted-query counts,
//   - stage coverage: parsed / islands / partial / skipped (with reasons) /
//     NOT DETERMINED (vendored parser unavailable), time budget, caps,
//     and the tokenizer-path caps (per-family drops) of the same scripts,
//   - graph claims: Script nodes, Endpoint nodes (signal "code-reference",
//     w=3; observed endpoints fuse with the traffic node), Script -calls->
//     Endpoint / Operation edges, Operation nodes "graphql:<Name>".

const { templatePath, endpointKey } = require("../model/ids");
const { makeFirstParty, parseUrl } = require("./derive");
const { isLeakPass } = require("../model/evidence");
const { mayPublishIdentifier } = require("../redact/publish");

const CAP = { endpoints: 1500, ops: 3000, scripts: 300, types: 2000, graphNodes: 2500 };
const API_TYPES = /^(xhr|fetch|eventsource|websocket|other|ping|preflight)$/;
const W = { direct: 8, code: 3 };

const segs = (p) => String(p || "").split("?")[0].split("/").filter((s) => s !== "");
const isPh = (s) => /^\{[^}]{0,60}\}$/.test(s) || /^\[REDACTED/.test(s);

// Does code template `tpl` (segments, placeholders match one segment) match
// observed path `obs`? anchored: whole path; otherwise a suffix after at most
// three whole leading segments (code relative to an unknown base).
function segMatch(tplSegs, obsSegs, anchored) {
  if (!tplSegs.length) return false;
  const off = obsSegs.length - tplSegs.length;
  if (off < 0 || (anchored && off !== 0) || off > 3) return false;
  for (let i = 0; i < tplSegs.length; i++) {
    const a = tplSegs[i], b = obsSegs[off + i];
    if (isPh(a)) { if (!b) return false; continue; }
    if (a !== b) return false;
  }
  return true;
}

function run(view) {
  const bundle = view.bundle;
  const target = parseUrl(bundle.scan.target);
  const fp = makeFirstParty(target ? target.hostname : "", (bundle.scan.config && bundle.scan.config.scope && bundle.scan.config.scope.extraFirstPartyHosts) || []);
  const passes = (bundle.passes || []).filter((p) => !isLeakPass(p, bundle));
  const caps = Object.assign({}, bundle.scan.caps || {});

  // ---- scripts: one per body sha256 (memo records point at the first) ----
  const bySha = new Map();
  const scripts = [];
  const stage = { parser: null, counts: { parsed: 0, islands: 0, partial: 0, skipped: 0, failed: 0, notDetermined: 0, memo: 0 }, skipReasons: {}, ms: 0, scripts: 0, bytes: 0, notDeterminedReason: null };
  const tok = { dropped: {}, bodyTruncated: 0, runtimeChunkFns: 0, runtimeChunkFnsFailed: 0 };
  let workbox = null; // A9: service-worker precache / runtime caching (tokenizer path)
  for (const p of passes) {
    for (const r of p.evidence.requests || []) {
      if (r.static && r.static.stats) {
        for (const [k, n] of Object.entries(r.static.stats.dropped || {})) tok.dropped[k] = (tok.dropped[k] || 0) + n;
        if (r.static.stats.bodyTruncated) tok.bodyTruncated++;
      }
      if (r.static && r.static.manifest) { tok.runtimeChunkFns += r.static.manifest.runtimeFns || 0; tok.runtimeChunkFnsFailed += r.static.manifest.runtimeFnsFailed || 0; }
      const wb = r.static && r.static.manifest && r.static.manifest.workbox;
      if (wb) {
        workbox = workbox || { scripts: 0, precache: 0, routes: [], strategies: {}, refs: [] };
        workbox.scripts++; workbox.precache += wb.precache || 0;
        for (const x of wb.routes || []) if (workbox.routes.length < 30 && !workbox.routes.includes(x)) workbox.routes.push(x);
        for (const [k, n] of Object.entries(wb.strategies || {})) workbox.strategies[k] = (workbox.strategies[k] || 0) + n;
        if (workbox.refs.length < 5) workbox.refs.push({ t: "req", pass: p.label, id: r.requestId });
      }
      const j = r.jsintel;
      if (!j || typeof j !== "object") continue;
      const ref = { t: "req", pass: p.label, id: r.requestId };
      const status = j.status === "not-determined" ? "notDetermined" : j.status;
      if (j.status === "memo") { stage.counts.memo++; const s = j.sha256 && bySha.get(j.sha256); if (s) s.refs.push(ref); continue; }
      if (stage.counts[status] != null) stage.counts[status]++;
      if (j.status === "skipped" || j.status === "failed") { const k = String(j.reason || j.status).slice(0, 120); stage.skipReasons[k] = (stage.skipReasons[k] || 0) + 1; }
      if (j.status === "not-determined") stage.notDeterminedReason = String(j.reason || "").slice(0, 160);
      if (j.parser) stage.parser = j.parser;
      stage.ms += j.ms || 0;
      if (!/^(parsed|islands|partial)$/.test(j.status)) continue;
      if (j.sha256 && bySha.has(j.sha256)) { bySha.get(j.sha256).refs.push(ref); continue; }
      const u = parseUrl(r.url);
      const s = { url: r.url, firstParty: u ? fp(u.hostname) : false, sha256: j.sha256 || null, status: j.status, mode: j.mode || null, reason: j.reason || null, bytes: j.bytes || 0, ms: j.ms || 0, islands: j.islands || null, result: j, refs: [ref] };
      stage.scripts++; stage.bytes += s.bytes;
      if (j.sha256) bySha.set(j.sha256, s);
      scripts.push(s);
    }
  }

  // ---- observations (API-like requests of non-leak passes) -----------------
  const observed = [];
  const observedOps = new Set();
  for (const p of passes) for (const r of p.evidence.requests || []) {
    const u = parseUrl(r.url); if (!u || !/^(https?|wss?):$/.test(u.protocol)) continue;
    if (!API_TYPES.test(String(r.resourceType || "other"))) continue;
    observed.push({ method: String(r.method || "GET").toUpperCase(), host: u.host.toLowerCase(), segs: segs(u.pathname), url: r.url, ref: { t: "req", pass: p.label, id: r.requestId } });
    const on = u.searchParams.get("operationName");
    if (on && mayPublishIdentifier(on) && /^[_A-Za-z]\w{0,80}$/.test(on)) observedOps.add(on);
  }

  // ---- endpoints ---------------------------------------------------------
  const epMap = new Map();
  let epDropped = 0;
  for (const s of scripts) {
    for (const e of s.result.api || []) {
      const key = (e.method || "?") + " " + (e.host || "") + "|" + (e.base || "") + "|" + e.template;
      let x = epMap.get(key);
      if (!x) {
        if (epMap.size >= CAP.endpoints) { epDropped++; continue; }
        x = { method: e.method || null, methodVia: e.methodVia || null, host: e.host || null, scheme: e.scheme || null, base: e.base || null, template: e.template, kind: e.kind, query: [], pathParams: [], body: e.body || null, errors: [], op: e.op || null, via: e.via || null, mediaType: e.mediaType || null, sites: 0, scripts: [], observed: false, observedCount: 0, observedRefs: [], firstPartyCode: false };
        epMap.set(key, x);
      }
      x.sites += e.sites || 1;
      if (!x.scripts.includes(s)) x.scripts.push(s);
      if (s.firstParty) x.firstPartyCode = true;
      for (const k of e.query || []) if (!x.query.includes(k) && x.query.length < 40) x.query.push(k);
      for (const k of e.pathParams || []) if (!x.pathParams.includes(k) && x.pathParams.length < 20) x.pathParams.push(k);
      for (const k of e.errors || []) if (!x.errors.includes(k) && x.errors.length < 20) x.errors.push(k);
      if (!x.op && e.op) x.op = e.op;
      if (!x.body && e.body) x.body = e.body;
    }
  }
  const endpoints = Array.from(epMap.values());
  for (const e of endpoints) {
    const ts = segs(e.template);
    const anchored = e.kind === "url" ? true : e.kind === "path" && !e.base;
    for (const o of observed) {
      if (e.host && o.host !== e.host) continue;
      if (!e.host && target && e.kind === "path" && !e.base && o.host !== target.host.toLowerCase() && !fp(o.host.split(":")[0])) continue;
      if (o.method === "OPTIONS") continue;
      if (e.method && e.methodVia !== "default" && o.method !== e.method) continue; // a default GET may be an unresolved init
      if (!segMatch(ts, o.segs, anchored)) continue;
      e.observed = true; e.observedCount++;
      if (e.observedRefs.length < 5) e.observedRefs.push({ ref: o.ref, key: endpointKey(o.method, o.url) });
    }
  }

  // ---- GraphQL mirror ----------------------------------------------------
  const ops = new Map();
  const types = new Set();
  const typeFields = new Map();
  const opNames = new Set();
  let persisted = 0, opsDropped = 0;
  for (const s of scripts) {
    const r = s.result;
    for (const g of r.gql || []) {
      const k = g.type + " " + g.name;
      let x = ops.get(k);
      if (!x) {
        if (ops.size >= CAP.ops) { opsDropped++; continue; }
        x = { type: g.type, name: g.name, vars: [], root: [], spreads: [], on: g.on || null, sources: [], persisted: false, scripts: [], observed: false };
        ops.set(k, x);
      }
      for (const v of g.vars || []) if (!x.vars.some((y) => y.name === v.name) && x.vars.length < 60) x.vars.push(v);
      for (const f of g.root || []) if (!x.root.includes(f) && x.root.length < 40) x.root.push(f);
      for (const f of g.spreads || []) if (!x.spreads.includes(f) && x.spreads.length < 60) x.spreads.push(f);
      for (const f of g.sources || []) if (!x.sources.includes(f)) x.sources.push(f);
      if (g.persisted) x.persisted = true;
      if (!x.scripts.includes(s)) x.scripts.push(s);
    }
    for (const t of r.types || []) if (types.size < CAP.types) types.add(t);
    for (const [t, fs] of Object.entries(r.typeFields || {})) {
      if (!typeFields.has(t)) { if (typeFields.size >= CAP.types) continue; typeFields.set(t, []); }
      const a = typeFields.get(t);
      for (const f of fs) if (!a.includes(f) && a.length < 300) a.push(f);
    }
    for (const n of r.opNames || []) if (opNames.size < 500) opNames.add(n);
    persisted += r.persisted || 0;
  }
  for (const x of ops.values()) if (x.type !== "fragment" && observedOps.has(x.name)) x.observed = true;

  // ---- graph claims -------------------------------------------------------
  const nodes = [], edges = [];
  const scriptKey = (s) => { const u = parseUrl(s.url); return u ? u.host.toLowerCase() + templatePath(u.pathname) : String(s.url).slice(0, 200); };
  for (const s of scripts.slice(0, CAP.scripts)) nodes.push({ type: "Script", key: scriptKey(s), attrs: { sha256: s.sha256, bytes: s.bytes, ast: s.status }, claims: [{ signal: "script-body-parsed", w: W.direct, direct: true, ev: s.refs.slice(0, 3) }] });
  const origin = target ? target.origin : "https://unknown.invalid";
  let budget = CAP.graphNodes;
  for (const e of endpoints) {
    if (budget-- <= 0) break;
    const ev = e.scripts.slice(0, 3).map((s) => s.refs[0]);
    const keys = e.observed ? Array.from(new Set(e.observedRefs.map((o) => o.key))) : [codeKey(e, origin)];
    for (const key of keys.slice(0, 3)) {
      nodes.push({ type: "Endpoint", key, attrs: e.observed ? undefined : { method: e.method || "?", observed: false, template: e.template, codeVia: String(e.via || "").slice(0, 60), op: e.op || null }, claims: [{ signal: "code-reference", w: W.code, ev, family: "endpoint" }] });
      for (const s of e.scripts.slice(0, 3)) edges.push({ type: "calls", from: { type: "Script", key: scriptKey(s) }, to: { type: "Endpoint", key }, claims: [{ signal: "code-reference", w: W.code, ev: [s.refs[0]] }] });
    }
  }
  for (const x of ops.values()) {
    if (x.type === "fragment" || x.name === "(anonymous)") continue;
    if (budget-- <= 0) break;
    const key = "graphql:" + x.name;
    nodes.push({ type: "Operation", key, attrs: { kind: x.type, root: x.root.slice(0, 10), vars: x.vars.slice(0, 20).map((v) => v.name + ":" + v.type), persisted: x.persisted }, claims: [{ signal: "code-reference", w: W.code, ev: x.scripts.slice(0, 3).map((s) => s.refs[0]), family: "operation" }] });
    for (const s of x.scripts.slice(0, 2)) edges.push({ type: "calls", from: { type: "Script", key: scriptKey(s) }, to: { type: "Operation", key }, claims: [{ signal: "code-reference", w: W.code, ev: [s.refs[0]] }] });
  }

  // ---- facts --------------------------------------------------------------
  const pubScript = (s) => ({ url: s.url, firstParty: s.firstParty, sha256: s.sha256, status: s.status, mode: s.mode, reason: s.reason, bytes: s.bytes, ms: s.ms, islands: s.islands, api: (s.result.api || []).length, gql: (s.result.gql || []).length, stats: s.result.stats || null, deobfuscated: s.result.deobfuscated || null, loads: s.refs.length, ref: s.refs[0] });
  const pubEp = (e) => Object.assign({}, e, { scripts: e.scripts.length, scriptRefs: e.scripts.slice(0, 3).map((s) => s.refs[0]), observedRefs: e.observedRefs.map((o) => o.ref) });
  const opList = Array.from(ops.values()).map((x) => Object.assign({}, x, { scripts: x.scripts.length }));
  const ran = stage.counts.parsed + stage.counts.islands + stage.counts.partial;
  const notDetermined = stage.counts.notDetermined > 0 && !ran;
  const facts = {
    stage: Object.assign(stage, {
      status: notDetermined ? "NOT DETERMINED" : ran ? "ran" : (stage.counts.skipped || stage.counts.failed) ? "no script analysed" : "no script bodies",
      caps: { maxJsBodyBytes: caps.maxJsBodyBytes || null, astBudgetMs: caps.astBudgetMs || null },
    }),
    tokenizer: tok,
    workbox,
    scripts: scripts.slice(0, CAP.scripts).map(pubScript),
    scriptsDropped: Math.max(0, scripts.length - CAP.scripts),
    endpoints: endpoints.map(pubEp),
    endpointsDropped: epDropped,
    graphql: { ops: opList, opsDropped, types: Array.from(types), typeFields: Object.fromEntries(typeFields), persisted, opNames: Array.from(opNames), observedOps: Array.from(observedOps).slice(0, 200) },
    totals: {
      endpoints: endpoints.length, called: endpoints.filter((e) => e.observed).length, codeOnly: endpoints.filter((e) => !e.observed).length,
      withMethod: endpoints.filter((e) => e.method && e.methodVia !== "default").length, withOp: endpoints.filter((e) => e.op).length,
      withParams: endpoints.filter((e) => e.query.length || e.pathParams.length).length,
      gqlOps: opList.filter((x) => x.type !== "fragment").length, gqlFragments: opList.filter((x) => x.type === "fragment").length, gqlTypes: new Set(Array.from(types).concat(Array.from(typeFields.keys()))).size,
    },
    graph: { nodes, edges },
  };
  if (workbox && facts.stage.status === "no script bodies") facts.stage.status = "tokenizer only";
  return { findings: [], facts: { jsintel: facts } };
}

// Endpoint key for a code-only endpoint (same convention as the static
// tokenizer path in bkg.js: placeholders -> {x}, relative -> target origin).
function codeKey(e, origin) {
  const path = String(e.template || "/").replace(/\{[^}]{0,60}\}/g, "{x}");
  const url = e.host ? (e.scheme || "https") + "://" + e.host + (path.startsWith("/") ? "" : "/") + path : origin + (path.startsWith("/") ? "" : "/") + path;
  return endpointKey(e.method || "GET", url);
}

module.exports = { run, segMatch, codeKey };
