"use strict";

// Backend Knowledge Graph builder (v3 M2.7). Reads the bundle and the facts
// of the other analyzers and writes everything known about the backend into
// one graph of claims (src/model/bkg.js), fused into CONFIRMED / INFERRED /
// UNKNOWN / CONTRADICTED the same way for every source. Decoders added in
// M3-M8 write their own claims into the same graph.
//
// Signal weights (until calibration, M11, replaces them):
//   8  direct observation (a request the page made, a response the server sent)
//   3  code reference / DOM heuristic / vendor rule with one signal class
//   1.5 page-reported (page-world globals, spoofable)

const { BKG } = require("../model/bkg");
const { endpointKey, templatePath } = require("../model/ids");
const { flattenShape } = require("../protocols/shapes");
const { passRole, isLeakPass } = require("../model/evidence");
const { parseUrl, makeFirstParty } = require("./derive");

const W = { direct: 8, code: 3, heuristic: 3, page: 1.5 };
const CAP = { endpoints: 1500, hosts: 300, schemas: 800, scripts: 300 };
const API_TYPES = /^(xhr|fetch|eventsource|websocket|document|other|ping|preflight)$/;

function loadCalibration() {
  try { const c = require("../shared/vendor-data").loadJson("calibration/decoder-bench-v1.json"); return (c && c.families) || {}; } catch (e) { return {}; }
}

// Generic claims from decoder analyzers: facts[src].graph =
//   { nodes: [{ type, key, attrs?, claims: [{ signal, w, direct?, against?, ev?, family? }] }],
//     edges: [{ type, from: { type, key }, to: { type, key }, attrs?, claims: [...] }],
//     attrs: [{ node: { type, key }, name, value, claim: { signal, w, ev? } }] }
function ingestClaims(g, src, part, by) {
  if (!part) return 0;
  let n = 0;
  for (const x of (part.nodes || []).slice(0, 5000)) {
    try { const id = g.node(x.type, x.key, x.attrs); for (const c of x.claims || []) { g.claim(id, Object.assign({ by: src }, c)); n++; } } catch (e) { /* unknown type: skipped and counted below */ }
  }
  for (const x of (part.edges || []).slice(0, 10000)) {
    try {
      const from = g.node(x.from.type, x.from.key), to = g.node(x.to.type, x.to.key);
      const id = g.edge(x.type, from, to, x.attrs);
      for (const c of x.claims || []) { g.claim(id, Object.assign({ by: src }, c)); n++; }
    } catch (e) { /* skipped */ }
  }
  for (const x of (part.attrs || []).slice(0, 5000)) {
    try { const id = g.node(x.node.type, x.node.key); g.attr(id, x.name, x.value, Object.assign({ by: src }, x.claim || {})); n++; } catch (e) { /* skipped */ }
  }
  return n;
}

function run(view, graphSources) {
  const bundle = view.bundle;
  const facts = view.facts || {};
  const g = new BKG();
  const target = parseUrl(bundle.scan.target);
  const fp = makeFirstParty(target ? target.hostname : "", (bundle.scan.config && bundle.scan.config.scope && bundle.scan.config.scope.extraFirstPartyHosts) || []);
  const by = "bkg@1";
  const passes = (bundle.passes || []).filter((p) => !isLeakPass(p, bundle));
  const counts = { endpoints: 0, hosts: 0, schemas: 0, dropped: 0 };

  // States (guest / each session) - the access matrix rows.
  const stateOf = new Map();
  for (const p of passes) {
    const role = passRole(p, bundle);
    const sid = g.node("State", role.state === "session" ? p.label.replace(/^(crawl-\d+-)/, "") : "guest", { kind: role.state });
    g.claim(sid, { signal: "pass-ran", w: W.direct, direct: true, ev: [{ t: "step", pass: p.label, id: "navigation" }], by });
    stateOf.set(p.label, sid);
  }

  for (const p of passes) {
    const stateId = stateOf.get(p.label);
    for (const r of p.evidence.requests || []) {
      const u = parseUrl(r.url); if (!u || !/^(https?|wss?):$/.test(u.protocol)) continue;
      const ref = { t: "req", pass: p.label, id: r.requestId };
      // Host
      const hostKey = u.host.toLowerCase();
      let hostId = "Host:" + hostKey;
      if (!g.get(hostId)) { if (counts.hosts >= CAP.hosts) { counts.dropped++; continue; } counts.hosts++; hostId = g.node("Host", hostKey, { firstParty: fp(u.hostname) }); }
      g.claim(hostId, { signal: "observed-request", w: W.direct, direct: true, ev: [ref], by });
      // Endpoint (API-like resource types only; static assets are scripts/images)
      const type = String(r.resourceType || "other");
      if (!API_TYPES.test(type)) continue;
      const key = endpointKey(r.method || "GET", r.url);
      let epId = "Endpoint:" + key;
      if (!g.get(epId)) { if (counts.endpoints >= CAP.endpoints) { counts.dropped++; continue; } counts.endpoints++; epId = g.node("Endpoint", key, { method: (r.method || "GET").toUpperCase(), host: hostKey, template: templatePath(u.pathname), firstParty: fp(u.hostname), kinds: [] }); }
      const ep = g.get(epId);
      if (!ep.attrs.kinds.includes(type)) ep.attrs.kinds.push(type);
      g.claim(epId, { signal: "observed-request", w: W.direct, direct: true, ev: [ref], by, family: "endpoint" });
      g.claim(g.edge("servedBy", epId, hostId), { signal: "observed-request", w: W.direct, direct: true, ev: [ref], by });
      // Access per state (seed of the authorization matrix; M8 refines it).
      if (stateId && r.status) {
        const allow = r.status >= 200 && r.status < 400;
        const deny = r.status === 401 || r.status === 403 || r.status === 402;
        if (allow || deny) g.claim(g.edge(allow ? "allows" : "denies", stateId, epId, { status: r.status }), { signal: "status-" + r.status, w: W.direct, direct: true, ev: [ref], by, family: "access" });
      }
      // Schemas (value-free shapes from the body worker)
      for (const [rel, sh] of [["returns", r.respShape], ["accepts", r.reqShape]]) {
        if (!sh || !sh.hash) continue;
        let schId = "Schema:" + sh.hash;
        if (!g.get(schId)) {
          if (counts.schemas >= CAP.schemas) { counts.dropped++; continue; }
          counts.schemas++;
          const fields = sh.shape ? flattenShape(sh.shape, { max: 400 }) : [];
          schId = g.node("Schema", sh.hash, { fields: fields.length, truncated: !!sh.truncated, sample: fields.slice(0, 60).map((f) => f.path + ":" + f.type + (f.format ? "(" + f.format + ")" : "") + (f.optional ? "?" : "")) });
        }
        g.claim(schId, { signal: "observed-body", w: W.direct, direct: true, ev: [ref], by, family: "schema" });
        g.claim(g.edge(rel, epId, schId, rel === "returns" ? { status: r.status } : undefined), { signal: "observed-body", w: W.direct, direct: true, ev: [ref], by, family: "schema" });
      }
      // Auth scheme carried by the request
      const az = r.reqHeaders && (r.reqHeaders.authorization || r.reqHeaders.Authorization);
      if (az) {
        const scheme = (/^(\S+)\s/.exec(String(az)) || [null, "(other)"])[1];
        const aid = g.node("AuthScheme", /^(Bearer|Basic|Token|Digest|DPoP|ApiKey)$/i.test(scheme) ? scheme : "(other)");
        g.claim(aid, { signal: "authorization-header", w: W.direct, direct: true, ev: [ref], by });
        g.claim(g.edge("authBy", epId, aid), { signal: "authorization-header", w: W.direct, direct: true, ev: [ref], by });
      }
    }
    // Real-time channels
    for (const c of p.evidence.channels || []) {
      const u = parseUrl(c.url); if (!u) continue;
      const cid = g.node("Channel", u.host + templatePath(u.pathname), { kind: c.kind || "websocket", sent: c.sent || 0, received: c.received || 0, keys: (c.keys || []).slice(0, 30) });
      g.claim(cid, { signal: "observed-channel", w: W.direct, direct: true, ev: [{ t: "step", pass: p.label, id: "network" }], by });
    }
    // Cookies (names and attributes only)
    for (const c of ((p.evidence.storage && p.evidence.storage.cookies) || []).slice(0, 200)) {
      const cid = g.node("Cookie", c.name + "@" + c.domain, { httpOnly: !!c.httpOnly, secure: !!c.secure, sameSite: c.sameSite || null });
      g.claim(cid, { signal: "cookie-jar", w: W.direct, direct: true, ev: [{ t: "cookie", pass: p.label, id: c.name }], by });
    }
    // Front-end technologies (DOM heuristics INFERRED; page-reported weaker)
    const dom = p.evidence.dom || {};
    for (const t of dom.frameworks || []) g.claim(g.node("Technology", t, { layer: "frontend" }), { signal: "dom-fingerprint", w: W.heuristic, ev: [{ t: "dom", pass: p.label, id: "frameworks" }], by });
    for (const t of dom.frameworksPageReported || []) g.claim(g.node("Technology", t, { layer: "frontend" }), { signal: "page-reported-global", w: W.page, ev: [{ t: "dom", pass: p.label, id: "pageGlobals" }], by });
  }

  // Endpoints referenced in first-party code but never called: INFERRED.
  const st = facts.static || {};
  for (const e of (st.endpoints || []).slice(0, 500)) {
    if (e.observed || e.thirdParty) continue;
    let url = e.url;
    if (!/^(https?:)?\/\//.test(url)) url = (target ? target.origin : "https://unknown.invalid") + (url.startsWith("/") ? "" : "/") + url;
    const key = endpointKey(e.method && e.method !== "?" ? e.method : "GET", url.replace(/\{EXPR\}/g, "{x}"));
    if (counts.endpoints >= CAP.endpoints) { counts.dropped++; continue; }
    const id = g.node("Endpoint", key, { method: e.method || "?", observed: false, codeTags: (e.tags || []).slice(0, 6) });
    g.claim(id, { signal: "code-reference", w: W.code, ev: [], by, family: "endpoint" });
  }
  for (const l of (st.libraries || []).slice(0, 200)) {
    const lid = g.node("Library", l.name + "@" + (l.version || "?"), { name: l.name, version: l.version || null, vulnerable: !!(l.vulns && l.vulns.length) });
    g.claim(lid, { signal: "library-signature", w: W.direct, direct: true, ev: [], by });
  }

  // Vendors from the paywall catalog (two signal classes = CONFIRMED there).
  const pw = facts.paywall || {};
  for (const v of pw.vendors || []) {
    const vid = g.node("Vendor", v.id || v.name, { name: v.name, category: v.kind || v.category || null });
    g.claim(vid, { signal: "vendor-catalog", w: /CONFIRMED/i.test(v.status) ? W.direct : W.heuristic, direct: /CONFIRMED/i.test(v.status), ev: [], by });
  }

  // Claims contributed by decoder analyzers (M3-M8).
  const sources = {};
  for (const src of graphSources || []) { const f = facts[src]; if (f && f.graph) sources[src] = ingestClaims(g, src, f.graph, by); }

  g.fuse(loadCalibration());
  const json = g.toJSON();
  json.stats.caps = { endpoints: CAP.endpoints, hosts: CAP.hosts, schemas: CAP.schemas, dropped: counts.dropped };
  json.stats.sources = sources;
  return { findings: [], facts: { bkg: json } };
}

module.exports = { run, W };
