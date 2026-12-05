"use strict";

// Decoder Bench adapters (v3 M11): each bench fixture's ground truth was
// written in the format its milestone needed. An adapter recognises the
// format and returns { metrics, families } in one shape so the runner, the
// ratchet (thresholds.json) and the calibration pool treat every fixture
// alike. The scoring rules mirror the fixtures' own e2e tests. Pure.

const { judge } = require("./judge");
const S = require("./score");

const stripPort = (s) => String(s || "").replace(/:\d+(?=\/|$|#)/, "");
const f1 = (p, r) => (p + r ? (2 * p * r) / (p + r) : 0);
const fam = (families, name) => families[name] || (families[name] = { tp: 0, fp: 0 });

// GraphQL (M4): operations, field labels, rejected fields.
function graphql(bundle, T) {
  const families = {};
  const pr = (bundle.facts && bundle.facts.protocols) || {};
  const g = pr.graphql || { operations: [], types: [], rejected: [], sdl: "" };
  const ops = new Map((g.operations || []).map((o) => [o.name, o]));
  let found = 0, kindOk = 0, kindN = 0;
  for (const [name, t] of Object.entries(T.operations || {})) {
    const o = ops.get(name);
    if (o) found++;
    if (t.op) { kindN++; if (o && o.op === t.op) { kindOk++; fam(families, "protocol").tp++; } else if (o) fam(families, "protocol").fp++; }
  }
  const conf = new Map();
  for (const t of g.types || []) for (const f of t.fields || []) conf.set(t.name + "." + f.name, f.confidence);
  let labelOk = 0;
  const want = Object.entries(T.fields || {});
  for (const [k, c] of want) if (conf.get(k) === c) labelOk++;
  // The truth lists a subset of fields: only fields it covers are judged.
  for (const [k, c] of conf) if (c === "CONFIRMED" && (T.fields || {})[k] !== undefined) { if (T.fields[k] === "CONFIRMED") fam(families, "schema-field").tp++; else fam(families, "schema-field").fp++; }
  const rejectedTyped = (T.rejected || []).filter((r) => new RegExp("\\b" + r.split(".")[1] + ":").test(g.sdl || "")).length;
  return { metrics: { graphql: { opsRecall: Object.keys(T.operations || {}).length ? found / Object.keys(T.operations).length : 1, opKindAccuracy: kindN ? kindOk / kindN : 1, fieldLabelAccuracy: want.length ? labelOk / want.length : 1, rejectedTyped } }, families };
}

// Real-time (M4): sockets, framing protocol, message names.
function realtime(bundle, T) {
  const families = {};
  const pr = (bundle.facts && bundle.facts.protocols) || {};
  const sockets = (pr.realtime && pr.realtime.sockets) || [];
  let found = 0, protoOk = 0, msgWant = 0, msgGot = 0;
  for (const [path, t] of Object.entries(T.sockets || {})) {
    const s = sockets.find((x) => x.url && x.url.endsWith(path));
    if (!s) continue;
    found++;
    if (s.protocol === t.protocol) { protoOk++; fam(families, "protocol").tp++; } else fam(families, "protocol").fp++;
    for (const dir of ["sent", "received"]) for (const n of t[dir] || []) { msgWant++; if ((s.messages || []).some((m) => m.dir === dir && m.name === n)) msgGot++; }
  }
  const n = Object.keys(T.sockets || {}).length;
  // BaaS / RPC / Next.js / AI-stream protocol claims the fixture also lists.
  let other = 0, otherOk = 0;
  const judgeOne = (ok) => { other++; if (ok) { otherOk++; fam(families, "protocol").tp++; } else fam(families, "protocol").fp++; };
  const baas = pr.baas || {};
  if (T.postgrest) {
    const pg = baas.postgrest || { tables: [], rpc: [] };
    for (const tb of T.postgrest.tables || []) judgeOne((pg.tables || []).some((x) => x.table === tb));
    if (T.postgrest.rpc) judgeOne((pg.rpc || []).some((x) => x.fn === T.postgrest.rpc));
    const msgs = (pg.tables || []).find((x) => x.table === (T.postgrest.tables || [])[0]);
    for (const e of T.postgrest.embeds || []) judgeOne(!!msgs && (msgs.embeds || []).some((x) => x.name === e));
  }
  if (T.trpc) {
    const procs = new Map((baas.trpc || []).map((x) => [x.proc, x]));
    for (const [proc, type] of Object.entries(T.trpc)) judgeOne(!!procs.get(proc) && procs.get(proc).type === type);
    for (const p of procs.keys()) if (!(p in T.trpc)) judgeOne(false);
  }
  if (T.jsonrpc) {
    const ms = new Set((baas.jsonrpc || []).map((x) => x.method));
    for (const m of T.jsonrpc) judgeOne(ms.has(m));
    for (const m of ms) if (!T.jsonrpc.includes(m)) judgeOne(false);
  }
  let nextM = null;
  if (T.next) {
    const nx = pr.next || {};
    const comps = (nx.flight && nx.flight.components) || [];
    const routesSeen = Array.from(new Set([].concat(nx.routerRoutes || [], (nx.flight && nx.flight.routes) || [])));
    if (T.next.action) judgeOne((nx.actions || []).some((a) => a.id === T.next.action));
    if (T.next.route) judgeOne((nx.routerRoutes || []).includes(T.next.route));
    if (T.next.component) judgeOne(comps.some((c) => c.name === T.next.component));
    // List form (bench-next): every action / route / component, plus
    // precision over what was decoded.
    if (T.next.actions) {
      for (const id of T.next.actions) judgeOne((nx.actions || []).some((a) => a.id === id));
      for (const a of nx.actions || []) if (!T.next.actions.includes(a.id)) judgeOne(false);
    }
    if (T.next.routes) {
      for (const r of T.next.routes) judgeOne(routesSeen.includes(r));
      for (const r of routesSeen) if (!T.next.routes.includes(r)) judgeOne(false);
    }
    if (T.next.components) for (const c of T.next.components) judgeOne(comps.some((x) => x.name === c.name && (x.routes || []).includes(c.route)));
    if (T.next.actions || T.next.routes || T.next.components) nextM = { actions: (nx.actions || []).length, routes: routesSeen.length, components: comps.length };
  }
  if (T.ai) { const ai = (pr.ai || []).find((a) => stripPort(a.endpoint) === T.ai.endpoint); judgeOne(!!ai && (ai.providers || []).includes(T.ai.provider)); for (const tool of T.ai.tools || []) judgeOne(!!ai && (ai.tools || []).some((x) => x.name === tool)); }
  return { metrics: { realtime: Object.assign({ socketRecall: n ? found / n : 1, protocolAccuracy: found ? protoOk / found : n ? 0 : 1, messageRecall: msgWant ? msgGot / msgWant : 1, otherProtocolAccuracy: other ? otherOk / other : 1 }, nextM ? { next: nextM } : {}) }, families };
}

// Data model and ID forensics (M6).
function datamodel(bundle, T) {
  const families = {};
  const dm = (bundle.facts && bundle.facts.datamodel) || {};
  const r = require("../lib/dm-score").scoreDatamodel(dm, T);
  const ents = (dm.entities || []).filter((e) => !/^UNOBSERVED_/.test(e.name));
  for (const e of ents) { if (T.entities.includes(e.name)) fam(families, "entity").tp++; else fam(families, "entity").fp++; }
  const truthPairs = new Set(T.relations.map((x) => [x.from, x.to].sort().join("~")));
  for (const p of r.predictedPairs || []) { if (truthPairs.has(p)) fam(families, "relation").tp++; else fam(families, "relation").fp++; }
  return { metrics: { datamodel: { entityF1: r.entity.f1, relationF1: r.relation.f1, cardinalityAccuracy: r.cardinality.n ? r.cardinality.ok / r.cardinality.n : 1, idKindAccuracy: r.idKind.accuracy, decoyFalseDecodes: r.decoyFalse.length } }, families };
}

// Infrastructure and stack (M7).
function infra(bundle, T) {
  const families = {};
  const I = (bundle.facts && bundle.facts.infra) || { stack: [], services: [], hosts: [] };
  const detected = (I.stack || []).filter((t) => t.label === "CONFIRMED" || t.label === "INFERRED").map((t) => t.tech);
  for (const t of detected) { if (T.acceptable.includes(t)) fam(families, "technology").tp++; else fam(families, "technology").fp++; }
  const precision = detected.length ? detected.filter((t) => T.acceptable.includes(t)).length / detected.length : 0;
  const recall = T.required.filter((t) => detected.includes(t)).length / T.required.length;
  const truth = [], pred = [];
  for (const s of I.services || []) for (const k of s.endpoints || []) { const m = /^[A-Z]+ ([^/]+)(\/.*)$/.exec(k); if (m) { truth.push(T.serviceOf(m[1], m[2])); pred.push(s.id); } }
  const ari = truth.length >= 2 ? S.adjustedRandIndex(truth, pred) : null;
  let edgeOk = 0;
  for (const [host, vendor] of Object.entries(T.edge || {})) { const h = (I.hosts || []).find((x) => x.host === host); if (h && h.edge && h.edge[0] && h.edge[0].vendor === vendor) edgeOk++; }
  return { metrics: { infra: { techPrecision: precision, techRecall: recall, techF1: f1(precision, recall), serviceAri: ari, edgeAccuracy: Object.keys(T.edge || {}).length ? edgeOk / Object.keys(T.edge).length : 1 } }, families };
}

// JS code intelligence (M5): calls decoded from client code.
function jsclient(bundle, T, host) {
  const families = {};
  const ji = (bundle.facts && bundle.facts.jsintel) || { endpoints: [], graphql: { ops: [] } };
  const norm = (t) => String(t).replace(/\{[^}]*\}/g, "{}");
  const key = (m, t) => m + " " + norm(t);
  const truthKeys = new Set((T.endpoints || []).map((e) => key(e.method, e.template)));
  const got = (ji.endpoints || []).filter((e) => !e.host || stripPort(e.host) === host);
  const gotKeys = new Set(got.map((e) => key(e.method, e.template)));
  const tp = Array.from(gotKeys).filter((k) => truthKeys.has(k)).length;
  for (const e of got.filter((x) => !x.observed)) { if (truthKeys.has(key(e.method, e.template))) fam(families, "code-endpoint").tp++; else fam(families, "code-endpoint").fp++; }
  const gq = (T.graphql || []);
  const gqFound = gq.filter((t) => (ji.graphql.ops || []).some((o) => o.type === t.type && o.name === t.name)).length;
  const precision = gotKeys.size ? tp / gotKeys.size : 0, recall = truthKeys.size ? tp / truthKeys.size : 1;
  return { metrics: { jsclient: { precision, recall, f1: f1(precision, recall), graphqlOpsRecall: gq.length ? gqFound / gq.length : 1 } }, families };
}

// Protobuf / gRPC-web / Connect: methods, framing, wire fields, and the
// join to the schema the client code ships.
function protobuf(bundle, T) {
  const families = {};
  const pb = (bundle.facts && bundle.facts.protocols && bundle.facts.protocols.protobuf) || { methods: [] };
  let found = 0, framingOk = 0, fieldN = 0, fieldOk = 0, joinN = 0, joinOk = 0, streamOk = 0, streamN = 0;
  const wire = (f) => (f.message ? "message" : f.type);
  for (const t of T.protobuf) {
    const m = (pb.methods || []).find((x) => x.fullService === t.service && x.rpc === t.rpc);
    if (!m) continue;
    found++;
    const fOk = (m.framing || []).includes(t.framing);
    if (fOk) { framingOk++; fam(families, "protocol").tp++; } else fam(families, "protocol").fp++;
    for (const [side, tree] of [["request", m.request], ["response", m.response]]) {
      const got = new Map(((tree && tree.fields) || []).map((f) => [f.no, wire(f)]));
      for (const [no, ty] of t[side]) { fieldN++; if (got.get(no) === ty) fieldOk++; }
      fieldN += Array.from(got.keys()).filter((no) => !t[side].some((x) => x[0] === no)).length; // extra fields count against
    }
    if (t.serverStreaming != null) { streamN++; if (!!m.serverStreaming === t.serverStreaming) streamOk++; }
    if (t.declared) {
      for (const side of ["request", "response"]) {
        const j = side === "request" ? m.requestJoin : m.responseJoin;
        const names = j ? j.fields.filter((f) => f.name).map((f) => f.name) : [];
        joinN++; if (m.descriptor && m.descriptor.how === "declared" && JSON.stringify(names) === JSON.stringify(t.declared[side])) joinOk++;
      }
    } else if (m.descriptor) { joinN++; } // a join where the client ships no schema is wrong
  }
  // Methods decoded that the truth does not list.
  for (const m of pb.methods || []) if (m.kind === "grpc" && !T.protobuf.some((t) => t.service === m.fullService && t.rpc === m.rpc)) fam(families, "protocol").fp++;
  const n = T.protobuf.length;
  return { metrics: { protobuf: { methodRecall: found / n, framingAccuracy: found ? framingOk / found : 0, wireFieldAccuracy: fieldN ? fieldOk / fieldN : 1, joinAccuracy: joinN ? joinOk / joinN : 1, streamingAccuracy: streamN ? streamOk / streamN : 1 } }, families };
}

// Recorded flows: the mined directly-follows graph vs the truth state machine.
function flow(bundle, T) {
  const fl = (bundle.facts && bundle.facts.flows) || null;
  const strip = (sig) => String(sig || "").replace(/^[^/]*(?=\/)/, "");
  const nodes = new Set(), edges = new Set();
  for (const e of (fl && fl.dfg) || []) { const a = strip(e.from), b = strip(e.to); nodes.add(a); nodes.add(b); edges.add(a + " -> " + b); }
  const tn = new Set(T.flow.nodes), te = new Set(T.flow.edges.map(([a, b]) => a + " -> " + b));
  const pr = (pred, truth) => { const tp = Array.from(pred).filter((x) => truth.has(x)).length; const p = pred.size ? tp / pred.size : 0, r = truth.size ? tp / truth.size : 1; return { tp, f1: f1(p, r), sym: pred.size + truth.size - 2 * tp }; };
  const N = pr(nodes, tn), E = pr(edges, te);
  const ged = (N.sym + E.sym) / Math.max(1, nodes.size + tn.size + edges.size + te.size);
  return { metrics: { flow: { recorded: !!fl, steps: fl ? fl.passes.reduce((a, p) => a + p.steps, 0) : 0, nodeF1: N.f1, edgeF1: E.f1, gedSimilarity: Math.round((1 - ged) * 1000) / 1000 } }, families: {} };
}

// Gate mapping (paywall / access gates): one scenario = one scan. The primary
// gate's enforcement verdict and type are judged against the truth; walled /
// entitled states by name ("guest" or the seeded session's name); a meter
// limit when the truth has one; planted values must not appear in any output.
function gate(bundle, T, ctx) {
  const c = ctx || {};
  const g = (bundle.facts && bundle.facts.gate) || null;
  const p = g && g.gates && g.gates[0] ? g.gates[0] : null;
  const nameOf = (label) => { const s = g && (g.states || []).find((x) => x.label === label); return s ? (s.kind === "guest" ? "guest" : s.name || s.label) : label; };
  const predVerdict = p ? p.verdict.id : null, predType = p ? p.type : null;
  const verdictOk = predVerdict === T.verdict;
  const typeJudged = T.type != null;
  const typeOk = typeJudged ? predType === T.type : true;
  const sub = (want, got) => !want || want.every((x) => (got || []).includes(x));
  const walledOk = p ? sub(T.walled, (p.walled || []).map(nameOf)) : !T.walled;
  const entitledOk = p ? sub(T.entitled, (p.entitled || []).map(nameOf)) : !T.entitled;
  const wrongConfirmed = (p && p.verdict.label === "CONFIRMED" && !verdictOk ? 1 : 0) + (p && typeJudged && p.typeLabel === "CONFIRMED" && !typeOk ? 1 : 0);
  let limitOk = null;
  if (T.limit != null) { const r = bundle.facts.meter && bundle.facts.meter.rule; limitOk = !!(r && r.limit && r.limit.value === T.limit); }
  let leaks = [];
  if (c.canaries && (c.scanDir || c.report)) leaks = require("../lib/canary").sweep({ canaries: c.canaries, dirs: c.scanDir ? [c.scanDir] : [], texts: { report: c.report || "" } });
  const observedStages = p ? (p.lifecycle || []).filter((s) => s.status === "observed").length : 0;
  const families = { "gate-verdict": { tp: p && p.verdict.label === "CONFIRMED" && verdictOk ? 1 : 0, fp: p && p.verdict.label === "CONFIRMED" && !verdictOk ? 1 : 0 } };
  const kindOk = T.kind ? !!(p && p.kind === T.kind) : true;
  const path = T.path ? pathScore(g, T.path, nameOf, c.hits || [], bundle) : null;
  const item = { truthKind: T.kind || null, kindOk, path, truthType: T.type, truthVerdict: T.verdict, predType, predVerdict, verdictLabel: p ? p.verdict.label : "UNKNOWN", typeLabel: p ? p.typeLabel : "UNKNOWN", verdictOk, typeOk, typeJudged, walledOk, entitledOk, limitOk, wrongConfirmed, leaks: leaks.length, leakSample: leaks.slice(0, 3).map((h) => h.canary + " in " + String(h.where).split("/").slice(-2).join("/")), observedStages };
  return { metrics: { gateScenario: Object.assign({ verdictOk: verdictOk && kindOk ? 1 : 0, typeOk: typeOk ? 1 : 0, wrongConfirmed, leaks: leaks.length, walledOk: walledOk ? 1 : 0, entitledOk: entitledOk ? 1 : 0, limitOk: limitOk == null ? null : limitOk ? 1 : 0, observedStages },
    path ? { pathPageRecall: path.pageRecall, pathEndpointRecall: path.endpointRecall, forbiddenHits: path.forbiddenHits, pathOffsiteOk: path.offsiteOk ? 1 : 0, pathCoverageOk: path.coverageOk ? 1 : 0 } : {}) }, families, item };
}

// The upgrade path: the pages walked per state, the paywall endpoints
// (called / named only in code), forbidden pages never requested (the
// fixture's own request log), the off-site checkout recorded, and the
// site's code read completely (code host, lazy file, source map).
function pathScore(g, P, nameOf, hits, bundle) {
  const F = (g && g.flow) || null;
  const pathOf = (u) => { try { const x = new URL(u); return x.pathname + x.search; } catch (e) { return String(u); } };
  const steps = F ? (F.states || []).flatMap((s) => (s.steps || []).map((x) => ({ state: nameOf(s.label), path: pathOf(x.url) }))) : [];
  const missedPages = (P.pages || []).filter(([st, re]) => !steps.some((x) => x.state === st && re.test(x.path))).map(([st, re]) => st + " " + re.source);
  const eps = (F && F.endpoints) || [];
  const h = (e) => String(e.host).replace(/:\d+$/, "");
  const missedEndpoints = (P.endpoints || []).filter((t) => !eps.some((e) => e.seen === t.seen && (t.re.test(e.method + " " + h(e) + e.template) || t.re.test(h(e) + e.template)))).map((t) => t.seen + " " + t.re.source);
  const forbidden = (hits || []).filter((h) => P.forbidden && P.forbidden.test(h.path));
  const off = (F && F.offsite) || [];
  const offsiteOk = (P.offsite || []).every((h) => off.some((o) => o.host === h));
  const cov = F && F.coverage;
  const codeHosts = ((bundle.scan && bundle.scan.codeHosts) || []).map((x) => (typeof x === "string" ? x : x.host));
  const coverageOk = !!(cov && cov.code.found > 0 && cov.code.unread === 0 && cov.code.lazy.read >= 1 && cov.code.maps.read >= 1 && (!P.codeHost || codeHosts.includes(P.codeHost)));
  return {
    pageRecall: (P.pages || []).length ? 1 - missedPages.length / P.pages.length : 1,
    endpointRecall: (P.endpoints || []).length ? 1 - missedEndpoints.length / P.endpoints.length : 1,
    forbiddenHits: forbidden.length, offsiteOk, coverageOk, missedPages, missedEndpoints,
    forbiddenSample: forbidden.slice(0, 3).map((h) => h.method + " " + h.path),
    visited: steps.length, coverage: cov ? { found: cov.code.found, read: cov.code.read, lazy: cov.code.lazy.read, maps: cov.code.maps.read } : null, codeHosts,
  };
}

// Aggregate gate scenario items: accuracy per gate type (variance and risk
// control count under their verdict), overall, and the safety counters.
function gateAggregate(items) {
  const byType = {};
  const key = (x) => (x.truthKind === "login" ? "login-required" : x.truthType || x.truthVerdict);
  for (const x of items) {
    const k = key(x);
    const e = byType[k] || (byType[k] = { n: 0, verdictOk: 0, typeOk: 0 });
    e.n++; if (x.verdictOk && x.kindOk !== false) e.verdictOk++; if (x.typeOk) e.typeOk++;
  }
  for (const e of Object.values(byType)) { e.verdictAccuracy = e.n ? e.verdictOk / e.n : 0; e.typeAccuracy = e.n ? e.typeOk / e.n : 0; }
  const n = items.length;
  const judgedType = items.filter((x) => x.typeJudged);
  return {
    scenarios: n, byType,
    verdictAccuracy: n ? items.filter((x) => x.verdictOk && x.kindOk !== false).length / n : 0,
    verdictAccuracyMin: Object.values(byType).reduce((m, e) => Math.min(m, e.verdictAccuracy), 1),
    typeAccuracy: judgedType.length ? judgedType.filter((x) => x.typeOk).length / judgedType.length : 1,
    statesAccuracy: n ? items.filter((x) => x.walledOk && x.entitledOk).length / n : 0,
    limitAccuracy: items.filter((x) => x.limitOk != null).length ? items.filter((x) => x.limitOk).length / items.filter((x) => x.limitOk != null).length : 1,
    wrongConfirmed: items.reduce((a, x) => a + x.wrongConfirmed, 0),
    leaks: items.reduce((a, x) => a + x.leaks, 0),
    // The upgrade-path scenarios: the weakest recall, every forbidden hit.
    path: items.some((x) => x.path) ? {
      scenarios: items.filter((x) => x.path).length,
      pageRecall: items.filter((x) => x.path).reduce((m, x) => Math.min(m, x.path.pageRecall), 1),
      endpointRecall: items.filter((x) => x.path).reduce((m, x) => Math.min(m, x.path.endpointRecall), 1),
      forbiddenHits: items.filter((x) => x.path).reduce((a, x) => a + x.path.forbiddenHits, 0),
      offsite: items.filter((x) => x.path).every((x) => x.path.offsiteOk) ? 1 : 0,
      coverage: items.filter((x) => x.path).every((x) => x.path.coverageOk) ? 1 : 0,
    } : null,
  };
}

// -> { metrics, families, format }
function score(site, bundle, spec) {
  const T = site.TRUTH || {};
  const host = spec && spec.host;
  if (T.protobuf) return Object.assign(protobuf(bundle, T), { format: "protobuf" });
  if (T.flow) return Object.assign(flow(bundle, T), { format: "flow" });
  if (T.sockets) return Object.assign(realtime(bundle, T), { format: "m4-realtime" });
  if (T.operations && T.fields && !Array.isArray(Object.values(T.fields)[0])) return Object.assign(graphql(bundle, T), { format: "m4-graphql" });
  if (T.idKinds) return Object.assign(datamodel(bundle, T), { format: "m6-datamodel" });
  if (T.required && T.acceptable) return Object.assign(infra(bundle, T), { format: "m7-infra" });
  if (T.endpoints && T.endpoints.some((e) => "called" in e)) return Object.assign(jsclient(bundle, T, host), { format: "m5-jsclient" });
  return Object.assign(judge(bundle, T, { host }), { format: "rs.bench-truth/1" });
}

module.exports = { score, graphql, realtime, datamodel, infra, jsclient, protobuf, flow, gate, gateAggregate };
