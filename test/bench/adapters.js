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
  if (T.trpc) { const procs = new Map((baas.trpc || []).map((x) => [x.proc, x])); for (const [proc, type] of Object.entries(T.trpc)) judgeOne(!!procs.get(proc) && procs.get(proc).type === type); }
  if (T.next) {
    const nx = pr.next || {};
    if (T.next.action) judgeOne((nx.actions || []).some((a) => a.id === T.next.action));
    if (T.next.route) judgeOne((nx.routerRoutes || []).includes(T.next.route));
    if (T.next.component) judgeOne(!!(nx.flight && (nx.flight.components || []).some((c) => c.name === T.next.component)));
  }
  if (T.ai) { const ai = (pr.ai || []).find((a) => stripPort(a.endpoint) === T.ai.endpoint); judgeOne(!!ai && (ai.providers || []).includes(T.ai.provider)); for (const tool of T.ai.tools || []) judgeOne(!!ai && (ai.tools || []).some((x) => x.name === tool)); }
  return { metrics: { realtime: { socketRecall: n ? found / n : 1, protocolAccuracy: found ? protoOk / found : 0, messageRecall: msgWant ? msgGot / msgWant : 1, otherProtocolAccuracy: other ? otherOk / other : 1 } }, families };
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

// -> { metrics, families, format }
function score(site, bundle, spec) {
  const T = site.TRUTH || {};
  const host = spec && spec.host;
  if (T.sockets) return Object.assign(realtime(bundle, T), { format: "m4-realtime" });
  if (T.operations && T.fields && !Array.isArray(Object.values(T.fields)[0])) return Object.assign(graphql(bundle, T), { format: "m4-graphql" });
  if (T.idKinds) return Object.assign(datamodel(bundle, T), { format: "m6-datamodel" });
  if (T.required && T.acceptable) return Object.assign(infra(bundle, T), { format: "m7-infra" });
  if (T.endpoints && T.endpoints.some((e) => "called" in e)) return Object.assign(jsclient(bundle, T, host), { format: "m5-jsclient" });
  return Object.assign(judge(bundle, T, { host }), { format: "rs.bench-truth/1" });
}

module.exports = { score, graphql, realtime, datamodel, infra, jsclient };
