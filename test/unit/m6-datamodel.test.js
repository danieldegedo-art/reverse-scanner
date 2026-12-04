"use strict";

// v3 M6: data model and ID forensics over value-free shapes. The ID zoo
// fixture (test/fixtures/sites/bench-ids.js) is run in-process through the
// REAL body-worker task (src/workers/tasks.js) and the analyzer: entity and
// relation F1, cardinality, ID kinds, decoys, month buckets under the
// publication policy, own-account exclusion, DB/ORM fingerprints, ER outputs,
// graph contract, the opt-in volume estimate and the value-free property.

const test = require("node:test");
const assert = require("node:assert");
const S = require("../../src/protocols/shapes");
const site = require("../fixtures/sites/bench-ids");
const { scoreDatamodel } = require("../lib/dm-score");

const KEY = "ab".repeat(32);
function zooBundle(opts) {
  const o = opts || {};
  const tasks = require("../../src/workers/tasks");
  const reqs = []; let id = 0;
  const add = (method, path, status, body) => {
    const out = tasks.runTask({ op: "body", text: JSON.stringify(body), mime: "application/json", url: "https://ids.rsbench.test" + path, fpKey: KEY, idVolume: !!o.idVolume, label: "t" });
    reqs.push({ requestId: String(++id), url: "https://ids.rsbench.test" + path, method, resourceType: "fetch", status, mimeType: "application/json", respShape: out.shape, reqHeaders: {}, respHeaders: {} });
  };
  for (const [p, f] of Object.entries(site.ROUTES)) add("GET", p === "/api/users/" ? "/api/users/?page=1" : p, 200, f());
  add("POST", "/graphql", 200, site.GRAPHQL());
  add("POST", "/api/orders", 409, site.FK_ERROR);
  return { scan: { target: "https://ids.rsbench.test/", caps: { idVolumeEstimate: !!o.idVolume }, config: {} }, passes: [{ label: "guest", evidence: { role: { state: "guest", kind: "primary" }, requests: reqs } }] };
}
const runZoo = (opts) => require("../../src/analyzers/datamodel").run({ bundle: zooBundle(opts), facts: {} });

test("shapes: ID annotations are value-free, backward compatible and mergeable", () => {
  const ids = ["0190a8b2-7c4e-7d21-9f3a-5e6f00000001", "0190a8b2-7c4e-7d21-9f3a-5e6f00000002", "0190b8b2-7c4e-7d21-9f3a-5e6f00000003"];
  const body = JSON.stringify({ items: ids.map((x, i) => ({ id: x, user_id: 40 + i, created_at: "2024-07-0" + (i + 1) + "T10:00:00.123456Z", price: "1.50" })), next_cursor: Buffer.from("arrayconnection:20").toString("base64") });
  const sh = S.shapeOf(S.parseJson(body).value, { key: KEY });
  const ser = JSON.stringify(sh);
  for (const v of ids.concat(["2024-07-01T10:00:00.123456Z", "arrayconnection", "40", "41"])) assert.ok(!ser.includes(v), v + " leaked into the shape");
  const item = sh.k.items.of;
  assert.strictEqual(item.k.id.f, "uuid", "existing format classes unchanged");
  assert.strictEqual(item.k.id.id.kind, "uuid-v7");
  assert.deepStrictEqual(item.k.id.id.m, { "2024-07": 3 }, "month buckets with >= 3 time-bearing IDs");
  assert.strictEqual(item.k.id.id.fp.length, 3);
  assert.strictEqual(item.k.user_id.id.kind, "int");
  assert.strictEqual(item.k.user_id.fps.length, 3, "ID-named integers carry per-run fingerprints");
  assert.deepStrictEqual(item.k.created_at.tg, { T6Z: 3 });
  assert.deepStrictEqual(item.k.price.sc, { 2: 3 });
  assert.deepStrictEqual(sh.k.next_cursor.cur, { "relay-offset": 1 });
  // One record is never dated.
  const one = S.shapeOf(S.parseJson(JSON.stringify({ id: ids[0] })).value, { key: KEY });
  assert.strictEqual(one.k.id.id.m, undefined);
  // Merge sums months, unions sketches.
  const m = S.mergeShapes(sh, S.shapeOf(S.parseJson(body).value, { key: KEY }));
  assert.deepStrictEqual(m.k.items.of.k.id.id.m, { "2024-07": 6 });
  assert.strictEqual(m.k.items.of.k.id.id.fp.length, 3, "same IDs: same fingerprints");
  // Big integers stay exact in memory and never serialize.
  const p = S.parseJson('{"id":1541815603606036480}');
  assert.strictEqual(JSON.stringify(p.value), '{"id":{"__bigint":19}}');
  assert.strictEqual(S.shapeOf(p.value, { key: KEY }).k.id.id.kind, "snowflake");
  // Without a key: kinds but no fingerprints.
  assert.strictEqual(S.shapeOf({ id: ids[0] }).k.id.id.fp, undefined);
  // Snowflake strings are integers, not phone numbers.
  assert.strictEqual(S.stringFormat("1541815603606036480"), "int-string-long");
});

test("ID zoo: entities, relations, cardinality, ID kinds, decoys and month buckets match TRUTH", () => {
  const r = runZoo();
  const dm = r.facts.datamodel;
  const s = scoreDatamodel(dm, site.TRUTH);
  assert.ok(s.entity.f1 >= 0.95, "entity F1 " + JSON.stringify(s.entity) + " " + s.entities.join(","));
  assert.ok(s.relation.f1 >= 0.9, "relation F1 " + JSON.stringify(s.relation) + " " + s.predictedPairs.join(","));
  assert.strictEqual(s.cardinality.miss.length, 0, s.cardinality.miss.join("; "));
  assert.strictEqual(s.idKind.accuracy, 1, s.idKind.miss.join("; "));
  assert.deepStrictEqual(s.decoyFalse, [], "decoys decoded");
  assert.deepStrictEqual(s.monthMiss, [], "month buckets");
  // The session user's own entity (served by /api/me) is never dated.
  const user = dm.entities.find((e) => e.name === "User");
  assert.ok(user.ownAccount && !user.created.published && /own account/.test(user.created.reason));
  // Foreign key confirmed by the database's own error text.
  const ou = dm.relations.find((x) => x.from === "Order" && x.via === "user_id");
  assert.strictEqual(ou.label, "CONFIRMED"); assert.ok(ou.signals.includes("db-constraint"));
  assert.ok(dm.relations.filter((x) => !x.unobserved && x.from !== "Order").every((x) => x.label !== "CONFIRMED" || x.signals.some((sg) => /declared|db-constraint/.test(sg))), "inferred relations never CONFIRMED");
  // Decoy-named references are UNKNOWN dangling edges at most.
  for (const x of dm.relations.filter((y) => y.unobserved)) assert.strictEqual(x.label, "UNKNOWN");
  // External systems of record.
  const pay = dm.idFields.find((f) => f.entity === "Order" && f.field === "payment_ref");
  assert.deepStrictEqual(pay.vendors, ["stripe"]);
  // Solver resolved the ambiguous snowflake layout from (id, created_at) pairs.
  const oid = dm.idFields.find((f) => f.entity === "Order" && f.pk);
  assert.strictEqual(oid.solver.layout, "discord"); assert.ok(oid.solver.madMs < 1000);
  // Technologies (labels from fusion).
  const T = Object.fromEntries(dm.technologies.map((t) => [t.name, t.label]));
  assert.strictEqual(T.PostgreSQL, "CONFIRMED");
  assert.ok(["INFERRED", "CONFIRMED"].includes(T["Django REST framework"]) && T.MongoDB === "INFERRED", JSON.stringify(T));
  assert.ok(!T.Laravel || T.Laravel === "UNKNOWN", "one ambiguous grammar never makes INFERRED");
  // Volume estimation is OFF by default and disclosed.
  assert.ok(dm.entities.every((e) => !e.volume)); assert.ok(dm.notes.some((n) => /Volume estimation: OFF/.test(n)));
});

test("ID zoo: nothing raw at rest - no ID, exact time or personal text in facts, graph, ER or report", () => {
  const r = runZoo({ idVolume: true });
  const dm = r.facts.datamodel;
  const ER = require("../../src/datamodel/er");
  const { renderDatamodelSection } = require("../../src/report/datamodel-section");
  const lines = []; renderDatamodelSection((l) => lines.push(l), dm);
  const outputs = { facts: JSON.stringify(r), mmd: ER.toMermaid(dm), dbml: ER.toDbml(dm), report: lines.join("\n") };
  // Shapes (journaled) too.
  outputs.shapes = JSON.stringify(zooBundle({ idVolume: true }).passes[0].evidence.requests.map((x) => x.respShape));
  const { variants } = require("../lib/canary");
  const hits = [];
  for (const [k, v] of Object.entries(site.CANARIES)) for (const vv of variants(v)) for (const [where, text] of Object.entries(outputs)) if (text.includes(vv)) hits.push(k + " in " + where);
  assert.deepStrictEqual(hits.slice(0, 10), []);
  // Opt-in volume: present, rounded, labelled.
  const p = dm.entities.find((e) => e.name === "Product");
  assert.ok(p.volume && /INFERRED estimate|REFUSED|NOT DETERMINED/.test(p.volume.verdict));
  assert.ok(dm.notes.some((n) => /Volume estimation: ON/.test(n)));
  assert.match(outputs.report, /DECODED DATA MODEL/);
  assert.match(outputs.mmd, /^erDiagram$/m);
  assert.match(outputs.mmd, /Order }o--\|\| User : "user_id N:1 CONFIRMED"/);
  assert.match(outputs.mmd, /Tag }o--o\{ Post/);
  assert.match(outputs.dbml, /Ref: "?order"?\.user_id > "?user"?\.id/);
  assert.match(outputs.dbml, /order_id string \[note: 'inferred from nesting/);
});

test("graph contract: Entity nodes with attrs.fields, refersTo edges with attrs.cardinality, ingested by bkg", () => {
  const r = runZoo();
  const g = r.facts.datamodel.graph;
  const user = g.nodes.find((n) => n.type === "Entity" && n.key === "User");
  assert.ok(Array.isArray(user.attrs.fields) && user.attrs.fields.includes("email"));
  const e = g.edges.find((x) => x.type === "refersTo" && x.from.key === "LineItem" && x.to.key === "Product");
  assert.strictEqual(e.attrs.cardinality, "N:1");
  for (const x of g.edges) assert.ok(["1:N", "N:1", "N:M", "1:1"].includes(x.attrs.cardinality), x.attrs.cardinality);
  const { GRAPH_SOURCES, ANALYZERS } = require("../../src/analyzers");
  assert.ok(GRAPH_SOURCES.includes("datamodel") && ANALYZERS.some((a) => a.id === "datamodel"));
  const bkg = require("../../src/analyzers/bkg").run({ bundle: zooBundle(), facts: r.facts }, ["datamodel"]);
  const n = bkg.facts.bkg.nodes.find((x) => x.id === "Entity:Post");
  assert.strictEqual(n.label, "CONFIRMED", "server-stated __typename");
  assert.ok(bkg.facts.bkg.edges.some((x) => x.type === "refersTo" && x.from === "Entity:Order" && x.to === "Entity:User" && x.label === "CONFIRMED"));
});

test("model: /me alias renamed by foreign-key votes; paging envelopes; Jaccard merge; no identity merge on small ints", () => {
  const M = require("../../src/datamodel/model");
  const shape = (v) => S.shapeOf(S.parseJson(JSON.stringify(v)).value, { key: KEY });
  const s = (ep, template, v) => ({ ep, template, status: 200, shape: shape(v) });
  // /api/me returns an int-keyed record; orders reference it by user_id.
  const samples = [
    s("GET x/api/me", "/api/me", { id: 7, plan: "pro", locale: "de" }),
    s("GET x/api/orders", "/api/orders", { count: 3, next: null, previous: null, results: [{ id: 1, user_id: 7, total: 2 }, { id: 2, user_id: 7, total: 3 }, { id: 3, user_id: 7, total: 4 }] }),
    s("GET x/api/products", "/api/products", { data: [{ id: 1, name: "a", total: 1 }, { id: 2, name: "b", total: 1 }] }),
  ];
  const r = M.build(samples);
  const names = r.entities.map((e) => e.name).sort();
  assert.deepStrictEqual(names, ["Order", "Product", "User"], names.join(","));
  const me = r.entities.find((e) => e.name === "User");
  assert.ok(me.own && me.nameEvidence.some((x) => x.source === "foreign-key votes"));
  assert.ok(!r.entities.some((e) => e.groups.length > 1 && e.name === "Order"), "int IDs 1..3 never merge Order and Product by identity");
  const fk = r.relations.find((x) => x.from.name === "Order" && x.to.name === "User");
  assert.ok(fk && fk.card === "N:1", "user_id repeats -> many orders per user");
  // Containment on bottom-k sketches.
  assert.deepStrictEqual(M.containment(["a", "b"], ["a", "b", "c"]), { inc: 1, n: 2 });
  assert.strictEqual(M.containment(["x"], ["a"]).inc, 0);
});

test("DB / ORM fingerprints: grammars, envelopes, error codes, version keys", () => {
  const F = require("../../src/datamodel/dbfp");
  const sh = (v) => S.shapeOf(S.parseJson(JSON.stringify(v)).value, { key: KEY });
  const go = F.grammarClaims({ T2Z: 3, T9Z: 2, T6Z: 1 }, 0);
  assert.strictEqual(go[0][0], "Go");
  assert.strictEqual(F.grammarClaims({ "T6+00:00": 10 }, 3)[0][0], "Python");
  assert.strictEqual(F.grammarClaims({ S0UTC: 4 }, 0)[0][0], "Ruby");
  const r = F.detect([
    { status: 200, shape: sh({ current_page: 1, data: [{ id: 1, created_at: "2024-01-01 10:00:00", lock_version: 2 }], last_page: 3 }) },
    { status: 400, shape: sh({ code: "PGRST200", details: null, hint: null, message: "Could not find a relationship" }) },
    { status: 409, shape: sh({ message: "E11000 duplicate key error collection: app.users index: email_1 dup key: { email: \"x@y.z\" }" }) },
    { status: 400, shape: sh({ error: "Unique constraint failed on the fields: (`email`)", code: "P2002" }) },
  ], []);
  const names = r.technologies.map((t) => t.name);
  for (const n of ["Laravel", "Ruby on Rails", "PostgREST", "MongoDB", "Prisma"]) assert.ok(names.includes(n), n + " in " + names.join(","));
  assert.ok(r.technologies.find((t) => t.name === "PostgREST").signals.some((s) => s.direct));
  assert.ok(r.serialization.constraintNames.includes("email_1"));
  assert.ok(!JSON.stringify(r).includes("x@y.z"), "duplicate-key values are dropped");
});

test("report section and ER outputs say NOT DETERMINED when nothing was observed", () => {
  const { renderDatamodelSection } = require("../../src/report/datamodel-section");
  const L = []; renderDatamodelSection((l) => L.push(l), null);
  assert.ok(L.some((l) => /NOT DETERMINED/.test(l)));
  const ER = require("../../src/datamodel/er");
  assert.match(ER.toMermaid({ entities: [] }), /NOT DETERMINED/);
  assert.match(ER.toDbml(null), /NOT DETERMINED/);
  const r = require("../../src/analyzers/datamodel").run({ bundle: { scan: { target: "https://x.test/" }, passes: [] }, facts: {} });
  assert.strictEqual(r.facts.datamodel.entities.length, 0);
  assert.ok(r.facts.datamodel.notes.some((n) => /SKIPPED/.test(n)), "solver skip is disclosed");
});
