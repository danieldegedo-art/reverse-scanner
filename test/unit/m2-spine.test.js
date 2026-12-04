"use strict";

// v3 M2 architecture spine: canonical identity, shape digest, publication
// policy, knowledge graph + fusion, analyzer DAG.

const test = require("node:test");
const assert = require("node:assert");

test("ids: one canonical endpoint identity over redacted URLs", () => {
  const { templatePath, endpointKey, endpointId, segmentClass, templatizeObserved } = require("../../src/model/ids");
  assert.strictEqual(templatePath("/users/123/orders/[REDACTED:uuid-v4:len=36]"), "/users/{int}/orders/{uuid}");
  assert.strictEqual(templatePath("/c/[REDACTED:prefixed:cus:len=18]"), "/c/{cus_id}");
  assert.strictEqual(templatePath("/2024/11/29/story"), "/2024/{int}/{int}/story".replace("/2024/{int}/{int}", "/2024/{int}/{int}"));
  assert.strictEqual(segmentClass("2024"), null, "years stay literal");
  assert.strictEqual(endpointKey("get", "https://API.x.test/users/7"), "GET api.x.test/users/{int}");
  assert.strictEqual(endpointKey("POST", "https://x.test/graphql", "Me"), "POST x.test/graphql#Me");
  assert.strictEqual(endpointId("GET", "https://x.test/users/1"), endpointId("GET", "https://x.test/users/2"));
  // Schema-gated templating: same shape -> merged; attested literal -> kept.
  const obs = ["alpha", "beta", "gamma"].map((s) => ({ method: "GET", host: "x.test", path: "/articles/" + s, shapeHash: "sh:1" }));
  const m = templatizeObserved(obs.concat([{ method: "GET", host: "x.test", path: "/articles/new", shapeHash: "sh:2" }]));
  assert.strictEqual(m.get("GET x.test/articles/alpha"), "GET x.test/articles/{article_slug}");
  assert.ok(!m.has("GET x.test/articles/new"), "a different shape stays its own endpoint");
  const kept = templatizeObserved(obs, { attested: new Set(["beta"]) });
  assert.strictEqual(kept.size, 0, "code-attested literals are never merged away");
  const noShape = templatizeObserved(obs.map((o) => Object.assign({}, o, { shapeHash: null })));
  assert.strictEqual(noShape.size, 0, "cardinality alone never merges");
});

test("shapes: value-free, exact big integers, mergeable, stable hash", () => {
  const S = require("../../src/protocols/shapes");
  const email = ["a", "b.co"].join("@");
  const p = S.parseJson('{"id":1529877576591609861,"user":{"email":"' + email + '","name":"Bob"},"tags":["x"],"status":"active"}');
  const sh = S.shapeOf(p.value, { key: "00".repeat(32) });
  const ser = JSON.stringify(sh);
  for (const v of [email, "Bob", "active", "1529877576591609861"]) assert.ok(!ser.includes(v), v + " leaked into the shape");
  assert.strictEqual(sh.k.id.big, true);
  const fields = S.flattenShape(sh);
  assert.ok(fields.some((f) => f.path === "$.user.email" && f.format === "email"));
  const sh2 = S.shapeOf(S.parseJson('{"id":5,"user":{"email":"x@y.co"},"tags":[],"status":"past_due"}').value, { key: "00".repeat(32) });
  const merged = S.mergeShapes(sh, sh2);
  const mf = S.flattenShape(merged);
  assert.ok(mf.find((f) => f.path === "$.user.name").optional, "name is optional after merge");
  assert.strictEqual(mf.find((f) => f.path === "$.status").enumCardinality, 2);
  assert.strictEqual(S.shapeHash(S.shapeOf({ a: 1, b: "x" })), S.shapeHash(S.shapeOf({ b: "yy", a: 99 })), "hash ignores values and key order");
  assert.notStrictEqual(S.shapeHash(S.shapeOf({ a: 1 })), S.shapeHash(S.shapeOf({ a: "1" })));
  const map = S.shapeOf({ u1001: {}, u1002: {}, u1003: {}, u1004: {}, u1005: {} });
  assert.strictEqual(S.shapeOf({ "1001": { n: 1 }, "1002": { n: 2 }, "1003": {}, "1004": {}, "1005": {} }).t, "map");
  assert.strictEqual(map.t, "object");
});

test("publish policy: synthesized examples, k-supported or code-attested enums, month buckets", () => {
  const P = require("../../src/redact/publish");
  assert.strictEqual(P.exampleFor({ type: "string", format: "email" }), "user@example.com");
  assert.strictEqual(P.exampleFor({ type: "integer" }), 0);
  assert.ok(P.mayPublishEnum("available", { codeAttested: true }).ok);
  assert.ok(!P.mayPublishEnum("Quillon", { records: 1, contexts: 1 }).ok);
  assert.ok(P.mayPublishEnum("gold", { records: 3, contexts: 2, cardinality: 3, observations: 10 }).ok);
  assert.ok(!P.mayPublishEnum("Gold Member", { codeAttested: true }).ok, "spaces are never safe literals");
  assert.ok(!P.mayPublishEnum("active", { field: "first_name", codeAttested: true }).ok, "personal field names never publish values");
  assert.ok(!P.idTimeBuckets([1, 2, 3], {}).published);
  assert.ok(!P.idTimeBuckets([1, 2, 3, 4, 5, 6], { ownAccount: true }).published);
  const b = P.idTimeBuckets([Date.UTC(2024, 0, 2), Date.UTC(2024, 0, 9), Date.UTC(2024, 0, 20), Date.UTC(2024, 5, 1), Date.UTC(2024, 6, 1)], {});
  assert.deepStrictEqual(b.buckets, { "2024-01": 3, other: 2 });
  assert.ok(P.mayPublishIdentifier("subscription_status") && !P.mayPublishIdentifier("bob@x.io"));
});

test("knowledge graph: claim fusion gives the same labels for every source", () => {
  const { BKG, diffGraphs } = require("../../src/model/bkg");
  const g = new BKG();
  const a = g.node("Endpoint", "GET x/a"); g.claim(a, { signal: "observed-request", w: 8, direct: true });
  const b = g.node("Endpoint", "GET x/b"); g.claim(b, { signal: "code-reference", w: 3 });
  const c = g.node("Endpoint", "GET x/c"); g.claim(c, { signal: "page-reported", w: 1 });
  const d = g.node("Endpoint", "GET x/d"); g.claim(d, { signal: "observed", w: 8, direct: true }); g.claim(d, { signal: "server-rejected", w: 8, against: true });
  const e = g.node("Technology", "Rails"); g.claim(e, { signal: "etag", w: 3 }); g.claim(e, { signal: "cookie-family", w: 3 });
  const f = g.node("Endpoint", "GET x/f"); g.claim(f, { signal: "s", w: 8, direct: true }); g.attr(f, "auth", "cookie", { signal: "x", w: 8 }); g.attr(f, "auth", "bearer", { signal: "y", w: 8 });
  const h = g.node("Endpoint", "GET x/h"); g.claim(h, { signal: "a", w: 8, direct: true, family: "risky" });
  g.fuse({ risky: { allowConfirmed: false } });
  const L = (id) => g.get(id).label;
  assert.strictEqual(L(a), "CONFIRMED");
  assert.strictEqual(L(b), "INFERRED");
  assert.strictEqual(L(c), "UNKNOWN");
  assert.strictEqual(L(d), "CONTRADICTED");
  assert.strictEqual(L(e), "INFERRED", "two independent heuristic classes");
  assert.strictEqual(g.get(f).attrLabels.auth.label, "CONTRADICTED");
  assert.strictEqual(L(h), "INFERRED", "calibration can cap CONFIRMED");
  const j1 = g.toJSON();
  const g2 = new BKG(); const a2 = g2.node("Endpoint", "GET x/a"); g2.claim(a2, { signal: "observed-request", w: 8, direct: true }); g2.claim(g2.node("Endpoint", "GET x/new"), { signal: "o", w: 8, direct: true }); g2.fuse();
  const dd = diffGraphs(j1, g2.toJSON());
  assert.ok(dd.nodes.added.some((n) => n.id === "Endpoint:GET x/new") && dd.nodes.removed.some((n) => n.id === "Endpoint:GET x/b"));
  assert.throws(() => g.node("Nope", "x"), /unknown node type/);
});

test("analyzer DAG: sorted, validated, facts frozen", () => {
  const { ANALYZERS, topoSort } = require("../../src/analyzers");
  const order = ANALYZERS.map((a) => a.id);
  assert.ok(order.indexOf("posture") > order.indexOf("paywall") && order.indexOf("summary") > order.indexOf("secrets") && order.indexOf("bkg") > order.indexOf("posture"));
  assert.throws(() => topoSort([{ id: "a", inputs: ["y"], outputs: ["x"] }, { id: "b", inputs: ["x"], outputs: ["y"] }]), /cycle/);
  assert.throws(() => topoSort([{ id: "a", inputs: [], outputs: ["x"] }, { id: "b", inputs: [], outputs: ["x"] }]), /two producers/);
  assert.throws(() => topoSort([{ id: "a", inputs: ["missing"], outputs: [] }]), /nothing produces/);
});

test("knowledge graph builder: endpoints, hosts, schemas, access edges from a bundle", () => {
  const bkg = require("../../src/analyzers/bkg");
  const shape = { hash: "sh:abc", shape: { t: "object", k: { id: { t: "number", int: true, mag: 1, n: 1, p: 1 } }, n: 1 } };
  const req = (id, url, status, extra) => Object.assign({ requestId: id, url, method: "GET", resourceType: "xhr", status, reqHeaders: {}, respHeaders: {} }, extra || {});
  const bundle = { scan: { target: "https://news.x.test/a", config: {} }, passes: [
    { label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [req("1", "https://news.x.test/api/articles/1", 200, { respShape: shape }), req("2", "https://news.x.test/api/articles/2", 200, { respShape: shape })], channels: [], storage: { cookies: [] }, dom: {} } },
    { label: "guest", evidence: { role: { state: "guest", kind: "compare" }, requests: [req("3", "https://news.x.test/api/articles/1", 403)], channels: [], storage: { cookies: [] }, dom: {} } },
  ] };
  const r = bkg.run({ bundle, facts: { static: { endpoints: [{ method: "POST", url: "/api/export", observed: false }] } } });
  const g = r.facts.bkg;
  const ep = g.nodes.find((n) => n.id === "Endpoint:GET news.x.test/api/articles/{int}");
  assert.ok(ep && ep.label === "CONFIRMED", JSON.stringify(g.nodes.map((n) => n.id)));
  assert.ok(g.nodes.some((n) => n.id === "Schema:sh:abc" && n.label === "CONFIRMED"));
  assert.ok(g.edges.some((e) => e.type === "denies" && e.from === "State:guest" && e.to === ep.id));
  assert.ok(g.edges.some((e) => e.type === "allows" && e.from === "State:session" && e.to === ep.id));
  const code = g.nodes.find((n) => /\/api\/export/.test(n.id));
  assert.ok(code && code.label === "INFERRED", "endpoint in code only is INFERRED");
});

test("rs.bundle/2: old bundles migrate in memory; summary.json; graph diff in diff.json", () => {
  const { migrate1to2, validateBundle } = require("../../src/model/schema");
  const { scanSummary } = require("../../src/model/scan-summary");
  const { diffBundles, diffLines } = require("../../src/model/diff");
  const old = { schema: "rs.bundle/1", tool: { name: "t", version: "1" }, scan: { id: "a", target: "https://x.test/", startedAt: "2026-01-01T00:00:00Z" }, passes: [{ label: "session", evidence: { requests: [] }, coverage: {}, journal: { events: 1 } }, { label: "guest", evidence: { requests: [] }, coverage: {}, journal: { events: 1 } }], findings: [], runs: { analyzers: [] }, guard: { hits: 0 } };
  const m = migrate1to2(old);
  assert.strictEqual(m.schema, "rs.bundle/2");
  assert.deepStrictEqual(m.passes.map((p) => p.evidence.role.state), ["session", "guest"]);
  assert.deepStrictEqual(validateBundle(m), []);
  assert.strictEqual(old.schema, "rs.bundle/1", "the original object is not modified");
  const cur = Object.assign({}, m, { scan: Object.assign({}, m.scan, { id: "b" }), graph: { schema: "rs.bkg/1", nodes: [{ id: "Endpoint:GET x.test/api/new", type: "Endpoint", label: "CONFIRMED" }], edges: [], stats: { nodes: 1, edges: 0, byType: { Endpoint: 1 }, byLabel: { CONFIRMED: 1 } } }, facts: {} });
  const d = diffBundles(Object.assign({}, m, { graph: { schema: "rs.bkg/1", nodes: [], edges: [] }, facts: {} }), cur);
  assert.strictEqual(d.graph.nodes.added[0].id, "Endpoint:GET x.test/api/new");
  assert.ok(diffLines(d).some((l) => /^Backend graph: \+1 node/.test(l)));
  const dOld = diffBundles(m, cur);
  assert.match(dOld.graph.unavailable, /older scan/);
  const s = scanSummary(cur, d);
  assert.strictEqual(s.schema, "rs.summary/1");
  assert.strictEqual(s.graph.nodes, 1);
  assert.ok(JSON.stringify(s).length < 4096);
});

test("decoder registry: sniff/decode contract, budget, value-free sanitizer; graph claims contract", () => {
  const reg = require("../../src/protocols/registry");
  reg.register({ id: "test-echo", version: 1, transports: ["http-body"], sniff: (m) => (/x-test-proto/.test(m.mime) ? 1 : 0),
    decode: (input, ctx) => { ctx.budget.take(10); return { records: [{ kind: "test.op", name: "GetUser", leaked: "bob@example.org", email: "a@b.co" }] }; } });
  reg.register({ id: "test-hog", version: 1, transports: ["http-body"], sniff: (m) => (/x-test-proto/.test(m.mime) ? 1 : 0), decode: (input, ctx) => { for (;;) ctx.budget.take(1000); } });
  const r = reg.decodeBody({ text: "{}", meta: { mime: "application/x-test-proto", url: "https://x.test/a" } }, { budgetOps: 5000 });
  const rec = r.records.find((x) => x.decoder === "test-echo");
  assert.strictEqual(rec.name, "GetUser");
  assert.match(rec.leaked, /^\[value:len=\d+\]$/, "values are sanitized away");
  assert.strictEqual(r.stats["test-hog"].error, "budget exhausted");
  assert.deepStrictEqual(reg.decodeBody({ text: "{}", meta: { mime: "application/json" } }).records.filter((x) => /^test-/.test(x.decoder)), [], "sniff gates decoders");
  const bkg = require("../../src/analyzers/bkg");
  const bundle = { scan: { target: "https://x.test/", config: {} }, passes: [] };
  const out = bkg.run({ bundle, facts: { demo: { graph: { nodes: [{ type: "Operation", key: "graphql:GetUser", claims: [{ signal: "graphql-sent-validated", w: 8, direct: true }] }], edges: [{ type: "partOf", from: { type: "Operation", key: "graphql:GetUser" }, to: { type: "Endpoint", key: "POST x.test/graphql" }, claims: [{ signal: "s", w: 8, direct: true }] }] } } } }, ["demo"]);
  const n = out.facts.bkg.nodes.find((x) => x.id === "Operation:graphql:GetUser");
  assert.ok(n && n.label === "CONFIRMED");
  assert.strictEqual(out.facts.bkg.stats.sources.demo, 2);
});

test("ids: a generalized value is the same parameter under the same prefix elsewhere", () => {
  const { templatizeObserved } = require("../../src/model/ids");
  const obs = ["a-one", "b-two", "c-three"].map((s) => ({ method: "GET", host: "x.test", path: "/api/articles/" + s, shapeHash: "sh:1" }))
    .concat([{ method: "GET", host: "x.test", path: "/api/articles/a-one/comments", shapeHash: "sh:9" }, { method: "GET", host: "x.test", path: "/api/articles/feed", shapeHash: "sh:2" }]);
  const m = templatizeObserved(obs);
  assert.strictEqual(m.get("GET x.test/api/articles/a-one/comments"), "GET x.test/api/articles/{article_slug}/comments");
  assert.ok(!m.has("GET x.test/api/articles/feed"), "an unrelated literal is not swallowed");
});

test("findOperation: an operation whose template is the path wins over a templated sibling", () => {
  const { findOperation } = require("../../src/model/ids");
  const ops = [
    { method: "GET", host: "h", template: "/posts/{post_slug}" },
    { method: "GET", host: "h", template: "/posts/recent" },
    { method: "GET", host: "h", template: "/orders/{int}" },
    { method: "DELETE", host: "h", template: "/orders/{int}", codeOnly: true },
  ];
  assert.strictEqual(findOperation(ops, "GET", "h", "/posts/recent").template, "/posts/recent");
  assert.strictEqual(findOperation(ops, "GET", "h", "/posts/abc-def").template, "/posts/{post_slug}");
  assert.strictEqual(findOperation(ops, "DELETE", "h", "/orders/{int}"), null, "code-only operations are never matched to traffic");
});

test("calibration gate applies to attribute claims of a benchmarked family", () => {
  const { BKG } = require("../../src/model/bkg");
  const mk = (cal) => {
    const g = new BKG();
    const id = g.node("Endpoint", "GET h/api/x");
    g.claim(id, { signal: "observed-request", w: 8, direct: true });
    g.attr(id, "authRequired", true, { signal: "guest-vs-session-status", w: 8, direct: true, family: "auth-enforcement" });
    g.attr(id, "other", 1, { signal: "s", w: 8 });
    g.fuse(cal);
    return g.toJSON().nodes[0].attrLabels;
  };
  const capped = mk({ "auth-enforcement": { allowConfirmed: false } });
  assert.strictEqual(capped.authRequired.label, "INFERRED"); assert.strictEqual(capped.authRequired.capped, "calibration");
  assert.strictEqual(capped.other.label, "CONFIRMED", "families outside the table are not gated");
  assert.strictEqual(mk({ "auth-enforcement": { allowConfirmed: true } }).authRequired.label, "CONFIRMED");
  const t = require("../../src/model/trust").trustTable({ nodes: [{ type: "Endpoint", label: "CONFIRMED", attrLabels: mk({}) }], edges: [] }, { families: {} });
  assert.ok(t.some((r) => r.family === "auth-enforcement" && r.CONFIRMED === 1));
});
