"use strict";

// v3 M5: AST islands stage (API-client decoder + GraphQL schema mirror),
// its scheduler, the jsintel analyzer and its report block. Pure: no
// Electron; the scheduler is tested with an injected in-process pool.

const test = require("node:test");
const assert = require("node:assert");
const { analyzeText, runAstTask, islandStarts } = require("../../src/analyzers/js/ast");
const { tokenize } = require("../../src/analyzers/js/tokenizer");
const { extract } = require("../../src/analyzers/js/extractors");
const { AstScheduler, bodyCap, isJsRecord } = require("../../src/workers/ast-sched");
const jsintel = require("../../src/analyzers/jsintel");
const section = require("../../src/report/jsintel-section");

const ast = (src, o) => analyzeText(src, o || {});
const api = (r, m, t) => r.api.find((e) => e.method === m && e.template === t);
const show = (r) => JSON.stringify(r.api.map((e) => e.method + " " + (e.host || "") + e.template));
const tok = (src) => extract(src, tokenize(src), {});

test("Conduit: a base constant is propagated and the method is read from the init object", () => {
  const src = 'var api = "/api"; function feed() { return fetch(api + "/articles/feed"); } function follow(u) { return fetch(api + "/profiles/" + u + "/follow", { method: "POST" }); }';
  const r = ast(src);
  assert.strictEqual(r.status, "parsed");
  assert.ok(api(r, "GET", "/api/articles/feed"), show(r));
  assert.ok(api(r, "POST", "/api/profiles/{p}/follow"), show(r));
  assert.strictEqual(r.api.length, 2, show(r));
  // Tokenizer path (facts.static) agrees; the tail literal is not an endpoint of its own.
  const t = tok(src);
  const urls = t.endpoints.map((e) => e.method + " " + e.url);
  assert.deepStrictEqual(urls.sort(), ["GET? /api/articles/feed", "POST /api/profiles/{EXPR}/follow"], JSON.stringify(t.endpoints));
  assert.match(t.endpoints[0].baseVia, /constant api/);
  // Absolute base constant (minified style) keeps host and placeholder.
  const abs = 'const api="https://conduit.example.test/api";export const b=u=>fetch(api+"/profiles/"+u+"/follow",{method:"POST"});';
  assert.ok(api(ast(abs), "POST", "/api/profiles/{p}/follow"));
  assert.strictEqual(ast(abs).api[0].host, "conduit.example.test");
  assert.deepStrictEqual(tok(abs).endpoints.map((e) => e.method + " " + e.url), ["POST https://conduit.example.test/api/profiles/{EXPR}/follow"]);
  // A reassigned or short (minified) name is never propagated by the tokenizer path.
  const re = tok('var api = "/api"; api = "/v2"; fetch(api + "/x/feed"); var e = "/api"; fetch(e + "/y/feed");');
  assert.ok(!re.endpoints.some((x) => /\/api\/(x|y)\//.test(x.url)), JSON.stringify(re.endpoints));
});

test("OpenAPI-generated descriptors: method, template, path / query names, errors, operationId", () => {
  const r = ast('class DagService { static getDag(e) { return request(OpenAPI, { method: "GET", url: "/api/v2/dags/{dag_id}", path: { dag_id: e.dagId }, query: { limit: e.limit, offset: e.offset }, errors: { 401: "Unauthorized", 404: "Not Found" } }); } static patchDag(e) { return request(OpenAPI, { method: "PATCH", url: "/api/v2/dags/{dag_id}", body: e.requestBody, mediaType: "application/json" }); } }');
  const g = api(r, "GET", "/api/v2/dags/{dag_id}");
  assert.ok(g, show(r));
  assert.strictEqual(g.op, "getDag");
  assert.deepStrictEqual(g.pathParams, ["dag_id"]);
  assert.deepStrictEqual(g.query, ["limit", "offset"]);
  assert.deepStrictEqual(g.errors, ["401", "404"]);
  const p = api(r, "PATCH", "/api/v2/dags/{dag_id}");
  assert.strictEqual(p.op, "patchDag");
  assert.strictEqual(p.mediaType, "application/json");
});

test("axios / ky instances, fetch wrappers, template literals, webpack export maps", () => {
  const ax = ast('const client = axios.create({ baseURL: "/api/v1" }); function loadUser(id) { return client.get("/users/" + id); } function order(item, qty) { return client.post("/orders", { item, qty }); }');
  assert.ok(api(ax, "GET", "/api/v1/users/{p}"), show(ax));
  assert.deepStrictEqual(api(ax, "POST", "/api/v1/orders").body, { kind: "object", keys: ["item", "qty"] });
  const w = ast('const BASE = "/api"; function request(path, opts) { return fetch(BASE + path, opts); } export function removeItem(id) { return request("/items/" + encodeURIComponent(id), { method: "DELETE" }); } export const listItems = () => request("/items?page=1&sort=asc");');
  assert.ok(api(w, "DELETE", "/api/items/{p}"), show(w));
  assert.deepStrictEqual(api(w, "GET", "/api/items").query, ["page", "sort"]);
  assert.match(api(w, "DELETE", "/api/items/{p}").via, /wrapper request/);
  const ky = ast('const c = ky.create({ prefixUrl: "https://api.example.test/v2" }); c.get("projects"); ofetch("/api/health", { method: "HEAD" });');
  assert.ok(ky.api.some((e) => e.host === "api.example.test" && e.template === "/v2/projects" && e.method === "GET"), show(ky));
  assert.ok(api(ky, "HEAD", "/api/health"));
  const tpl = ast("function f(orgId, projectSlug, c) { return fetch(`/api/orgs/${orgId}/projects/${projectSlug}/events?cursor=${c}`, { method: 'POST', body: JSON.stringify({ query: 1, limit: 10 }) }); }");
  const e = api(tpl, "POST", "/api/orgs/{orgId}/projects/{projectSlug}/events");
  assert.ok(e, show(tpl));
  assert.deepStrictEqual(e.query, ["cursor"]);
  assert.deepStrictEqual(e.body.keys, ["query", "limit"]);
  const wp = ast('(self.c=self.c||[]).push([[1],{ 501(e,t,n){ n.d(t,{B2:()=>s, Tt:()=>a}); const r = n(7); function s(e,t){ return (0,r.AC)({ relativeUrl: e, method: "POST", body: JSON.stringify(t) }); } function a(e,t){ return (0,r.AC)({ relativeUrl: e, method: "GET", params: t }); } }, 502(e,t,n){ var o = n(501); const x = { logParam: (e) => (0,o.B2)("ajax-api/2.0/mlflow/runs/log-parameter", e), getRun: (e) => (0,o.Tt)("ajax-api/2.0/mlflow/runs/get", e) }; } }]);');
  assert.strictEqual(api(wp, "POST", "ajax-api/2.0/mlflow/runs/log-parameter").op, "logParam", show(wp));
  assert.ok(api(wp, "GET", "ajax-api/2.0/mlflow/runs/get"));
});

test("precision: client routes, documentation links and generic .get on non-API URLs are not endpoints", () => {
  const r = ast('const routes = [{ path: "/api/docs", element: x }, { path: "/v1/*", children: [] }]; const links = [{ url: "https://docs.example.org/en/stable/", title: "Docs" }]; function ns(m) { return m.get("https://www.w3.org/2000/svg"); } const p = (b) => fetch(b + "/" + q);');
  assert.deepStrictEqual(r.api, [], show(r));
});

test("GraphQL schema mirror: Relay params / normalization AST, DocumentNode, gql tags", () => {
  const relay = ast('var node = { params: { cacheID: "abc", id: null, metadata: {}, name: "AppQuery", operationKind: "query", text: "query AppQuery($id: ID!) { node(id: $id) { id ... on User { name } } }" }, operation: { kind: "Operation", selections: [ { kind: "LinkedField", name: "viewer", concreteType: "Viewer", selections: [ { kind: "ScalarField", name: "login" } ] } ] } }; var p2 = { params: { id: "f00d", name: "PersistedQ", operationKind: "mutation", text: null } };');
  const q = relay.gql.find((g) => g.name === "AppQuery");
  assert.deepStrictEqual(q.vars, [{ name: "id", type: "ID!" }]);
  assert.deepStrictEqual(q.root, ["node"]);
  assert.ok(relay.gql.find((g) => g.name === "PersistedQ" && g.persisted && g.type === "mutation"));
  assert.deepStrictEqual(relay.typeFields.Viewer, ["login"]);
  assert.deepStrictEqual(relay.typeFields.User, ["name"]);
  const dn = ast('var D = { kind: "Document", definitions: [ { kind: "OperationDefinition", operation: "mutation", name: { kind: "Name", value: "CreateRun" }, variableDefinitions: [ { kind: "VariableDefinition", variable: { kind: "Variable", name: { kind: "Name", value: "input" } }, type: { kind: "NonNullType", type: { kind: "NamedType", name: { kind: "Name", value: "RunInput" } } } } ], selectionSet: { kind: "SelectionSet", selections: [ { kind: "Field", name: { kind: "Name", value: "createRun" } } ] } } ] };');
  assert.deepStrictEqual(dn.gql[0], { type: "mutation", name: "CreateRun", sources: ["documentnode"], vars: [{ name: "input", type: "RunInput!" }], root: ["createRun"] });
  const tag = ast("const Q = gql`\n  query Viewer($first: Int) { viewer { repos(first: $first) { totalCount } } }\n`;");
  assert.deepStrictEqual(tag.gql.map((g) => g.type + " " + g.name + " " + g.sources), ["query Viewer gql-tag"]);
});

// A key-shaped path segment, assembled at runtime so no key-like literal is in the source.
const KEYLIKE = ["sk", "live", "4eC39HqLyjWDarjtT1zdp7dc"].join("_");

test("value-free: literal values never leave the stage (query / body values, tokens in paths)", () => {
  const r = ast('fetch("/api/login?token=SECRETVALUE1234567", { method: "POST", body: JSON.stringify({ username: "alice-SECRET", password: "hunter2-SECRET" }) }); const k = { url: "https://api.example.test/v1/keys/' + KEYLIKE + '", method: "GET" }; var Q = "query Q { user(token: \\"TOKEN-SECRET\\") { id } }";');
  const s = JSON.stringify(r);
  assert.ok(!/SECRET|hunter2|4eC39/.test(s), s);
  assert.deepStrictEqual(api(r, "POST", "/api/login").query, ["token"]);
  assert.deepStrictEqual(api(r, "POST", "/api/login").body.keys, ["username", "password"]);
  assert.ok(r.api.some((e) => /REDACTED/.test(e.template)));
});

test("islands: unparseable or truncated files are parsed around request anchors", () => {
  const r = ast('@@@ not javascript @@@; var mods = { 77: function(e, t, n) { const c = axios.create({ baseURL: "/svc" }); c.delete("/sessions/" + e.id); fetch("/api/ping", { method: "POST" }); } };');
  assert.strictEqual(r.status, "islands");
  assert.match(r.reason, /whole-file parse failed/);
  assert.ok(api(r, "DELETE", "/svc/sessions/{p}"), show(r));
  assert.ok(api(r, "POST", "/api/ping"));
  const t = ast('var a = { 1: function(e) { fetch("/api/one", { method: "PUT" }); }, 2: function(e) { fetch("/api/tw', { truncated: true });
  assert.strictEqual(t.status, "islands");
  assert.ok(api(t, "PUT", "/api/one"), show(t));
  assert.ok(islandStarts("x={12345:function(e,t){fetch(1)}}", 26, 1000).length >= 1);
});

test("NOT DETERMINED without the verified parser; time budget = partial, never a throw", () => {
  const nd = analyzeText('fetch("/api/x")', { parser: { ok: false, reason: "sha256 mismatch for vendor/acorn/acorn.js" } });
  assert.strictEqual(nd.status, "not-determined");
  assert.match(nd.reason, /sha256 mismatch/);
  const big = Array.from({ length: 40000 }, (_, i) => 'fetch("/api/x' + i + '");').join("\n");
  const p = analyzeText(big, { budgetMs: 1, minMs: 0 });
  assert.strictEqual(p.status, "partial", p.reason);
  assert.match(p.reason, /time budget/);
  assert.strictEqual(analyzeText(big, { budgetMs: 0, minMs: 0 }).status, "skipped");
  // Worker op through tasks.js.
  const { runTask } = require("../../src/workers/tasks");
  assert.strictEqual(runTask({ op: "ast", text: 'fetch("/api/w", {method:"PUT"})' }).api[0].method, "PUT");
  assert.strictEqual(runAstTask({ text: null }).status, "parsed");
});

test("ReDoS / cost: island headers, anchors and the constant pre-pass stay bounded on 1 MB inputs", () => {
  const inputs = {
    headers: ",1:" + " ".repeat(1 << 20) + "function(",
    anchors: "fetch(".repeat(170000),
    consts: 'var api = "/api";' + "api      =".repeat(100000) + "fetch(api + \"/x\")",
    spaces: "var abc" + " ".repeat(1 << 20) + "= 1",
  };
  for (const [k, s] of Object.entries(inputs)) {
    const t0 = Date.now();
    if (k === "headers") islandStarts(s, s.length, 256 * 1024);
    else if (k === "anchors") analyzeText(s, { budgetMs: 3000 });
    else tok(s);
    const ms = Date.now() - t0;
    assert.ok(ms < (k === "anchors" ? 3500 : 1500), k + " took " + ms + " ms");
  }
});

test("scheduler: triage, sha256 memo, per-scan budget, queue bound, close", async () => {
  let runs = 0;
  const pool = { run: (t) => { runs++; return Promise.resolve(runAstTask(t)); }, close: () => Promise.resolve() };
  const s = new AstScheduler({ astBudgetMs: 60000, astQueueMax: 2 }, { pool });
  const st = { endpoints: [{ url: "/api/a" }] };
  const a = await s.submit({ text: 'fetch("/api/a",{method:"POST"})', sha256: "aa", static: st });
  assert.strictEqual(a.status, "parsed");
  const m = await s.submit({ text: 'fetch("/api/a",{method:"POST"})', sha256: "aa", static: st });
  assert.deepStrictEqual([m.status, m.of], ["memo", "parsed"]);
  assert.strictEqual(runs, 1);
  const none = await s.submit({ text: "var x = 1;", sha256: "bb", static: { endpoints: [] } });
  assert.match(none.reason, /no request or GraphQL anchors/);
  const relay = await s.submit({ text: 'var p={operationKind:"query",name:"Q",text:"query Q { a }"}', sha256: "cc", static: null });
  assert.strictEqual(relay.gql[0].name, "Q");
  // Queue bound: the first job runs, two queue, the fourth is skipped.
  const jobs = ["d1", "d2", "d3", "d4"].map((sha) => s.submit({ text: 'fetch("/api/' + sha + '")', sha256: sha, static: st }));
  const res = await Promise.all(jobs);
  assert.match(res[3].reason, /AST queue full/);
  s.spent = 60000;
  const over = await s.submit({ text: 'fetch("/api/z")', sha256: "zz", static: st });
  assert.match(over.reason, /budget exhausted/);
  await s.close();
  assert.strictEqual((await s.submit({ text: 'fetch("/api/q")', sha256: "qq", static: st })).reason, "scan ended");
  assert.strictEqual(bodyCap({ maxBodyBytes: 3, maxJsBodyBytes: 12 }, { resourceType: "script" }), 12);
  assert.strictEqual(bodyCap({ maxBodyBytes: 3, maxJsBodyBytes: 12 }, { resourceType: "fetch", mimeType: "application/json" }), 3);
  assert.ok(!isJsRecord({ resourceType: "stylesheet", mimeType: "text/css" }));
});

function bundleWith(results) {
  const script = { requestId: "s1", url: "https://app.example.test/static/main.js", method: "GET", resourceType: "script", bodySha256: "ab", jsintel: Object.assign({ sha256: "ab" }, results) };
  const reqs = [
    script,
    { requestId: "s2", url: "https://app.example.test/static/main.js", method: "GET", resourceType: "script", jsintel: { v: 1, status: "memo", sha256: "ab", of: "parsed" } },
    { requestId: "s3", url: "https://cdn.example.test/vendor.js", method: "GET", resourceType: "script", jsintel: { v: 1, status: "skipped", reason: "no request or GraphQL anchors in the tokenizer pass" } },
    { requestId: "r1", url: "https://app.example.test/api/v2/dags/etl_daily", method: "GET", resourceType: "fetch", status: 200 },
    { requestId: "r2", url: "https://app.example.test/graphql?operationName=Viewer", method: "GET", resourceType: "fetch", status: 200 },
  ];
  return { scan: { target: "https://app.example.test/", caps: { maxJsBodyBytes: 12582912, astBudgetMs: 25000 } }, passes: [{ label: "primary", evidence: { requests: reqs } }] };
}

test("jsintel analyzer: called vs in code only, GraphQL mirror, graph claims, report block", () => {
  const r = analyzeText('class S { static getDag(e) { return request(O, { method: "GET", url: "/api/v2/dags/{dag_id}", path: { dag_id: e } }); } static del(e) { return request(O, { method: "DELETE", url: "/api/v2/dags/{dag_id}" }); } } const V = gql`query Viewer { viewer { login } }`; const M = gql`mutation Star($id: ID!) { addStar(id: $id) { ok } }`;');
  const out = jsintel.run({ bundle: bundleWith(r) });
  const f = out.facts.jsintel;
  assert.strictEqual(f.stage.status, "ran");
  assert.deepStrictEqual([f.stage.counts.parsed, f.stage.counts.memo, f.stage.counts.skipped], [1, 1, 1]);
  const get = f.endpoints.find((e) => e.method === "GET");
  const del = f.endpoints.find((e) => e.method === "DELETE");
  assert.strictEqual(get.observed, true);
  assert.strictEqual(del.observed, false, "a DELETE in code is not the observed GET");
  assert.deepStrictEqual([f.totals.called, f.totals.codeOnly], [1, 1]);
  assert.strictEqual(f.graphql.ops.find((o) => o.name === "Viewer").observed, true);
  assert.strictEqual(f.graphql.ops.find((o) => o.name === "Star").observed, false);
  // Graph: observed endpoint fuses with the traffic key; code-only gets its own INFERRED node.
  const keys = f.graph.nodes.filter((n) => n.type === "Endpoint").map((n) => n.key);
  assert.ok(keys.includes("GET app.example.test/api/v2/dags/etl_daily"), JSON.stringify(keys));
  assert.ok(keys.includes("DELETE app.example.test/api/v2/dags/{x}"), JSON.stringify(keys));
  assert.ok(f.graph.nodes.every((n) => n.type !== "Endpoint" || n.claims[0].w === 3 && n.claims[0].signal === "code-reference"));
  assert.ok(f.graph.nodes.some((n) => n.type === "Operation" && n.key === "graphql:Star"));
  assert.ok(f.graph.edges.some((e) => e.type === "calls" && e.from.type === "Script" && e.to.key === "graphql:Viewer"));
  // Claims ingest into the knowledge graph.
  const { BKG } = require("../../src/model/bkg");
  const g = new BKG();
  for (const n of f.graph.nodes) { const id = g.node(n.type, n.key, n.attrs); for (const c of n.claims) g.claim(id, Object.assign({ by: "jsintel" }, c)); }
  for (const e of f.graph.edges) { const id = g.edge(e.type, g.node(e.from.type, e.from.key), g.node(e.to.type, e.to.key)); for (const c of e.claims) g.claim(id, Object.assign({ by: "jsintel" }, c)); }
  // Report block.
  const lines = [];
  section.render((l) => lines.push(l), f);
  const txt = lines.join("\n");
  assert.match(txt, /JS code intelligence/);
  assert.match(txt, /2 \(1 called in this scan, 1 in code only\)/);
  assert.match(txt, /DELETE \/api\/v2\/dags\/\{dag_id\}\s+\(in code only\)/);
  assert.match(txt, /mutation Star\(\$id: ID!\) \{ addStar \}/);
  assert.match(txt, /1 no request or GraphQL anchors/);
  // No AST records at all: nothing printed (older bundles, report goldens).
  const empty = jsintel.run({ bundle: { scan: { target: "https://x.test/" }, passes: [{ label: "primary", evidence: { requests: [] } }] } }).facts.jsintel;
  const none = []; section.render((l) => none.push(l), empty);
  assert.deepStrictEqual(none, []);
  // NOT DETERMINED is said, not hidden.
  const nd = jsintel.run({ bundle: bundleWith({ v: 1, status: "not-determined", reason: "vendored parser unavailable: sha256 mismatch" }) }).facts.jsintel;
  const ndl = []; section.render((l) => ndl.push(l), nd);
  assert.match(ndl.join("\n"), /NOT DETERMINED: the AST stage did not run \(vendored parser unavailable: sha256 mismatch\)/);
});

test("bench fixture bundle: every TRUTH call decoded, no false positives (no Electron)", () => {
  const site = require("../fixtures/sites/bench-jsclient");
  const r = analyzeText(site.BUNDLE(), {});
  assert.strictEqual(r.status, "parsed");
  const norm = (t) => t.replace(/\{[^}]*\}/g, "{}");
  const got = new Set(r.api.map((e) => e.method + " " + norm(e.template)));
  const truth = new Set(site.TRUTH.endpoints.map((e) => e.method + " " + e.template));
  assert.deepStrictEqual(Array.from(got).sort(), Array.from(truth).sort());
  assert.deepStrictEqual(r.gql.map((g) => g.type + " " + g.name).sort(), site.TRUTH.graphql.map((g) => g.type + " " + g.name).sort());
});
