"use strict";

// v3 M5 A0: quick fixes in the tokenizer path, each reproducing the failing
// case measured in docs/research/v3/06 (B1-B3, B7) plus the vendored-parser
// loader. Pure: no Electron, no filesystem writes.

const test = require("node:test");
const assert = require("node:assert");
const { tokenize } = require("../../src/analyzers/js/tokenizer");
const { extract } = require("../../src/analyzers/js/extractors");
const { chunkUrls } = require("../../src/analyzers/js/chunkeval");
const { parseDocument, isGqlDocStart } = require("../../src/analyzers/js/graphql-doc");

const run = (src) => extract(src, tokenize(src), {});
const ep = (st, url) => st.endpoints.find((e) => e.url === url);

test("B1: GraphQL documents in escaped minified literals (_taggedTemplateLiteral)", () => {
  // Dagster: "\n" is two characters in the raw literal; the old regex saw no document.
  const st = run('var t=(0,r._)(["\\n  query RunsRoot($limit: Int, $filter: RunsFilter!) {\\n    pipelineRunsOrError(limit: $limit) { __typename }\\n  }\\n"]);');
  const op = st.graphql.ops.find((o) => o.name === "RunsRoot");
  assert.ok(op, JSON.stringify(st.graphql));
  assert.strictEqual(op.type, "query");
  assert.strictEqual(op.root, "pipelineRunsOrError");
  assert.deepStrictEqual(op.vars, ["limit:Int", "filter:RunsFilter!"]);
});

test("fragment duplicates are counted once and never consume the per-file cap", () => {
  const frag = '"\\n  fragment RunFrag on Run { id status }\\n"';
  const src = Array.from({ length: 50 }, (_, i) => "var d" + i + '=["\\n  query Q' + i + ' { run { ...RunFrag } }\\n", ' + frag + "];").join("\n");
  const st = run(src);
  assert.strictEqual(st.graphql.ops.filter((o) => o.name === "RunFrag").length, 1);
  assert.strictEqual(st.graphql.ops.length, 51);
  assert.strictEqual(st.graphql.duplicates, 49);
  assert.strictEqual(st.graphql.ops.find((o) => o.name === "RunFrag").on, "Run");
});

test("B3: per-file caps are disclosed in stats.dropped (no silent truncation)", () => {
  const src = Array.from({ length: 3100 }, (_, i) => 'fetch("/api/item' + i + '/x");').join("\n");
  const st = run(src);
  assert.strictEqual(st.endpoints.length, 3000);
  assert.strictEqual(st.stats.dropped.endpoints, 100);
  const g = run(Array.from({ length: 650 }, (_, i) => 'var q' + i + '="query Op' + i + ' { a }";').join("\n"));
  assert.strictEqual(g.graphql.ops.length, 600);
  assert.strictEqual(g.stats.dropped.graphql, 50);
});

test("B2: relative api/... paths (no leading slash) with lexicon or call context", () => {
  const st = run('ff(we("ajax-api/2.0/mlflow/experiments/search"),{method:"POST",body:{x:1}}); x({url:"lab/workspaces"}); t("common/save"); require("lodash/fp"); fetch("api/sessions");');
  assert.ok(ep(st, "ajax-api/2.0/mlflow/experiments/search"));
  assert.ok(ep(st, "lab/workspaces"), "url: property context");
  assert.ok(ep(st, "api/sessions"));
  assert.ok(!ep(st, "common/save"), "i18n keys are not endpoints");
  assert.ok(!ep(st, "lodash/fp"), "module specifiers are not endpoints");
});

test("fetch(url, {method}) and wrapper(helper(url), {method}): method found after the URL", () => {
  const st = run('ff(we("ajax-api/2.0/mlflow/runs/delete"),{method:"POST"}); fetch("/api/items", { method: "DELETE" }); var d = { url: "/api/orders", method: "PUT" };');
  assert.strictEqual(ep(st, "ajax-api/2.0/mlflow/runs/delete").method, "POST");
  assert.strictEqual(ep(st, "/api/items").method, "DELETE");
  assert.strictEqual(ep(st, "/api/orders").method, "PUT");
  const plain = run('fetch("/api/list"); other("/api/other", {method:"PATCH"}, {method:"POST"});');
  assert.strictEqual(ep(plain, "/api/list").method, "GET?", "fetch without init stays a default GET");
});

test("${API_URL} template literals: base named, path placeholders named", () => {
  const st = run("const u = `${API_URL}/users/${user.userId}/orders`; fetch(`/api/dags/${dagId}/runs/${e}`);");
  const a = ep(st, "/users/{user_id}/orders");
  assert.ok(a, JSON.stringify(st.endpoints));
  assert.strictEqual(a.base, "{API_URL}");
  assert.ok(ep(st, "/api/dags/{dag_id}/runs/{EXPR}"), JSON.stringify(st.endpoints));
});

test("axios baseURL is joined to member calls of the same file (single base only)", () => {
  const st = run('const c = axios.create({ baseURL: "https://api.example.com/v1" }); c.get("/me"); c.post("/orders"); fetch("/other");');
  assert.strictEqual(ep(st, "/me").base, "https://api.example.com/v1");
  assert.strictEqual(ep(st, "/orders").method, "POST");
  assert.ok(!ep(st, "/other").base, "fetch() is not an axios member call");
  const two = run('axios.create({ baseURL: "/a" }); axios.create({ baseURL: "/b" }); c.get("/me");');
  assert.ok(!ep(two, "/me").base, "ambiguous base is not joined");
});

test("B7: webpack 5 chunk maps (ternary chain, named + hash maps, hash-only)", () => {
  const tern = chunkUrls('n.u=e=>7340===e?"static/js/7340.27a16a3f.chunk.js":9122===e?"static/js/9122.107dc2b2.chunk.js":void 0,n.miniCssF=e=>"static/css/"+e+".css";');
  assert.deepStrictEqual(tern.chunks.filter((c) => /\.js$/.test(c)), ["static/js/7340.27a16a3f.chunk.js", "static/js/9122.107dc2b2.chunk.js"]);
  const named = chunkUrls('__webpack_require__.u = function(e){return "static/js/" + ({12:"vendors",13:"main"}[e]||e) + "." + {12:"abc",13:"def",14:"ghi"}[e] + ".chunk.js"};');
  assert.deepStrictEqual(named.chunks, ["static/js/vendors.abc.chunk.js", "static/js/main.def.chunk.js", "static/js/14.ghi.chunk.js"]);
  const hash = chunkUrls('r.u=function(e){return""+e+"."+{10:"aaa",11:"bbb"}[e]+".js"},r.x=1;r.e(10)');
  assert.deepStrictEqual(hash.chunks, ["10.aaa.js", "11.bbb.js"]);
  // Anything outside the restricted grammar is refused, never evaluated.
  assert.deepStrictEqual(chunkUrls("r.u=e=>alert(e)").chunks, []);
  assert.deepStrictEqual(chunkUrls('r.u=e=>"a/"+window.x+".js";r.e(1)').chunks, []);
  // The extractor's manifest uses it.
  const st = run('n.u=e=>7340===e?"static/js/7340.27a16a3f.chunk.js":void 0;');
  assert.ok(st.manifest && st.manifest.chunks.includes("static/js/7340.27a16a3f.chunk.js"));
});

test("GraphQL document parser: variables, roots, fragments, type conditions; values dropped", () => {
  const d = parseDocument('query Q($f: Filter!, $ids: [ID!]!) { search(filter: {name: "SECRET-VALUE"}, ids: $ids) { ... on User { id name } ...F } }\nfragment F on Thing { id }\nmutation M { save(x: 1) { ok } }');
  assert.deepStrictEqual(d.defs.map((x) => x.type + " " + x.name), ["query Q", "fragment F", "mutation M"]);
  assert.deepStrictEqual(d.defs[0].vars, [{ name: "f", type: "Filter!" }, { name: "ids", type: "[ID!]!" }]);
  assert.deepStrictEqual(d.typeFields.User, ["id", "name"]);
  assert.deepStrictEqual(d.typeFields.Mutation, ["save"]);
  assert.ok(!JSON.stringify(d).includes("SECRET-VALUE"));
  assert.ok(isGqlDocStart("\n  # c\n  mutation X {"));
  assert.ok(!isGqlDocStart("querying is fun"));
});

test("ReDoS: the new matchers stay linear on 1 MB adversarial input", () => {
  const { lex } = require("../../src/analyzers/js/graphql-doc");
  const inputs = {
    method: "fetch(\"/api/x\"," + "{".repeat(1 << 20),
    chunk: "r.u=e=>" + "1===e?\"a\":".repeat(100000),
    vite: "__vite__mapDeps=(i)=>[" + "\"a\"".repeat(300000),
    gql: "query Q { " + "a(".repeat(300000),
    tpl: "`" + "${a}/".repeat(150000) + "`",
  };
  for (const [k, s] of Object.entries(inputs)) {
    const t0 = process.hrtime.bigint();
    if (k === "chunk") chunkUrls(s);
    else if (k === "gql") { lex(s, 40000); parseDocument(s); }
    else run(s);
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    // Full extraction runs ~20 passes; the per-pattern budget is 50 ms.
    assert.ok(ms < (k === "chunk" || k === "gql" ? 50 : 1500), k + " took " + ms.toFixed(1) + " ms");
  }
});

test("A9: Workbox precache entries, runtime routes and strategies (bounded, reported)", () => {
  const { bundleManifest } = require("../../src/analyzers/js/extractors");
  const sw = 'importScripts("workbox-sw.js");workbox.precaching.precacheAndRoute([{revision:"3f2a",url:"/index.html"},{revision:null,url:"/assets/app.1a2b3c.js"},{"revision":"9a","url":"/assets/app.4d5e.css"}]);workbox.routing.registerRoute(/\\/api\\/v1\\/.*/,new workbox.strategies.NetworkFirst({cacheName:"api"}));workbox.routing.registerRoute("/feed.json",new workbox.strategies.StaleWhileRevalidate());';
  const m = bundleManifest(sw, {});
  assert.ok(m.kinds.includes("Workbox"));
  assert.deepStrictEqual(m.chunks, ["/assets/app.1a2b3c.js", "/assets/app.4d5e.css"]);
  assert.deepStrictEqual(m.workbox, { precache: 3, routes: ["regex /api/v1/.*", "/feed.json"], strategies: { NetworkFirst: 1, StaleWhileRevalidate: 1 } });
  const t0 = Date.now();
  bundleManifest("precacheAndRoute([" + "{url:".repeat(200000), {});
  bundleManifest("workbox-" + "registerRoute(/".repeat(70000), {});
  assert.ok(Date.now() - t0 < 200, "adversarial Workbox inputs stay linear");
  // Aggregated by the jsintel analyzer and printed in its report block.
  const bundle = { scan: { target: "https://a.test/" }, passes: [{ label: "primary", evidence: { requests: [{ requestId: "w1", url: "https://a.test/sw.js", resourceType: "script", static: { manifest: m } }] } }] };
  const f = require("../../src/analyzers/jsintel").run({ bundle }).facts.jsintel;
  assert.strictEqual(f.workbox.precache, 3);
  const lines = []; require("../../src/report/jsintel-section").render((l) => lines.push(l), f);
  assert.match(lines.join("\n"), /Service worker \(Workbox\) in 1 script\(s\): 3 precache entries; strategies NetworkFirst x1, StaleWhileRevalidate x1; runtime routes: regex \/api\/v1\/\.\*  \/feed\.json\./);
});

test("vendored acorn loads only after sha256 verification; tampering = NOT DETERMINED", () => {
  const { loadParser } = require("../../src/analyzers/js/ast/vendor-acorn");
  const p = loadParser();
  assert.ok(p.ok, p.reason);
  assert.match(p.version, /^acorn 8\.19\.0 \+ acorn-walk 8\.3\.5$/);
  assert.strictEqual(p.acorn.parse("let a = 1", { ecmaVersion: "latest" }).body[0].type, "VariableDeclaration");
  const tampered = loadParser({ readText: () => "module.exports = { parse() { return 1; } };", expected: () => ({ sha256: require("crypto").createHash("sha256").update("x").digest("hex") }) });
  assert.strictEqual(tampered.ok, false);
  assert.match(tampered.reason, /sha256 mismatch/);
  const missing = loadParser({ readText: () => null });
  assert.strictEqual(missing.ok, false);
});
