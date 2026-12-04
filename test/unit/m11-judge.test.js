"use strict";

// v3 M11: bench judge (metrics + judged claim families), CI ratchet and
// calibration pooling - pure, on a synthetic decode.

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf, shapeHash } = require("../../src/protocols/shapes");
const api = require("../../src/analyzers/api");
const { judge, checkThresholds, pool } = require("../bench/judge");

const KEY = "44".repeat(32);
const sh = (o) => ({ hash: shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
const req = (id, method, url, status, extra) => Object.assign({ requestId: id, method, url, status, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});
const art = (slug) => sh({ article: { slug, title: "t", author: { username: "u" } } });

function decode() {
  const bundle = { scan: { target: "https://b.test/", config: {} }, passes: [
    { label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [
      req("1", "GET", "https://b.test/api/articles/one-slug-here", 200, { respShape: art("one-slug-here") }),
      req("2", "GET", "https://b.test/api/articles/two-slug-here", 200, { respShape: art("two-slug-here") }),
      req("2b", "GET", "https://b.test/api/articles/third-slug-here", 200, { respShape: art("third-slug-here") }),
      req("3", "GET", "https://b.test/api/articles?limit=10&offset=0", 200, { respShape: sh({ articles: [], articlesCount: 1 }) }),
      req("4", "GET", "https://b.test/api/user", 200, { respShape: sh({ user: { id: 1 } }) }),
      req("5", "GET", "https://b.test/api/extra", 200, { respShape: sh({ x: 1 }) }),
    ] } },
    { label: "guest", evidence: { role: { state: "guest", kind: "compare" }, requests: [req("6", "GET", "https://b.test/api/user", 401, {})] } },
  ] };
  bundle.facts = { api: api.run({ bundle, facts: {} }).facts.api };
  bundle.graph = { nodes: [{ type: "Entity", key: "Article", label: "INFERRED" }, { type: "Entity", key: "Ghost", label: "INFERRED" }, { type: "Technology", key: "nextjs", label: "CONFIRMED" }], edges: [] };
  return bundle;
}
const TRUTH = {
  endpoints: [
    { method: "GET", template: "/api/articles", exercisedBy: "load" },
    { method: "GET", template: "/api/articles/{slug}", exercisedBy: "load" },
    { method: "GET", template: "/api/user", exercisedBy: "load", auth: "required" },
    { method: "GET", template: "/api/tags", exercisedBy: "load" },
  ],
  fields: { "GET /api/articles/{slug}": ["$.article.slug", "$.article.title", "$.article.author.username", "$.article.body"] },
  pagination: { "GET /api/articles": "offset-limit" },
  apiStyle: "rest-json",
  entities: ["Article", "User"],
  technologies: ["nextjs"],
};

test("judge: endpoint P/R, fields, pagination, families", () => {
  const j = judge(decode(), TRUTH, { host: "b.test" });
  assert.strictEqual(j.metrics.endpoints.tp, 3);
  assert.strictEqual(j.metrics.endpoints.predicted, 4);
  assert.strictEqual(j.metrics.endpoints.precision, 0.75);
  assert.strictEqual(j.metrics.endpoints.recallExercised, 0.75);
  assert.strictEqual(j.metrics.fields.recall, 0.75);
  assert.strictEqual(j.metrics.pagination.accuracy, 1);
  assert.deepStrictEqual(j.families["template-merge"], { tp: 1, fp: 0 });
  assert.deepStrictEqual(j.families["auth-enforcement"], { tp: 1, fp: 0 });
  assert.deepStrictEqual(j.families["schema-field"], { tp: 3, fp: 0 });
  assert.deepStrictEqual(j.families["entity"], { tp: 1, fp: 1 });
  assert.strictEqual(j.metrics.entities.precision, 0.5);
  assert.deepStrictEqual(j.families["technology"], { tp: 1, fp: 0 });
  assert.strictEqual(j.families["api-style"].fp, 0);
});

test("ratchet: metrics below a minimum fail; underGeneralized is a maximum; absent metrics are skipped", () => {
  const m = { endpoints: { f1: 0.9, underGeneralized: 1 }, fields: { recall: 0.95 } };
  const f = checkThresholds(m, { "endpoints.f1": 0.95, "endpoints.underGeneralized": 0, "fields.recall": 0.9, "services.ari": 0.8, _comment: "x" });
  assert.deepStrictEqual(f, ["endpoints.f1 = 0.9 < 0.95", "endpoints.underGeneralized = 1 > 0"]);
});

test("pool: CONFIRMED allowed only with Wilson LB >= 0.95 over >= 73 judged claims", () => {
  const p = pool([{ bench: "a", families: { x: { tp: 80, fp: 0 }, y: { tp: 10, fp: 0 }, z: { tp: 70, fp: 10 } } }, { bench: "b", families: { x: { tp: 20, fp: 0 } } }]);
  assert.strictEqual(p.x.allowConfirmed, true); assert.deepStrictEqual(p.x.benches, ["a", "b"]);
  assert.strictEqual(p.y.allowConfirmed, false); assert.match(p.y.note, /insufficient/);
  assert.strictEqual(p.z.allowConfirmed, false); assert.match(p.z.note, /below/);
});
