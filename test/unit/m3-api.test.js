"use strict";

// v3 M3: API contract decoder - classifiers, schema-gated grouping, auth
// enforcement, pagination, limits, errors, OpenAPI 3.1 / .d.ts rendering
// (value-free, synthesized examples).

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf, parseJson } = require("../../src/protocols/shapes");
const C = require("../../src/api/contract");
const OA = require("../../src/api/openapi");
const api = require("../../src/analyzers/api");

const KEY = "11".repeat(32);
const sh = (obj) => ({ hash: require("../../src/protocols/shapes").shapeHash(shapeOf(obj, { key: KEY })), shape: shapeOf(obj, { key: KEY }) });
const EMAIL = ["jane", "corp.test"].join("@");

function bundleOf(passes) { return { scan: { target: "https://conduit.test/", config: {} }, passes }; }
function req(id, method, url, status, extra) { return Object.assign({ requestId: id, method, url, status, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {}); }

test("classifiers: style, pagination, rate limit, errors, versioning", () => {
  assert.strictEqual(C.apiStyle({ path: "/graphql", mime: "application/json" }).style, "graphql");
  assert.strictEqual(C.apiStyle({ path: "/api/x", reqShape: shapeOf({ jsonrpc: "2.0", method: "m", id: 1 }), mime: "application/json" }).style, "json-rpc");
  assert.strictEqual(C.apiStyle({ path: "/api/trpc/user.get", mime: "application/json" }).style, "trpc");
  assert.strictEqual(C.apiStyle({ path: "/rest/v1/articles", query: ["select"], mime: "application/json", respHeaderNames: ["content-range"] }).style, "postgrest");
  assert.strictEqual(C.apiStyle({ path: "/x", mime: "application/vnd.api+json" }).style, "json:api");
  assert.strictEqual(C.paginationOf([{ query: ["limit", "offset"], respShape: shapeOf({ articles: [], articlesCount: 3 }) }]).style, "offset-limit");
  assert.strictEqual(C.paginationOf([{ query: ["after"], respShape: shapeOf({ data: [], next_cursor: "x" }) }]).style, "cursor");
  assert.strictEqual(C.paginationOf([{ query: [], respShape: shapeOf({ pageInfo: { endCursor: "a", hasNextPage: true } }) }]).style, "relay-cursor");
  const rl = C.rateLimitOf([{ respHeaders: { "ratelimit-policy": "\"burst\";q=100;w=60", "x-ratelimit-remaining": "99" }, status: 200 }, { respHeaders: {}, status: 429 }]);
  assert.strictEqual(rl.policy, "\"burst\";q=100;w=60"); assert.strictEqual(rl.remainingSeen, 99); assert.strictEqual(rl.throttled, 1);
  assert.deepStrictEqual(C.errorModelOf([{ status: 422, mime: "application/problem+json", respShape: shapeOf({ type: "x", title: "y", status: 422 }) }]), ["RFC 9457 problem+json"]);
  assert.deepStrictEqual(C.errorModelOf([{ status: 422, respShape: shapeOf({ errors: [{ message: "m" }] }) }]), ["errors[] array (GraphQL / JSON:API style)"]);
  assert.deepStrictEqual(C.versioningOf([{ path: "/api/v2/users", reqHeaderNames: [], respHeaders: {} }]), ["path v2"]);
});

test("auth enforcement: CONFIRMED only when a guest is denied and a session allowed", () => {
  const a = C.authOf([{ state: "guest", status: 401, cookiesSent: [] }, { state: "session", status: 200, cookiesSent: ["sid"], authScheme: "Token" }]);
  const enf = a.find((x) => x.scheme === "enforcement").enforcement;
  assert.strictEqual(enf.required, true); assert.strictEqual(enf.label, "CONFIRMED");
  assert.ok(a.some((x) => x.scheme === "cookie" && x.cookies.includes("sid")));
  const only = C.authOf([{ state: "session", status: 200, cookiesSent: [] }]).find((x) => x.scheme === "enforcement").enforcement;
  assert.strictEqual(only.label, "UNKNOWN", "never claims auth is required from session-only traffic");
});

test("API analyzer: operations across passes, schema-gated merging, code-only INFERRED, value-free facts", () => {
  const article = (slug) => ({ article: { slug, title: "T " + slug, body: "secret text " + slug, author: { username: "jake", email: EMAIL }, createdAt: "2024-01-02T03:04:05Z", favoritesCount: 3, tagList: ["a"] } });
  const p1 = { label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [
    req("1", "GET", "https://conduit.test/api/articles/how-to-train", 200, { respShape: sh(article("how-to-train")) }),
    req("2", "GET", "https://conduit.test/api/articles/my-first-post", 200, { respShape: sh(article("my-first-post")) }),
    req("3", "GET", "https://conduit.test/api/articles/welcome-to-x", 200, { respShape: sh(article("welcome-to-x")) }),
    req("4", "GET", "https://conduit.test/api/articles?limit=10&offset=0", 200, { respShape: sh({ articles: [], articlesCount: 0 }) }),
    req("5", "GET", "https://conduit.test/api/user", 200, { respShape: sh({ user: { email: EMAIL, token: "x" } }), cookiesSent: ["sid"] }),
    req("6", "POST", "https://conduit.test/api/articles", 422, { reqShape: sh({ article: { title: "t", body: "b" } }), respShape: sh({ errors: { body: ["can't be empty"] } }), reqHeaders: { "content-type": "application/json" } }),
  ] } };
  const p2 = { label: "guest", evidence: { role: { state: "guest", kind: "compare" }, requests: [req("7", "GET", "https://conduit.test/api/user", 401, { respShape: sh({ errors: { body: ["unauthorized"] } }) })] } };
  const r = api.run({ bundle: bundleOf([p1, p2]), facts: { static: { endpoints: [{ method: "DELETE", url: "/api/articles/{EXPR}/favorite", observed: false }, { method: "GET", url: "/api/articles/feed", observed: false }] } } });
  const ops = r.facts.api.operations;
  const art = ops.find((o) => o.key === "GET conduit.test/api/articles/{article_slug}");
  assert.ok(art, ops.map((o) => o.key).join(" | "));
  assert.strictEqual(art.count, 3);
  assert.ok(ops.some((o) => o.key === "GET conduit.test/api/articles"), "the list endpoint stays separate");
  const user = ops.find((o) => o.key === "GET conduit.test/api/user");
  assert.deepStrictEqual(user.statusByState, { session: [200], guest: [401] });
  assert.strictEqual(user.auth.find((a) => a.scheme === "enforcement").enforcement.label, "CONFIRMED");
  const list = ops.find((o) => o.key === "GET conduit.test/api/articles");
  assert.strictEqual(list.pagination.style, "offset-limit");
  const post = ops.find((o) => o.key === "POST conduit.test/api/articles");
  assert.ok(post.request && post.responses["422"] && post.errors.length);
  const codeOnly = ops.filter((o) => o.codeOnly).map((o) => o.key);
  assert.ok(codeOnly.some((k) => /feed/.test(k)) && codeOnly.every((k) => !/how-to-train/.test(k)));
  const ser = JSON.stringify(r.facts.api);
  for (const v of [EMAIL, "jake", "how-to-train", "secret text", "can't be empty"]) assert.ok(!ser.includes(v), v + " leaked into facts.api");
  assert.ok(r.facts.api.graph.attrs.some((a) => a.name === "authRequired" && a.value === true));
});

test("OpenAPI 3.1 + .d.ts: structure, path params named, examples synthesized (no observed values)", () => {
  const ops = api.run({ bundle: bundleOf([{ label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [
    req("1", "GET", "https://conduit.test/api/profiles/[REDACTED:handle:len=4]", 200, { respShape: sh({ profile: { username: "jake", bio: "I work at statefarm", following: false } }) }),
    req("2", "GET", "https://conduit.test/api/users/42/orders/[REDACTED:uuid-v4:len=36]", 200, { respShape: sh({ id: 9007199254740993, total: 12.5, email: EMAIL }) }),
  ] } }]), facts: {} }).facts.api.operations;
  const doc = OA.buildOpenApi(ops, { host: "conduit.test", scanId: "s1" });
  assert.strictEqual(doc.openapi, "3.1.0");
  assert.match(doc.info.title, /reconstructed, not official/);
  const paths = Object.keys(doc.paths);
  assert.ok(paths.includes("/api/profiles/{profileHandle}"), paths.join(", "));
  assert.ok(paths.includes("/api/users/{userId}/orders/{orderId}"), paths.join(", "));
  const op = doc.paths["/api/users/{userId}/orders/{orderId}"].get;
  assert.deepStrictEqual(op.parameters.filter((p) => p.in === "path").map((p) => [p.name, p.schema.type, p.schema.format || null]), [["userId", "integer", null], ["orderId", "string", "uuid"]]);
  const schema = op.responses["200"].content["application/json"].schema;
  assert.strictEqual(schema.properties.email.format, "email");
  assert.strictEqual(schema.properties.id.format, "int64");
  const ex = op.responses["200"].content["application/json"].example;
  assert.strictEqual(ex.email, "user@example.com");
  const all = JSON.stringify(doc) + OA.toTypeScript(ops);
  for (const v of [EMAIL, "jake", "statefarm", "9007199254740993"]) assert.ok(!all.includes(v), v + " leaked into an export");
  assert.match(OA.toTypeScript(ops), /export type GET__api_users_By_orders_ByResponse200 = \{/);
});

test("third-party APIs are out of scope: integration facts only, no schemas, not in OpenAPI paths", () => {
  const r = api.run({ bundle: bundleOf([{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, requests: [
    req("1", "POST", "https://api.stripe.test/v1/payment_intents", 200, { respShape: sh({ id: "pi_x", client_secret: "y", amount: 999 }) }),
    req("2", "GET", "https://conduit.test/api/tags", 200, { respShape: sh({ tags: ["a"] }) }),
  ] } }]), facts: {} });
  const third = r.facts.api.operations.find((o) => o.host === "api.stripe.test");
  assert.ok(third.outOfScope && third.responses["200"].shape === null);
  const doc = OA.buildOpenApi(r.facts.api.operations, { host: "conduit.test" });
  assert.ok(!Object.keys(doc.paths).some((p) => /payment_intents/.test(p)));
  assert.strictEqual(doc["x-rs-out-of-scope"][0].host, "api.stripe.test");
  assert.ok(!JSON.stringify(doc).includes("client_secret"));
});

test("authorization v2: host must match; an expired authorization refuses the scan", () => {
  const { checkAuthorization } = require("../../src/engine/authorization");
  const now = Date.parse("2026-06-15T12:00:00Z");
  assert.strictEqual(checkAuthorization({ host: "conduit.test", acknowledged: true }, "conduit.test", now), null);
  assert.strictEqual(checkAuthorization({ host: "other.test", acknowledged: true }, "conduit.test", now).error, "authorization-required");
  assert.strictEqual(checkAuthorization({ host: "conduit.test", acknowledged: true, expires: "2026-06-14" }, "conduit.test", now).error, "authorization-expired");
  assert.strictEqual(checkAuthorization({ host: "conduit.test", acknowledged: true, expires: "2026-06-15" }, "conduit.test", now), null, "valid through the end of the expiry day");
  assert.strictEqual(checkAuthorization({ host: "conduit.test", acknowledged: true, expires: "junk" }, "conduit.test", now).error, "authorization-required");
});

test("scope lock: cross-domain hosts with first-party evidence are suggested, never added", () => {
  const { suggestFirstParty } = require("../../src/api/scope-suggest");
  const target = new URL("https://conduit.test/");
  const fp = (h) => h === "conduit.test";
  const s = (host, extra) => Object.assign({ host, state: "session", respHeaders: {}, cookiesSent: [], authScheme: null }, extra || {});
  const out = suggestFirstParty([
    s("api.conduitapi.io", { respHeaders: { "access-control-allow-origin": "https://conduit.test", "access-control-allow-credentials": "true" }, authScheme: "Bearer" }),
    s("edge.conduit-cdn.net", { cookiesSent: ["sid"] }),
    s("api.stripe.com", { respHeaders: { "access-control-allow-origin": "https://conduit.test", "access-control-allow-credentials": "true" } }),
    s("random.example", { cookiesSent: ["x"] }),
    s("conduit.test"),
  ], target, new Set(), fp);
  assert.deepStrictEqual(out.map((x) => [x.host, x.strength]), [["api.conduitapi.io", "strong"], ["edge.conduit-cdn.net", "weak"]]);
  assert.match(out[0].note, /not added to the scope/);
  // The analyzer keeps them third-party (out of scope) and lists the suggestion.
  const r = api.run({ bundle: bundleOf([{ label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [
    req("1", "GET", "https://api.conduitapi.io/v1/me", 200, { respHeaders: { "access-control-allow-origin": "https://conduit.test", "access-control-allow-credentials": "true" }, reqHeaders: { authorization: "Bearer [REDACTED:jwt:len=10]" }, respShape: sh({ id: 1 }) }),
  ] } }]), facts: {} });
  assert.strictEqual(r.facts.api.suggestedFirstParty[0].host, "api.conduitapi.io");
  assert.ok(r.facts.api.operations[0].outOfScope, "a suggestion does not change the scope");
});
