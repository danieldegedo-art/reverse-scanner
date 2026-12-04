"use strict";

// v3 M8: value-provenance graph - keyed fingerprints of consumed / produced
// values joined within a pass; patterns; value-free output.

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf, shapeHash } = require("../../src/protocols/shapes");
const VP = require("../../src/protocols/provenance-fp");
const api = require("../../src/analyzers/api");
const prov = require("../../src/analyzers/provenance");

const KEY = "77".repeat(32);
const sh = (o) => ({ hash: shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
const UUID = "5f1c3b2a-9d1e-4f7c-8b6a-0e2d4c6f8a1b";
const XSRF = "c" + "9f3b2a9d1e7f4c6b8a0e2d4c6f8a1b3d";
const CURSOR = "c_8f3b2a9d1e7f4c6b";
const STATE = "st8Qz2LmP4vK9xR1";
let n = 0, t = 1000, lastOps = null;
function req(method, url, status, extra) {
  const e = Object.assign({ requestId: String(++n), method, url, status, startedAt: (t += 10), resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});
  return e;
}
const vpReq = (url, headers) => ({ consumers: VP.consumerFps(url, headers || {}, KEY), producers: [] });

function decode() {
  const requests = [
    req("GET", "https://shop.test/api/session", 200, { respShape: sh({ ok: true }), vp: { consumers: [], producers: VP.producerFps({ "set-cookie": "XSRF-TOKEN=" + XSRF + "; Path=/\nsid=abcdefabcdef0123456789; HttpOnly" }, KEY) } }),
    req("GET", "https://shop.test/api/orders", 200, { respShape: sh({ orders: [{ id: UUID, total: 3 }], next_cursor: CURSOR, user_id: 1234 }), vp: vpReq("https://shop.test/api/orders") }),
    req("GET", "https://shop.test/api/orders/" + UUID, 200, { respShape: sh({ id: UUID }), vp: vpReq("https://shop.test/api/orders/" + UUID) }),
    req("GET", "https://shop.test/api/orders?cursor=" + CURSOR, 200, { respShape: sh({ orders: [] }), vp: vpReq("https://shop.test/api/orders?cursor=" + CURSOR) }),
    req("GET", "https://shop.test/api/items/1234", 200, { respShape: sh({ x: 1 }), vp: vpReq("https://shop.test/api/items/1234") }),
    req("POST", "https://shop.test/api/cart", 200, { reqHeaders: { "x-xsrf-token": "[REDACTED]" }, respShape: sh({ ok: true }), vp: vpReq("https://shop.test/api/cart", { "X-XSRF-TOKEN": XSRF }) }),
    req("GET", "https://idp.test/authorize?client_id=shop&state=" + STATE, 302, { resourceType: "document", vp: vpReq("https://idp.test/authorize?client_id=shop&state=" + STATE) }),
    req("GET", "https://shop.test/callback?code=zzzzzzzzzzzz&state=" + STATE, 200, { resourceType: "document", vp: vpReq("https://shop.test/callback?code=zzzzzzzzzzzz&state=" + STATE) }),
  ];
  const bundle = { scan: { target: "https://shop.test/", config: {} }, passes: [{ label: "session", evidence: { role: { state: "session", kind: "primary" }, requests } }] };
  const facts = { api: api.run({ bundle, facts: {} }).facts.api };
  lastOps = facts.api.operations;
  return prov.run({ bundle, facts }).facts.provenance;
}

test("fingerprints: consumers and producers, entropy buckets, api/version segments skipped", () => {
  const c = VP.consumerFps("https://a.test/api/articles/" + UUID + "?q=hello&page=2", { "X-CSRF-Token": XSRF, Authorization: "Bearer x" }, KEY);
  assert.deepStrictEqual(c.map((x) => x.at), ["path:2", "path:3", "query:q", "header:x-csrf-token"]);
  assert.strictEqual(c[1].bits, 128); assert.strictEqual(c[0].bits, 0, "a word is low entropy");
  assert.strictEqual(c[1].fp, VP.makeFp(KEY)(UUID), "same HMAC as the body shapes");
  const p = VP.producerFps({ Location: "https://a.test/cb?state=" + STATE + "&x=1" }, KEY);
  assert.deepStrictEqual(p.map((x) => x.at), ["location:state"]);
  assert.ok(VP.entropyBits(UUID) >= 120 && VP.entropyBits("1234") < 16);
});

test("provenance: body -> path, cursor pagination, CSRF double-submit, OAuth state; coincidences dropped", () => {
  const P = decode();
  const e = P.edges.find((x) => x.to.at === "path:3" && /orders/.test(x.to.op));
  assert.ok(e, JSON.stringify(P.edges.map((x) => [x.from, x.to])));
  assert.strictEqual(e.from.op, "GET shop.test/api/orders"); assert.strictEqual(e.from.at, "$.orders[].id"); assert.strictEqual(e.label, "CONFIRMED");
  const kinds = P.patterns.map((x) => x.kind).sort();
  assert.deepStrictEqual(kinds, ["csrf-double-submit", "cursor-pagination", "oauth-state-round-trip"]);
  assert.ok(!P.edges.some((x) => x.to.at === "path:3" && /items/.test(x.to.op)), "a low-entropy count matching an id is a coincidence");
  assert.ok(P.stats.droppedLowEntropy >= 1);
  assert.deepStrictEqual(P.sessionMints.map((m) => m.cookie), ["sid"]);
  assert.ok(P.links.some((l) => l.pointer === "#/orders/0/id" && l.slot === "path:3"));
  assert.match(P.mermaid, /^flowchart LR/);
  const s = JSON.stringify(P);
  for (const v of [UUID, XSRF, CURSOR, STATE, VP.makeFp(KEY)(UUID)]) assert.ok(!s.includes(v), "value or fingerprint leaked: " + v);
});

test("OpenAPI links: a body field that a later operation sends back as a path parameter", () => {
  const P = decode();
  const doc = require("../../src/api/openapi").buildOpenApi(lastOps, { host: "shop.test", links: P.links });
  const links = doc.paths["/api/orders"].get.responses["200"].links;
  const l = Object.values(links).find((x) => /orders~1\{orderId\}/.test(x.operationRef));
  assert.ok(l, JSON.stringify(links));
  assert.deepStrictEqual(l.parameters, { orderId: "$response.body#/orders/0/id" });
});
