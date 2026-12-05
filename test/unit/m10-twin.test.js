"use strict";

// v3 M10 extension (D10): the digital twin serves the decoded API with
// synthesized values only, on loopback, and enforces the decoded auth.

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf, shapeHash } = require("../../src/protocols/shapes");
const api = require("../../src/analyzers/api");
const OA = require("../../src/api/openapi");
const { createTwin } = require("../../tools/twin");

const KEY = "88".repeat(32);
const sh = (o) => ({ hash: shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
const EMAIL = ["real", "person.test"].join("@");
const req = (id, method, url, status, extra) => Object.assign({ requestId: id, method, url, status, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});

test("twin: synthesized responses, literal routes first, decoded auth enforced, 404 otherwise", async () => {
  const bundle = { scan: { target: "https://shop.test/", config: {} }, passes: [
    { label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [
      req("1", "GET", "https://shop.test/api/me", 200, { respShape: sh({ email: EMAIL, id: 7 }), cookiesSent: ["sid"] }),
      req("2", "GET", "https://shop.test/api/orders/1001", 200, { respShape: sh({ id: 1001, total: 9.5 }) }),
      req("3", "GET", "https://shop.test/api/orders/recent", 200, { respShape: sh({ orders: [] }) }),
    ] } },
    { label: "guest", evidence: { role: { state: "guest", kind: "compare" }, requests: [req("4", "GET", "https://shop.test/api/me", 401, { respShape: sh({ error: "login required" }) })] } },
  ] };
  const doc = OA.buildOpenApi(api.run({ bundle, facts: {} }).facts.api.operations, { host: "shop.test" });
  const srv = createTwin(doc);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + srv.address().port;
  try {
    const anon = await fetch(base + "/api/me");
    assert.strictEqual(anon.status, 401);
    const me = await fetch(base + "/api/me", { headers: { cookie: "sid=x" } });
    assert.strictEqual(me.status, 200);
    assert.match(me.headers.get("x-rs-twin"), /synthesized/);
    const body = await me.json();
    assert.strictEqual(body.email, "user@example.com", "a synthesized example, never the observed value");
    assert.ok(!JSON.stringify(body).includes(EMAIL));
    assert.deepStrictEqual(Object.keys(await (await fetch(base + "/api/orders/recent")).json()), ["orders"], "the literal route wins over /orders/{id}");
    assert.ok("total" in await (await fetch(base + "/api/orders/42")).json());
    assert.strictEqual((await fetch(base + "/api/unknown")).status, 404);
  } finally { srv.close(); }
});
