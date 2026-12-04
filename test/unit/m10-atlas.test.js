"use strict";

// v3 M10: Backend Atlas - self-contained offline HTML: CSP hashes match the
// one inline style and script, the script never uses innerHTML / eval /
// network APIs, the data block is inert and value-free, layouts are
// deterministic.

const test = require("node:test");
const assert = require("node:assert");
const crypto = require("crypto");
const { shapeOf, shapeHash } = require("../../src/protocols/shapes");
const api = require("../../src/analyzers/api");
const A = require("../../src/report/atlas");
const { forceLayout } = require("../../src/report/atlas-layout");

const KEY = "55".repeat(32);
const sh = (o) => ({ hash: shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
const EMAIL = ["jane", "corp.test"].join("@");
const req = (id, method, url, status, extra) => Object.assign({ requestId: id, method, url, status, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});

function bundle() {
  const b = { scan: { id: "s1", target: "https://shop.test/", startedAt: "2026-01-01T00:00:00Z", config: {}, authorization: { host: "shop.test", basis: "owner" } }, findings: [], passes: [
    { label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [req("1", "GET", "https://shop.test/api/me", 200, { respShape: sh({ email: EMAIL, name: "</script><script>alert(1)</script>", id: 7 }) })] } },
    { label: "guest", evidence: { role: { state: "guest", kind: "compare" }, requests: [req("2", "GET", "https://shop.test/api/me", 401, {})] } },
  ] };
  b.facts = { api: api.run({ bundle: b, facts: {} }).facts.api, decoded: { sentences: [{ id: "decoded:1", topic: "auth", status: "CONFIRMED", text: "1 operation requires authentication." }] } };
  b.graph = { schema: "rs.bkg/1", nodes: [
    { id: "Host:shop.test", type: "Host", key: "shop.test", label: "CONFIRMED", attrs: { firstParty: true } },
    { id: "Host:cdn.other.test", type: "Host", key: "cdn.other.test", label: "CONFIRMED", attrs: { firstParty: false } },
    { id: "Service:account", type: "Service", key: "account", label: "INFERRED", attrs: {} },
    { id: "Endpoint:GET shop.test/api/me", type: "Endpoint", key: "GET shop.test/api/me", label: "CONFIRMED", attrs: {} },
    { id: "Entity:User", type: "Entity", key: "User", label: "INFERRED", attrs: { fields: ["id", "email"] } },
    { id: "Entity:Order", type: "Entity", key: "Order", label: "INFERRED", attrs: {} },
  ], edges: [
    { id: "e1", type: "servedBy", from: "Endpoint:GET shop.test/api/me", to: "Host:shop.test", label: "CONFIRMED" },
    { id: "e2", type: "partOf", from: "Endpoint:GET shop.test/api/me", to: "Service:account", label: "INFERRED" },
    { id: "e3", type: "refersTo", from: "Entity:Order", to: "Entity:User", label: "INFERRED", attrs: { cardinality: "N:1" } },
  ], stats: { nodes: 6, edges: 3 } };
  return b;
}

test("atlas: CSP hashes match the inline style and script; one script, inert data block", () => {
  const html = A.renderAtlas(bundle(), {});
  const hash = (s) => "'sha256-" + crypto.createHash("sha256").update(s, "utf-8").digest("base64") + "'";
  const csp = /Content-Security-Policy" content="([^"]+)"/.exec(html)[1].replace(/&#39;|&quot;/g, "'");
  assert.ok(csp.includes("default-src 'none'"));
  assert.ok(csp.includes(hash(A.STYLE)) && csp.includes(hash(A.SCRIPT)));
  assert.strictEqual((html.match(/<script>/g) || []).length, 1, "exactly one executable inline script");
  assert.strictEqual((html.match(/<script type="application\/json"/g) || []).length, 1);
  for (const bad of ["innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "Function(", "fetch(", "XMLHttpRequest", "WebSocket", "document.write", "import("]) assert.ok(!A.SCRIPT.includes(bad), bad + " in the atlas script");
  // The data block cannot close its own script element.
  const data = html.slice(html.indexOf('id="atlas-data">') + 16, html.indexOf("</script>", html.indexOf('id="atlas-data">')));
  assert.ok(!/<\/?script/i.test(data));
  assert.strictEqual(JSON.parse(data).schema, "rs.atlas/1");
});

test("atlas data: access matrix, map with precomputed layout, entities, value-free", () => {
  const d = A.buildAtlasData(bundle(), {});
  const me = d.ops.find((o) => o.template === "/api/me");
  assert.deepStrictEqual(me.access, { session: "allow", guest: "deny" });
  assert.strictEqual(me.enforcement.required, true);
  assert.ok(me.fields["200"].some((f) => /^id: integer$/.test(f)));
  assert.ok(d.map.nodes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y)));
  assert.ok(d.map.edges.some((e) => e.from === "Service:account" && e.to === "Host:shop.test"), "service linked to the host serving its endpoints");
  assert.deepStrictEqual(d.er.edges.map((e) => e.card), ["N:1"]);
  const s = JSON.stringify(d);
  assert.ok(!s.includes(EMAIL) && !s.includes("alert(1)"));
  assert.strictEqual(A.outcome([302]), "redirect"); assert.strictEqual(A.outcome([]), "n/r"); assert.strictEqual(A.outcome([429]), "limited");
});

test("layout: deterministic, inside the box, isolated nodes on the ring", () => {
  const nodes = Array.from({ length: 12 }, (_, i) => ({ id: "n" + i }));
  const edges = [["n0", "n1"], ["n1", "n2"], ["n2", "n0"], ["n3", "n4"]].map(([from, to]) => ({ from, to }));
  const a = forceLayout(nodes, edges), b = forceLayout(nodes, edges);
  assert.deepStrictEqual(Array.from(a.entries()), Array.from(b.entries()));
  for (const p of a.values()) assert.ok(p.x >= 0 && p.x <= 1000 && p.y >= 0 && p.y <= 700);
  const t0 = Date.now(); forceLayout(Array.from({ length: 150 }, (_, i) => ({ id: "x" + i })), Array.from({ length: 300 }, (_, i) => ({ from: "x" + (i % 150), to: "x" + ((i * 7) % 150) }))); assert.ok(Date.now() - t0 < 3000, "150-node layout under 3 s");
});
