"use strict";

// v3 M9 exports hub: Postman 2.1, AsyncAPI 3.0, CycloneDX 1.7 (SBOM + SaaS
// BOM), bkg.json - structure and the value-free property.

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf } = require("../../src/protocols/shapes");
const { buildExports } = require("../../src/exports");
const api = require("../../src/analyzers/api");

const KEY = "33".repeat(32);
const sh = (o) => ({ hash: require("../../src/protocols/shapes").shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
const EMAIL = ["jane", "corp.test"].join("@");
const req = (id, method, url, status, extra) => Object.assign({ requestId: id, method, url, status, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});

function fixture() {
  const passes = [{ label: "session", evidence: { role: { state: "session", kind: "primary" }, requests: [
    req("1", "GET", "https://shop.test/api/users/42", 200, { respShape: sh({ id: 42, email: EMAIL, name: "Jane Roe" }), reqHeaders: { authorization: "Bearer [REDACTED:jwt:len=200]" } }),
    req("2", "POST", "https://shop.test/api/orders", 201, { reqShape: sh({ sku: "SECRET-SKU-1", qty: 3 }), respShape: sh({ id: 9, total: 12.5 }), reqHeaders: { "content-type": "application/json" } }),
    req("3", "POST", "https://api.stripe.test/v1/payment_intents", 200, { respShape: sh({ client_secret: "pi_123_secret_456" }) }),
  ], channels: [{ url: "wss://rt.shop.test/socket?token=[REDACTED]", kind: "websocket", sent: 2, received: 5, keys: ["type", "orderId", EMAIL], decoded: { records: [{ event: "order.updated", dir: "received", shape: shapeOf({ orderId: 1, status: "paid" }, { key: KEY }) }, { event: EMAIL, dir: "received" }] } }] } }];
  const bundle = { schema: "rs.bundle/2", scan: { id: "scan-1", target: "https://shop.test/", startedAt: "2026-01-01T00:00:00Z", authorization: { host: "shop.test", basis: "owner", scope: { registrableDomain: "shop.test" } } }, tool: { version: "3.0.0" }, passes, findings: [], facts: {} };
  bundle.facts.api = api.run({ bundle, facts: {} }).facts.api;
  bundle.facts.static = { libraries: [{ name: "jquery", version: "3.4.1", via: ["filename"], vulns: [{ severity: "medium", cve: ["CVE-2020-11022"], summary: "XSS in htmlPrefilter", cwe: ["CWE-79"] }] }] };
  bundle.graph = { schema: "rs.bkg/1", nodes: [
    { id: "Host:api.stripe.test", type: "Host", key: "api.stripe.test", label: "CONFIRMED", attrs: { firstParty: false } },
    { id: "Host:shop.test", type: "Host", key: "shop.test", label: "CONFIRMED", attrs: { firstParty: true } },
    { id: "Technology:nextjs", type: "Technology", key: "nextjs", label: "CONFIRMED", attrs: { layer: "frontend", version: "14.2.3" } },
  ], edges: [], stats: {} };
  return bundle;
}

test("exports hub writes Postman, AsyncAPI, CycloneDX and bkg.json, all value-free", () => {
  const { files, errors } = buildExports(fixture());
  assert.deepStrictEqual(errors, []);
  assert.deepStrictEqual(Object.keys(files).sort(), ["asyncapi.json", "bkg.json", "bom.cdx.json", "postman.json"]);
  const all = JSON.stringify(files);
  for (const v of [EMAIL, "Jane Roe", "SECRET-SKU-1", "pi_123_secret_456", "client_secret"]) assert.ok(!all.includes(v), v + " leaked into an export");
});

test("Postman 2.1: first-party only, named path variables, synthesized bodies, token placeholder", () => {
  const pm = buildExports(fixture()).files["postman.json"];
  assert.strictEqual(pm.info.schema, "https://schema.getpostman.com/json/collection/v2.1.0/collection.json");
  assert.match(pm.info.name, /reconstructed, not official/);
  assert.deepStrictEqual(pm.item.map((f) => f.name), ["shop.test"], "third-party (out of scope) host left out");
  const get = pm.item[0].item.find((i) => i.request.method === "GET");
  assert.deepStrictEqual(get.request.url.path, ["api", "users", ":userId"]);
  assert.strictEqual(get.request.url.variable[0].value, "");
  assert.ok(get.request.header.some((h) => h.value === "Bearer {{token}}"));
  const post = pm.item[0].item.find((i) => i.request.method === "POST");
  assert.deepStrictEqual(Object.keys(JSON.parse(post.request.body.raw)).sort(), ["qty", "sku"]);
  assert.ok(pm.variable.some((v) => v.key === "base_shop_test" && v.value === "https://shop.test"));
});

test("AsyncAPI 3.0: servers, channels, named messages with payload schemas; unsafe names dropped", () => {
  const a = buildExports(fixture()).files["asyncapi.json"];
  assert.strictEqual(a.asyncapi, "3.0.0");
  const [sk] = Object.keys(a.servers);
  assert.strictEqual(a.servers[sk].protocol, "wss");
  const ch = Object.values(a.channels)[0];
  assert.strictEqual(ch.address, "/socket");
  assert.deepStrictEqual(Object.values(ch.messages).map((m) => m.name), ["order.updated"]);
  assert.deepStrictEqual(Object.keys(Object.values(ch.messages)[0].payload.properties).sort(), ["orderId", "status"]);
  assert.ok(Object.values(a.operations).some((op) => op.action === "receive") && Object.values(a.operations).some((op) => op.action === "send"));
});

test("CycloneDX 1.7: libraries with purl + vulnerabilities, technologies, third-party services", () => {
  const c = buildExports(fixture()).files["bom.cdx.json"];
  assert.strictEqual(c.bomFormat, "CycloneDX"); assert.strictEqual(c.specVersion, "1.7");
  assert.match(c.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const jq = c.components.find((x) => x.name === "jquery");
  assert.strictEqual(jq.purl, "pkg:npm/jquery@3.4.1");
  assert.strictEqual(c.vulnerabilities[0].id, "CVE-2020-11022"); assert.deepStrictEqual(c.vulnerabilities[0].cwes, [79]);
  assert.ok(c.components.some((x) => x.name === "nextjs" && x.version === "14.2.3"));
  assert.deepStrictEqual(c.services.map((s) => s.name), ["stripe.test"]);
  assert.strictEqual(c.services[0]["x-trust-boundary"], true);
  assert.ok(c.dependencies[0].dependsOn.includes("host:stripe.test"));
});

test("disclosure draft: only medium+ findings with evidence; never claims it was sent; value-free", () => {
  const { buildDisclosure, reportable } = require("../../src/exports/disclosure");
  const { makeFinding } = require("../../src/model/finding");
  const b = fixture();
  b.scan.authorization.programUrl = "https://hackerone.example/shop";
  b.scan.authorization.expires = "2027-01-31";
  b.facts.posture = { metadata: { files: [{ kind: "security.txt", present: true, contact: true, expires: "2027-06-01", expired: false, policy: true }] } };
  b.findings = [
    makeFinding({ analyzer: "x@1", rule: "x.a", category: "cors", severity: "high", confidence: "confirmed", title: "Credentialed CORS reflects any origin on /api/users/{int}", detail: "ACAO mirrors Origin with credentials", evidence: [{ t: "req", pass: "session", id: "1" }], fingerprint: "a" }),
    makeFinding({ analyzer: "x@1", rule: "x.b", category: "headers", severity: "low", confidence: "confirmed", title: "Low thing", evidence: [{ t: "req", pass: "session", id: "1" }], fingerprint: "b" }),
    makeFinding({ analyzer: "x@1", rule: "x.c", category: "coverage", severity: "medium", confidence: "unknown", title: "Gap", fingerprint: "c" }),
  ];
  assert.deepStrictEqual(reportable(b).map((f) => f.rule), ["x.a"]);
  const d = buildDisclosure(b);
  assert.match(d, /DRAFT/); assert.match(d, /The tool never sends it/);
  assert.match(d, /security\.txt \(RFC 9116\): present with a Contact field, expires 2027-06-01; it links a Policy/);
  assert.match(d, /hackerone\.example\/shop/);
  assert.match(d, /\*\*\[HIGH \/ confirmed\]\*\* Credentialed CORS/);
  assert.match(d, /No request was replayed, modified, fuzzed or guessed/);
  assert.match(d, /## Evidence\n- E1 \(session\)/);
  assert.ok(!d.includes("Low thing") && !d.includes(EMAIL));
  assert.ok(buildExports(b).files["disclosure-draft.md"]);
});

test("exports hub prefers the protocol decoders' AsyncAPI and writes their partial GraphQL SDL", () => {
  const b = fixture();
  b.facts.protocols = { realtime: { asyncapi: { asyncapi: "3.0.0", info: { title: "rt", version: "observed" }, channels: { x: { address: "/socket.io/" } } } }, graphql: { sdl: "# schema.partial.graphql\ntype Query {\n  me: User\n}\n" } };
  const { files } = buildExports(b);
  assert.strictEqual(files["asyncapi.json"].info.title, "rt");
  assert.ok(files["asyncapi.json"].info["x-rs-provenance"]);
  assert.match(files["schema.partial.graphql"], /type Query/);
});
