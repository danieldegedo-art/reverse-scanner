"use strict";

// v3 M11 Docker bench (D11) without Docker: the tap-based scoring and the
// OpenAPI-document decoder whose path templates name dynamic segments.

const test = require("node:test");
const assert = require("node:assert");
const { score, covers, specTemplates } = require("../bench/docker/run.js");
const reg = require("../../src/protocols/registry");
const api = require("../../src/analyzers/api");

test("tap scoring: coverage, template precision, spec P/R gated on exercised calls", () => {
  const ops = [{ method: "GET", template: "/api/v3/pet/{petId}" }, { method: "GET", template: "/api/v3/store/inventory" }, { method: "GET", template: "/api/v3/ghost" }].map((o) => Object.assign({ firstParty: true, codeOnly: false, host: "h" }, o));
  const bundle = { facts: { api: { operations: ops } }, passes: [{ evidence: { requests: [] } }] };
  const tap = [
    { method: "GET", path: "/api/v3/pet/1", status: 200, accept: "application/json" },
    { method: "GET", path: "/api/v3/store/inventory", status: 200, accept: "application/json" },
    { method: "GET", path: "/api/v3/user/name1", status: 200, accept: "application/json" },
    { method: "GET", path: "/", status: 200, accept: "text/html", dest: "document" },
    { method: "GET", path: "/swagger-ui.css", status: 200 },
  ];
  const spec = { url: "/api/v3/openapi.json", templates: specTemplates({ paths: { "/pet/{petId}": { get: {} }, "/store/inventory": { get: {} }, "/user/{username}": { get: {} }, "/user/login": { get: {} } } }, "/api/v3") };
  const m = score({ id: "t" }, bundle, tap, spec);
  assert.strictEqual(m.tapped, 3, "documents and static files are not API calls");
  assert.strictEqual(Math.round(m.tapCoverage * 100), 67);
  assert.strictEqual(Math.round(m.templatePrecision * 100), 67, "the ghost template covers nothing");
  assert.strictEqual(m.endpoints.exercised, 3);
  assert.ok(covers({ method: "GET", template: "/a/{x}/b" }, "GET", "/a/7/b") && !covers({ method: "GET", template: "/a/{x}" }, "POST", "/a/7"));
});

test("OpenAPI documents the page loaded: path templates name dynamic segments", () => {
  const doc = { openapi: "3.0.3", servers: [{ url: "/api/v3" }], info: { title: "Pets", description: "secret words" }, paths: { "/user/{username}": { get: { description: "x" } }, "/user/login": { get: {} }, "/pet/{petId}": { get: {}, delete: {} } } };
  const dec = reg.decodeBody({ text: JSON.stringify(doc), meta: { url: "http://h.test/api/v3/openapi.json", mime: "application/json", status: 200, dir: "response" } });
  const rec = dec.records.find((x) => x.kind === "openapi.paths");
  assert.deepStrictEqual(rec.paths.map((p) => p.segs.join("/") + " " + p.methods.join(",")), ["api/v3/user/{username} GET", "api/v3/user/login GET", "api/v3/pet/{petId} GET,DELETE"]);
  assert.ok(!JSON.stringify(dec).includes("secret words"));
  const req = (id, url, extra) => Object.assign({ requestId: id, method: "GET", url, status: 200, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});
  const bundle = { scan: { target: "http://h.test/", config: {} }, passes: [{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, requests: [req("1", "http://h.test/api/v3/openapi.json", { decoded: dec }), req("2", "http://h.test/api/v3/user/quillon"), req("3", "http://h.test/api/v3/user/login")] } }] };
  const tpls = api.run({ bundle, facts: {} }).facts.api.operations.map((o) => o.template).sort();
  assert.deepStrictEqual(tpls, ["/api/v3/openapi.json", "/api/v3/user/login", "/api/v3/user/{username}"]);
});
