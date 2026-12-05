"use strict";

// v3 M8 extension: client validation mirror - zod / yup / Joi chains and
// form constraints vs fields the server rejected (400 / 422).

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf, shapeHash } = require("../../src/protocols/shapes");
const { extractValidation } = require("../../src/analyzers/js/validation");
const V = require("../../src/analyzers/validation");
const api = require("../../src/analyzers/api");

const KEY = "99".repeat(32);
const sh = (o) => ({ hash: shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
const req = (id, method, url, status, extra) => Object.assign({ requestId: id, method, url, status, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});

test("extractor: zod, yup, Joi chains -> field, type, rule kinds and bounds", () => {
  const v = extractValidation("const A=z.object({title:z.string().min(1).max(200),body:z.string()}); const B=yup.object({tag:yup.string().matches(/x/).notRequired()}); Joi.object({qty: Joi.number().integer().min(1).max(99).required()})");
  assert.deepStrictEqual(v.map((x) => [x.lib, x.field, x.rules]), [["zod", "title", { min: 1, max: 200, required: true }], ["zod", "body", { required: true }], ["yup", "tag", { pattern: true, optional: true }], ["joi", "qty", { int: true, min: 1, max: 99, required: true }]]);
  const t0 = Date.now(); extractValidation("a: z.string()" + ".min(1)".repeat(100000)); assert.ok(Date.now() - t0 < 500, "bounded on adversarial input");
});

test("mirror: both / server only / client only, from code, forms and 422 envelopes", () => {
  const bundle = { scan: { target: "https://c.test/", config: {} }, passes: [{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, dom: { forms: [{ inputs: [{ name: "email", type: "email", required: true }, { name: "csrf", type: "hidden" }] }] }, requests: [
    req("1", "POST", "https://c.test/api/articles", 422, { respShape: sh({ errors: { title: ["can't be blank"], tagList: ["invalid"] } }) }),
    req("2", "POST", "https://c.test/api/users", 400, { respShape: sh({ email: ["This field is required."], detail: "x" }) }),
  ] } }] };
  const facts = { api: api.run({ bundle, facts: {} }).facts.api, static: { validation: [{ lib: "zod", field: "title", rules: { min: 1, required: true } }, { lib: "zod", field: "body", rules: { required: true } }] } };
  const m = V.run({ bundle, facts }).facts.validation;
  const by = Object.fromEntries(m.mirror.map((x) => [x.field, x.status]));
  assert.strictEqual(by.title, "both");
  assert.strictEqual(by.tagList, "server only");
  assert.strictEqual(by.body, "client only");
  assert.strictEqual(by.email, "both", "a form rule and a DRF-style 400 field array");
  assert.ok(!("csrf" in by) && !("detail" in by) && !("errors" in by));
  assert.strictEqual(m.mirror.find((x) => x.field === "body").label, "UNKNOWN");
});
