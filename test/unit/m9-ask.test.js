"use strict";

// v3 M9: "Ask the backend" - deterministic intents over the Atlas data; the
// exact function is embedded in the Atlas script.

const test = require("node:test");
const assert = require("node:assert");
const { ask } = require("../../src/model/ask");
const A = require("../../src/report/atlas");

const op = (method, template, extra) => Object.assign({ key: method + " shop.test" + template, method, host: "shop.test", template, firstParty: true, codeOnly: false, count: 2, styles: ["rest-json"], access: { guest: "allow", session: "allow" }, request: [], fields: {}, errors: [], gate: null }, extra || {});
const D = {
  states: ["guest", "session"],
  ops: [
    op("GET", "/api/user", { access: { guest: "deny", session: "allow" }, gate: { id: "G2", label: "CONFIRMED", why: "guest deny, session allowed", keyedBy: "cookie(s) sid" }, fields: { 200: ["user.email: string", "user.id: integer"] } }),
    op("GET", "/api/tags", { gate: { id: "G0", label: "CONFIRMED", why: "same payload" }, fields: { 200: ["tags: array"] } }),
    op("GET", "/api/articles/{article_slug}", { fields: { 200: ["article.slug: string", "article.author.username: string"] }, pagination: null }),
    op("GET", "/api/articles/feed", { codeOnly: true, access: { guest: "n/r", session: "n/r" } }),
  ],
  map: { nodes: [{ type: "Host", key: "shop.test", label: "CONFIRMED", attrs: { firstParty: true }, endpoints: 4 }, { type: "Vendor", key: "stripe", label: "INFERRED", attrs: { name: "Stripe" } }], edges: [] },
  er: { nodes: [], edges: [] }, sentences: [{ status: "UNKNOWN", text: "NOT DETERMINED: x" }], plan: [{ priority: "high", action: "Include the guest pass." }], radar: null,
};

test("ask: access intents use the gates and their labels", () => {
  const r = ask(D, "Which endpoints require login?");
  assert.strictEqual(r.intent, "auth-required"); assert.strictEqual(r.status, "CONFIRMED");
  assert.match(r.items[0], /GET shop\.test\/api\/user .*likely keyed by cookie\(s\) sid/);
  assert.strictEqual(ask(D, "what is public").items.length, 1);
  assert.strictEqual(ask(D, "which features are gated by plan?").status, "UNKNOWN");
});

test("ask: operation contract, field lookup, third parties, unknowns, changes, search", () => {
  const r = ask(D, "fields of GET /api/articles/{article_slug}");
  assert.strictEqual(r.intent, "operation"); assert.ok(r.items.some((x) => /article\.author\.username/.test(x)));
  assert.match(ask(D, "show GET /api/articles/feed").answer, /never called/);
  const f = ask(D, "where is email returned?");
  assert.strictEqual(f.intent, "field"); assert.match(f.items[0], /\/api\/user -> 200: user\.email/);
  assert.strictEqual(ask(D, "where is password returned?").status, "UNKNOWN");
  assert.deepStrictEqual(ask(D, "what third parties").items, ["Vendor: Stripe  [INFERRED]"]);
  assert.strictEqual(ask(D, "what is not determined").items.length, 2);
  assert.match(ask(D, "what changed since last time").answer, /no earlier scan/);
  assert.match(ask(D, "tags").answer, /match/);
  assert.match(ask(D, "").answer, /which endpoints require login/);
});

test("ask: bounded on long adversarial input; embedded verbatim in the Atlas script", () => {
  const t0 = Date.now(); ask(D, "where " + "a ".repeat(50000) + "returned"); assert.ok(Date.now() - t0 < 200);
  assert.ok(A.SCRIPT.includes(ask.toString()), "the Atlas runs the tested engine");
});
