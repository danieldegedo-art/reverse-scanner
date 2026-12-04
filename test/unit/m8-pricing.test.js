"use strict";

// v3 M8: price catalog decoder + analyzer (ISO-4217 minor units, displayed
// vs checkout CONTRADICTED, per-state differences).

const test = require("node:test");
const assert = require("node:assert");
const reg = require("../../src/protocols/registry");
const PR = require("../../src/protocols/prices");
const pricing = require("../../src/analyzers/pricing");

const dec = (url, obj) => reg.decodeBody({ text: JSON.stringify(obj), meta: { url, mime: "application/json", status: 200, dir: "response" } }, {}).records.filter((r) => r.kind === "prices").flatMap((r) => r.prices);

test("decoders: Stripe, Paddle, Chargebee, Recurly, generic lists; minor units", () => {
  assert.deepStrictEqual(dec("https://shop.test/api/prices", { object: "list", data: [{ object: "price", unit_amount: 999, currency: "usd", recurring: { interval: "month", interval_count: 1 }, lookup_key: "pro_monthly" }, { object: "price", unit_amount: 9900, currency: "usd", recurring: { interval: "year" }, lookup_key: "pro yearly with spaces" }] }).map((p) => [p.source, p.amountMinor, p.currency, p.interval, p.name]), [["stripe-price", 999, "USD", "month", "pro_monthly"], ["stripe-price", 9900, "USD", "year", null]]);
  assert.deepStrictEqual(dec("https://shop.test/api/plans", { data: [{ unit_price: { amount: "1200", currency_code: "EUR" }, billing_cycle: { interval: "month", frequency: 1 }, name: "basic" }] })[0], { source: "paddle-price", amountMinor: 1200, currency: "EUR", interval: "month", intervalCount: 1, name: "basic" });
  assert.strictEqual(dec("https://x.test/api/pricing", { list: [{ item_price: { id: "pro-USD-Monthly", price: 2500, currency_code: "USD", period_unit: "month", period: 1 } }] })[0].amountMinor, 2500);
  assert.deepStrictEqual(dec("https://x.test/api/plans", { plans: [{ id: "free", price: 0, currency: "JPY", interval: "month" }, { id: "pro", price: 980, currency: "JPY", interval: "month" }] }).map((p) => p.amountMinor), [0, 980], "JPY has no minor unit");
  assert.strictEqual(PR.toMinor(1.5, "KWD"), 1500);
  assert.deepStrictEqual(dec("https://x.test/api/orders", { orders: [{ total: 12, currency: "usd" }] }), [], "an order is not a catalogue");
});

test("analyzer: API + page = CONFIRMED, checkout differs = CONTRADICTED, price differs by state", () => {
  const req = (id, url, records) => ({ requestId: id, url, decoded: { records } });
  const pass = (label, state, prices, dom, extra) => ({ label, evidence: { role: { state, kind: label === "guest" ? "compare" : "primary" }, dom: { prices: dom }, requests: [req(label + "1", "https://shop.test/api/prices", [{ kind: "prices", prices }]), ...(extra || [])] } });
  const p999 = { source: "stripe-price", amountMinor: 999, currency: "USD", interval: "month", name: "pro_monthly" };
  const bundle = { scan: {}, passes: [
    pass("session", "session", [p999], { offers: [], cards: [{ amount: 9.99, currency: "USD", interval: "month" }] }, [req("co", "https://api.stripe.test/v1/checkout/sessions/x", [{ kind: "prices", prices: [{ source: "stripe-checkout", amountMinor: 1299, currency: "USD", checkout: true }] }])]),
    pass("guest", "guest", [Object.assign({}, p999, { amountMinor: 799 })], { offers: [{ amount: 7.99, currency: "USD", interval: "month" }], cards: [] }),
  ] };
  const pc = pricing.run({ bundle, facts: {} }).facts.pricing;
  const pro = pc.plans.find((x) => x.amountMinor === 999);
  assert.strictEqual(pro.label, "CONFIRMED"); assert.ok(pro.displayed && pro.inApi); assert.strictEqual(pro.display, "9.99 USD / month");
  assert.strictEqual(pc.checkout[0].label, "CONTRADICTED"); assert.match(pc.checkout[0].detail, /tax, discounts or quantity/);
  assert.deepStrictEqual(pc.stateDiffs, [{ plan: "pro_monthly", byState: { session: ["9.99 USD"], guest: ["7.99 USD"] } }]);
  assert.ok(pc.graph.nodes.some((n) => n.type === "Plan" && n.attrs.amountMinor === 999));
});
