"use strict";

// M10 unit tests: the charge guard cancels payment confirmations at known
// payment providers and nothing else (tokenization, element loading, GETs and
// merchant endpoints pass).

const test = require("node:test");
const assert = require("node:assert");
const { match, URL_FILTERS } = require("../../src/engine/chargeguard");

test("charge guard: confirmations blocked, tokenization and reads pass", () => {
  const block = [
    ["POST", "https://api.stripe.com/v1/payment_intents/pi_123/confirm", "stripe.confirm"],
    ["POST", "https://api.stripe.com/v1/setup_intents/seti_1/confirm", "stripe.confirm"],
    ["POST", "https://api.stripe.com/v1/payment_pages/cs_live_1/confirm", "stripe.confirm"],
    ["POST", "https://api.stripe.com/v1/charges", "stripe.confirm"],
    ["POST", "https://api-m.paypal.com/v2/checkout/orders/5O1/capture", "paypal.capture"],
    ["POST", "https://www.paypal.com/smart/api/order/5O1/capture", "paypal.capture"],
    ["POST", "https://checkout-live.adyen.com/v71/payments", "adyen.payments"],
    ["POST", "https://connect.squareup.com/v2/payments", "square.payments"],
  ];
  for (const [m, u, id] of block) assert.strictEqual(match(m, u), id, u);
  const pass = [
    ["POST", "https://api.stripe.com/v1/tokens"], ["POST", "https://api.stripe.com/v1/payment_methods"], ["GET", "https://api.stripe.com/v1/payment_intents/pi_1"],
    ["GET", "https://js.stripe.com/v3/"], ["POST", "https://m.stripe.com/6"], ["POST", "https://shop.example/api/checkout"], ["POST", "https://www.paypal.com/xoplatform/logger/api/logger"],
  ];
  for (const [m, u] of pass) assert.strictEqual(match(m, u), null, u);
  assert.ok(URL_FILTERS.every((f) => /^\*:\/\//.test(f)));
});
