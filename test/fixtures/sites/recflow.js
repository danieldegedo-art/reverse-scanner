"use strict";

// Record Flow fixture (M10). The PAGE navigates itself (standing in for the
// operator's click) and, on the checkout page, calls a payment provider:
// one tokenization request (must pass) and one PaymentIntent confirmation
// (must be cancelled by the charge guard).

const { html, json, send } = require("../server");

module.exports = {
  hosts: ["shop.rsrec.test", "api.stripe.com"],
  hostRules: "MAP *.test 127.0.0.1, MAP api.stripe.com 127.0.0.1",
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (ctx.host === "api.stripe.com") return json(res, { id: p.includes("confirm") ? "pi_confirmed" : "tok_x", object: p.includes("confirm") ? "payment_intent" : "token" }, 200, { "access-control-allow-origin": "*" });
    if (p === "/pricing") return html(res, `<!doctype html><html><body><h1>Pricing</h1><a href="/checkout">Choose Pro</a>
<script>setTimeout(function () { location.href = "/checkout"; }, 1200);</script></body></html>`);
    if (p === "/checkout") {
      // HTTPS: Chromium >= 140 upgrades http://api.stripe.com (HSTS preload).
      const stripe = ctx.origin("api.stripe.com", "https");
      return html(res, `<!doctype html><html><body><h1>Checkout</h1><input autocomplete="cc-number" name="cardnumber">
<script>
setTimeout(function () {
  fetch("${stripe}/v1/tokens", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "card[number]=x" }).catch(function () {});
  fetch("${stripe}/v1/payment_intents/pi_123/confirm", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "payment_method=pm_x" }).catch(function () {});
}, 800);
</script></body></html>`);
    }
    return send(res, 404, "text/plain", "nf");
  },
};
