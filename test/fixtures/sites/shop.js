"use strict";

// Security-posture / payment fixture (M8), served over HTTPS. Everything the
// scanner should find is done BY THE PAGE itself; the scanner never submits
// the form or calls anything on its own.
//
// shop.rsfix.test/checkout   weak CSP ('unsafe-inline' + https:), short HSTS,
//   no X-Frame-Options, version-disclosing headers, an auth cookie without
//   HttpOnly / SameSite, card fields in the top document, a tag manager and a
//   session-replay script on the payment page, a third-party script that
//   listens to the card input, a cookie-authenticated POST with amount fields
//   and no CSRF signal, an off-site return_url, an OAuth implicit-flow
//   request without state, a refresh token in localStorage, Consent Mode
//   "granted" + tracker before consent, an e-mail in a pixel, a JSON API with
//   PII and ACAO null + credentials, and a 500 with a Python traceback.

const crypto = require("crypto");
const { html, js, json, send } = require("../server");

const RND = (seed, n) => crypto.createHash("sha512").update(seed).digest("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, n);
const HOSTS = ["shop.rsfix.test", "cdn.rscdn.test", "auth.rsauth.test", "px.rstrack.test", "js.stripe.com", "www.googletagmanager.com", "static.hotjar.com", "www.google-analytics.com"];

module.exports = {
  hosts: HOSTS,
  certHosts: ["*.rsfix.test", "*.rscdn.test", "*.rsauth.test", "*.rstrack.test", "js.stripe.com", "www.googletagmanager.com", "static.hotjar.com", "www.google-analytics.com"],
  hostRules: "MAP *.test 127.0.0.1, MAP js.stripe.com 127.0.0.1, MAP www.googletagmanager.com 127.0.0.1, MAP static.hotjar.com 127.0.0.1, MAP www.google-analytics.com 127.0.0.1",
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const o = (h) => ctx.origin(h, "https");
    if (ctx.host === "shop.rsfix.test") {
      if (p === "/checkout") {
        return html(res, `<!doctype html><html><head><title>Checkout</title>
<script src="${o("js.stripe.com")}/v3/"></script>
<script src="${o("www.googletagmanager.com")}/gtm.js?id=GTM-FIX"></script>
<script src="${o("static.hotjar.com")}/c/hotjar-1.js"></script>
<script src="${o("cdn.rscdn.test")}/widget.js"></script>
</head><body><h1>Checkout</h1>
<form action="/api/pay" method="post"><input name="cardnumber" autocomplete="cc-number"><input name="cvc" autocomplete="cc-csc"><input type="email" name="email" autocomplete="email"><button>Pay</button></form>
<img src="${o("auth.rsauth.test")}/authorize?response_type=token&client_id=shop&redirect_uri=${encodeURIComponent(o("shop.rsfix.test") + "/cb")}" alt="">
<img src="${o("www.google-analytics.com")}/g/collect?v=2&gcs=G111&gcd=13t3t3" alt="">
<img src="${o("px.rstrack.test")}/p?em=${encodeURIComponent("jane.doe@corp-mail.test")}" alt="">
<script>
localStorage.setItem("refresh_token", "${RND("refresh", 44)}");
fetch("/api/order", { method: "POST", credentials: "include", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "amount=999&currency=usd&quantity=1" });
fetch("/api/session?return_url=" + encodeURIComponent("https://evil.rstrack.test/x"));
fetch("/api/me", { credentials: "include" }).then(function (r) { return r.json(); });
fetch("/api/broken").then(function (r) { return r.text(); }).catch(function () {});
</script></body></html>`, {
          "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https:; img-src *",
          "strict-transport-security": "max-age=600", server: "nginx/1.18.0", "x-powered-by": "Express",
          "set-cookie": ["sid=" + RND("sid", 24) + "; Path=/; Secure", "plan=pro; Path=/; Secure"],
        });
      }
      if (p === "/api/order") return json(res, { ok: true });
      if (p === "/api/session") return json(res, { ok: true });
      if (p === "/api/me") return json(res, { email: "customer@corp-mail.test", phone: "+4915112345678", plan: "pro" }, 200, { "access-control-allow-origin": "null", "access-control-allow-credentials": "true", "cache-control": "no-store" });
      if (p === "/api/broken") return send(res, 500, "text/plain", "Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 42, in order\nKeyError: 'x'");
      if (p === "/robots.txt") return send(res, 200, "text/plain", "User-agent: *\nDisallow: /admin\nDisallow: /internal/reports\nSitemap: /sitemap.xml\n");
      if (p === "/.well-known/security.txt") return send(res, 200, "text/plain", "Contact: mailto:security@corp-mail.test\nExpires: 2020-01-01T00:00:00.000Z\n");
      return send(res, 404, "text/plain", "nf");
    }
    if (ctx.host === "cdn.rscdn.test" && p === "/widget.js") return js(res, "document.addEventListener('DOMContentLoaded', function () { var c = document.querySelector('[autocomplete=cc-number]'); if (c) c.addEventListener('input', function () {}); });");
    if (ctx.host === "js.stripe.com") return js(res, "window.Stripe = function () { return {}; };");
    if (ctx.host === "www.googletagmanager.com") return js(res, "window.dataLayer = window.dataLayer || [];");
    if (ctx.host === "static.hotjar.com") return js(res, "window.hj = function () {};");
    if (ctx.host === "auth.rsauth.test" || ctx.host === "px.rstrack.test" || ctx.host === "www.google-analytics.com") return send(res, 200, "image/gif", Buffer.from("R0lGODlhAQABAAAAACw=", "base64"));
    return send(res, 404, "text/plain", "nf");
  },
};
