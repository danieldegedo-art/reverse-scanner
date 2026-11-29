"use strict";

// JS static-analysis fixture (M7). Secret-shaped values are assembled at
// runtime from hashes (GitHub push protection; nothing literal is committed).
//
// app.rsjs.test/            loads a vulnerable jQuery build, the app bundle and
//                           (for a subscriber, cookie sid=1) an inline script
//                           that stores the session JWT in localStorage
// /static/app.js            endpoints, a GraphQL mutation, a secret-named public
//                           env key, an atob()-obfuscated live key, a webpack
//                           lazy-chunk map and a sourceMappingURL
// /static/app.js.map        first-party sources with content, a pnpm path with
//                           lodash@4.17.15 and a developer home path
// /static/chunks/lazy7.js   referenced only through the chunk map; holds a
//                           second key (found only with the lazy-chunk opt-in)

const crypto = require("crypto");
const { html, js, json, send } = require("../server");

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const RND = (seed, n) => { const b = crypto.createHash("sha512").update(seed).digest(); let o = ""; for (let i = 0; o.length < n; i++) o += ALNUM[(b[i % b.length] + i) % ALNUM.length]; return o; };
const J = (...p) => p.join("");
const SECRETS = {
  obfuscated: J("sk", "_live_", RND("obf", 26)),
  lazy: J("rk", "_live_", RND("lazy", 26)),
  jwt: J(Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"), ".", Buffer.from(JSON.stringify({ sub: "u-1", role: "subscriber", plan: "pro", iat: 1767225600, exp: 1767225600 + 86400 * 400 })).toString("base64url"), ".", RND("sig", 43)),
};

const APP_JS = () => `/* app bundle */
(function(){
  var __webpack_require__ = { p: "" }; __webpack_require__.p = "/static/";
  __webpack_require__.u = function (e) { return "chunks/" + ({7:"lazy7"}[e] || e) + ".js"; };
  var cfg = { NEXT_PUBLIC_API_URL: "https://api.rsjs.test/v2", NEXT_PUBLIC_STRIPE_SECRET_KEY: "set-at-build" };
  var k = atob("${Buffer.from(SECRETS.obfuscated).toString("base64")}");
  fetch("/api/v2/entitlements/" + "me").catch(function(){});
  var REDEEM = \`mutation RedeemCoupon { redeem(code: $c) { ok } }\`;
  if (window.user && window.user.isPremium) {}
})();
//# sourceMappingURL=app.js.map`;

const MAP = () => JSON.stringify({ version: 3, file: "app.js", mappings: "AAAA",
  sources: ["webpack://app/./src/paywall/gate.ts", "webpack://app/./node_modules/.pnpm/lodash@4.17.15/node_modules/lodash/lodash.js", "/Users/jdoe/proj/src/boot.ts"],
  sourcesContent: ["// TODO: remove debug gate before launch\nexport const gate = (u) => u.isPremium || entitlements.includes('pro');", "/** @license lodash 4.17.15 */ var _ = {};", "export const boot = 1;"] });

module.exports = {
  hosts: ["app.rsjs.test"], SECRETS,
  sessionState() { return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: "sid", value: "1", domain: "app.rsjs.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] }; },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const sub = /(?:^|;\s*)sid=1/.test(String(req.headers.cookie || ""));
    if (p === "/") return html(res, `<!doctype html><html><head><title>App</title>
<script src="/static/vendor/jquery-1.8.1.min.js"></script><script src="/static/app.js"></script></head><body>
${sub ? '<a href="/logout">Log out</a><script>localStorage.setItem("auth_token", "' + SECRETS.jwt + '");</script>' : '<a href="/login">Log in</a>'}
<p>Static analysis fixture page.</p></body></html>`);
    if (p === "/static/app.js") return js(res, APP_JS());
    if (p === "/static/app.js.map") return send(res, 200, "application/json", MAP());
    if (p === "/static/chunks/lazy7.js") return js(res, 'var lazyKey = "' + SECRETS.lazy + '";');
    if (p === "/static/vendor/jquery-1.8.1.min.js") return js(res, "/*! jQuery v1.8.1 jquery.com | jquery.org/license */\n(function(){ window.jQuery = { fn: { jquery: '1.8.1' } }; })();");
    if (p.startsWith("/api/")) return json(res, { ok: true });
    return send(res, 404, "text/plain", "nf");
  },
};
