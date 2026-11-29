"use strict";

// Edge-case fixture (plan section 2):
// /story        Piano-like meter: a per-browser view counter cookie; from the
//               3rd view a modal appears after a delay, rendered inside an
//               OPEN shadow root of a custom element (<x-promo>) with
//               meaningless class names; the page also carries decoy class
//               names (remember-me, gateway-nav, navigate, blocked-list) that
//               must not count as paywall indicators. A subscriber (cookie
//               sub=1) never sees the modal.
// /api/entitlement   403 for guests, 200 for subscribers
// /r/meta -> meta refresh -> /r/js -> location.replace -> /r/final

const { html, json, send } = require("../server");

const cookiesOf = (req) => Object.fromEntries(String(req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; }));
const PARAS = Array.from({ length: 10 }, (_, i) => "<p>Edge paragraph " + i + " describes the river crossing and the timetable changes for the summer season in detail.</p>").join("");

module.exports = {
  hosts: ["edge.rsfix.test"],
  sessionState() { return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: "sub", value: "1", domain: "edge.rsfix.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] }; },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const c = cookiesOf(req);
    const sub = c.sub === "1";
    if (p === "/story") {
      const views = (parseInt(c.mv || "0", 10) || 0) + 1;
      const wall = !sub && views >= 3;
      return html(res, `<!doctype html><html><head><title>Story</title></head><body>
<nav class="gateway-nav"><a class="navigate" href="/">Home</a> <label class="remember-me"><input type="checkbox"> Remember me</label></nav>
<ul class="blocked-list"><li>x</li></ul>
${sub ? '<a href="/logout">Log out</a>' : '<a href="/login">Log in</a>'}
<article>${PARAS}</article>
<script>
fetch("/api/entitlement", { credentials: "include" }).then(function (r) { return r.text(); });
${wall ? `customElements.define("x-promo", class extends HTMLElement { constructor() { super(); var s = this.attachShadow({ mode: "open" }); s.innerHTML = '<div class="q7f2" style="position:fixed;left:0;top:0;right:0;bottom:0;z-index:2147483000;background:#fff">Keep reading for 1 EUR</div>'; } });
setTimeout(function () { document.body.appendChild(document.createElement("x-promo")); }, 1200);` : ""}
</script></body></html>`, { "set-cookie": "mv=" + views + "; Path=/" });
    }
    if (p === "/api/entitlement") return sub ? json(res, { entitled: true, plan: "pro" }) : json(res, { entitled: false, reason: "no_subscription" }, 403);
    if (p === "/r/meta") return html(res, '<!doctype html><html><head><meta http-equiv="refresh" content="0;url=/r/js"></head><body>moving</body></html>');
    if (p === "/r/js") return html(res, '<!doctype html><html><body><script>location.replace("/r/final");</script></body></html>');
    if (p === "/r/final") return html(res, "<!doctype html><html><body><h1>Final</h1><p>Arrived.</p></body></html>");
    return send(res, 404, "text/plain", "nf");
  },
};
