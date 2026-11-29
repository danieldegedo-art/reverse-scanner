"use strict";

// Paywall fixture (M6). Every article paragraph contains the SENTINEL word, so
// tests can prove that no article text is ever written to disk.
//
// news.rspw.test/client-gated   full article in the raw HTML for everyone;
//     guests: a gate script hides paragraphs 3+ (display:none / clipped) and
//     shows a fixed .tp-modal overlay. Piano-style vendor script from
//     cdn.tinypass.com (window.tp + __tbc cookie), __NEXT_DATA__ with
//     isSubscriber/viewsLeft and the article body, JSON-LD
//     isAccessibleForFree=false + hasPart.cssSelector ".paywalled", a server
//     meter API (/api/meter, pv cookie) and a localStorage counter.
// news.rspw.test/server-gated   guests get a 2-paragraph teaser; subscribers
//     (cookie sub=1) get the full text; a client that CLAIMS to be Googlebot
//     gets the full text too (cloaking); <link rel=amphtml> points at an AMP
//     page that serves the full text to anyone (alternate leak).
// A subscriber is any client sending the cookie sub=1.

const { html, json, js, send } = require("../server");

const SENTINEL = "zqxwvsentinel";
const PARAS = Array.from({ length: 20 }, (_, i) => "Paragraph " + (i + 1) + " " + SENTINEL + " reports in detail on the council budget, the harbour works, item " + (i * 7 + 3) + " of the plan and what residents said about the timetable.");

function cookiesOf(req) { return Object.fromEntries(String(req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; })); }

function sessionState() {
  return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: "sub", value: "1", domain: "news.rspw.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
}

const TP_JS = `window.tp = window.tp || []; window.tp.push(["init", function () {}]);
document.cookie = "__tbc=" + Math.random().toString(36).slice(2) + "; path=/";
try { localStorage.setItem("_pc_session", "1"); } catch (e) {}`;

module.exports = {
  hosts: ["news.rspw.test", "cdn.tinypass.com"],
  SENTINEL, PARAS, sessionState,
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const c = cookiesOf(req);
    const sub = c.sub === "1";
    const pv = (parseInt(c.pv || "0", 10) || 0);
    if (ctx.host === "cdn.tinypass.com" && p === "/api/tinypass.min.js") return js(res, TP_JS);
    if (ctx.host !== "news.rspw.test") return send(res, 404, "text/plain", "nf");
    const tpSrc = ctx.origin("cdn.tinypass.com") + "/api/tinypass.min.js";
    if (p === "/client-gated") {
      const next = { props: { pageProps: { isSubscriber: sub, viewsLeft: Math.max(0, 3 - pv), article: { body: PARAS.join(" ") } } } };
      const ld = { "@context": "https://schema.org", "@type": "NewsArticle", headline: "Budget", isAccessibleForFree: false, hasPart: { "@type": "WebPageElement", isAccessibleForFree: false, cssSelector: ".paywalled" } };
      const headers = sub ? { "cache-control": "public, max-age=60", "x-cache": "HIT", "x-robots-tag": "noarchive" } : { "x-robots-tag": "noarchive" };
      return html(res, `<!doctype html><html><head><title>Budget</title>
<script type="application/ld+json">${JSON.stringify(ld)}</script>
<style>.locked{display:none}.clip{max-height:40px;overflow:hidden}.tp-modal{position:fixed;left:0;top:0;right:0;bottom:0;z-index:9999;background:rgba(255,255,255,.95)}</style>
<script src="${tpSrc}"></script></head><body>
${sub ? '<a href="/logout">Log out</a>' : '<a href="/login">Log in</a> <a href="/subscribe">Subscribe</a>'}
<article><h1>Budget</h1>
${PARAS.slice(0, 2).map((t) => "<p>" + t + "</p>").join("\n")}
<div class="paywalled">${PARAS.slice(2).map((t) => "<p>" + t + "</p>").join("\n")}</div>
</article>
<script id="__NEXT_DATA__" type="application/json">${JSON.stringify(next)}</script>
<script>
(function () {
  var n = (parseInt(localStorage.getItem("meter_count") || "0", 10) || 0) + 1; localStorage.setItem("meter_count", String(n));
  fetch("/api/meter", { credentials: "include" }).then(function (r) { return r.json(); }).then(function (m) {
    if (m.isSubscriber) return;
    setTimeout(function () {
      var ps = document.querySelectorAll(".paywalled p"); for (var i = 0; i < ps.length; i++) ps[i].classList.add("locked");
      var d = document.createElement("div"); d.className = "tp-modal paywall"; d.textContent = "Subscribe to continue"; document.body.appendChild(d);
      document.documentElement.style.overflow = "hidden";
    }, 150);
  });
})();
</script></body></html>`, headers);
    }
    if (p === "/api/meter") {
      const next = pv + 1;
      return json(res, { isSubscriber: sub, viewsLeft: Math.max(0, 3 - next), meter: { count: next } }, 200, { "set-cookie": "pv=" + next + "; Path=/" });
    }
    if (p === "/server-gated") {
      const crawler = /Googlebot/i.test(String(req.headers["user-agent"] || ""));
      const full = sub || crawler;
      const amp = ctx.origin("news.rspw.test") + "/server-gated.amp";
      return html(res, `<!doctype html><html><head><title>Harbour</title><link rel="amphtml" href="${amp}"></head><body>
${sub ? '<a href="/logout">Log out</a>' : '<a href="/login">Log in</a>'}
<article><h1>Harbour</h1>${(full ? PARAS : PARAS.slice(0, 2)).map((t) => "<p>" + t + "</p>").join("\n")}</article>
${full ? "" : '<div class="paywall-overlay subscribe" style="position:fixed;inset:0;z-index:5000;background:#fff">Subscribe</div>'}
</body></html>`);
    }
    if (p === "/server-gated.amp") {
      return html(res, `<!doctype html><html amp><head><title>Harbour AMP</title></head><body><article><h1>Harbour</h1>${PARAS.map((t) => "<p>" + t + "</p>").join("\n")}</article></body></html>`);
    }
    return send(res, 404, "text/plain", "nf");
  },
};
