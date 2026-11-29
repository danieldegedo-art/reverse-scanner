"use strict";

// Bounded-crawl fixture (M11).
// /            links: /a, /b, /items/1, /items/2 (same template), /logout,
//              /account/delete, /admin (robots Disallow), an off-site link,
//              a PDF; a form whose action is /form-target (never submitted)
// /a           links /a/deep (depth 2) ; /a/deep links /a/deep/deeper (depth 3)
// /b           a paywalled-looking page (overlay + JSON-LD) - "interesting"

const { html, send } = require("../server");

const page = (title, body) => "<!doctype html><html><head><title>" + title + "</title></head><body><h1>" + title + "</h1>" + body + "</body></html>";

module.exports = {
  hosts: ["site.rscrawl.test", "other.rscrawl2.test"],
  sessionState() { return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: "sid", value: "abc123", domain: "site.rscrawl.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] }; },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (ctx.host !== "site.rscrawl.test") return send(res, 200, "text/html", page("other", ""));
    if (p === "/robots.txt") return send(res, 200, "text/plain", "User-agent: *\nDisallow: /admin\n");
    if (p === "/") return html(res, page("Home", '<a href="/a">A</a> <a href="/b">B</a> <a href="/items/1">i1</a> <a href="/items/2">i2</a> <a href="/logout">Log out</a> <a href="/account/delete">Delete account</a> <a href="/admin">Admin</a> <a href="' + ctx.origin("other.rscrawl2.test") + '/x">ext</a> <a href="/doc.pdf">pdf</a> <form action="/form-target" method="post"><input name="q"><button>go</button></form>'));
    if (p === "/a") return html(res, page("A", '<a href="/a/deep">deep</a>'));
    if (p === "/a/deep") return html(res, page("Deep", '<a href="/a/deep/deeper">deeper</a>'));
    if (p === "/a/deep/deeper") return html(res, page("Deeper", ""));
    if (p === "/b") return html(res, page("B", '<script type="application/ld+json">{"@type":"NewsArticle","isAccessibleForFree":false}</script><div class="paywall" style="position:fixed;inset:0;z-index:9999">Subscribe</div><p>Teaser text for the paywalled page.</p>'));
    if (/^\/items\/\d+$/.test(p)) return html(res, page("Item", ""));
    return send(res, 404, "text/plain", "nf");
  },
};
