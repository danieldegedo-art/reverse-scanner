"use strict";

// A plain, ungated article page. Baseline for the golden report and for the
// observe-only assertions (a POST form and a logout link the scanner must
// never touch).

const { html, json, send } = require("../server");

const ARTICLE = Array.from({ length: 8 }, (_, i) =>
  "<p>Paragraph " + (i + 1) + " of the basic fixture article. It talks about nothing in particular " +
  "so that word counts are stable across runs and machines.</p>").join("\n");

module.exports = {
  hosts: ["news.rsfix.test"],
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/" || p === "/article") {
      return html(res, `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Basic fixture article</title>
<meta name="description" content="A basic fixture page">
</head><body>
<header><h1>Basic fixture article</h1><a href="/logout">Log out</a></header>
<article>${ARTICLE}</article>
<form method="post" action="/subscribe"><input name="email" type="email"><button>Subscribe</button></form>
<script>window.__fixture = { ready: true };</script>
<script src="/static/app.js"></script>
</body></html>`);
    }
    if (p === "/static/app.js") {
      return send(res, 200, "application/javascript", "fetch('/api/config').then(function(r){return r.json()}).then(function(c){window.__cfg=c;});");
    }
    if (p === "/api/config") return json(res, { theme: "light", features: ["a", "b"] });
    if (p === "/robots.txt") return send(res, 200, "text/plain", "User-agent: *\nDisallow: /private/\n");
    if (p === "/subscribe" || p === "/logout") return send(res, 200, "text/plain", "should never be requested by the scanner");
    return send(res, 404, "text/plain", "not found");
  },
};
