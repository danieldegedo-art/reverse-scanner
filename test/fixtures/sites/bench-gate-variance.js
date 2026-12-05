"use strict";

// Gate bench: region / experiment variance, not a gate. The server assigns
// every page view to an experiment arm (cookie exp_paywall, header
// x-variant): the "treatment" arm sees a teaser and a wall, the "control"
// arm the full story. Arms alternate per view, so a guest sees wall, no
// wall, wall. Subscribers always read everything.

const K = require("./gate-kit");

const HOST = "www.gvar.test";
const C = K.makeCanaries("gvar");
const PARAS = K.articleText(C, 16);

module.exports = {
  hosts: [HOST],
  CANARIES: { article: C.article, email: C.email },
  SCENARIOS: [
    { name: "experiment", host: HOST, path: "/story", sessions: [{ name: "pro", acct: "pro" }], truth: { type: null, verdict: "variance", walled: ["guest"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const c = K.cookiesOf(req);
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/story") {
      const n = (parseInt(c.vis || "0", 10) || 0) + 1;
      const arm = n % 2 === 1 ? "treatment" : "control";
      const full = c.acct === "pro" || arm === "control";
      const ld = "<script type=\"application/ld+json\">" + JSON.stringify({ "@context": "https://schema.org", "@type": "NewsArticle", headline: "Lanterns" }) + "</script>";
      const body = "<article><h1>Lanterns</h1>" + (full ? PARAS : PARAS.slice(0, 2)).map((t) => "<p>" + t + "</p>").join("") + "</article>" + (full ? "" : "<div class=\"overlay paywall\">Subscribe to keep reading. <a href=\"/subscribe\">Subscribe</a></div>");
      return K.html(res, K.shell(req, "Lanterns", body, "", ld), { "set-cookie": ["vis=" + n + "; Path=/; HttpOnly", "exp_paywall=" + arm + "; Path=/"], "x-variant": "paywall-" + arm });
    }
    return K.send(res, 404, "text/plain", "nf");
  },
};
