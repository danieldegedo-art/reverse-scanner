"use strict";

// Gate bench: server-side walls.
//   /a/1  the server renders a teaser for non-subscribers (no script).
//   /a/2  a single-page app asks /api/articles/2; non-subscribers get 402
//         with a "subscription required" error, subscribers the body.

const K = require("./gate-kit");

const HOST = "paper.gserver.test";
const C = K.makeCanaries("gserver");
const PARAS = K.articleText(C, 16);

module.exports = {
  hosts: [HOST],
  CANARIES: { article: C.article, email: C.email, username: C.username },
  SCENARIOS: [
    { name: "teaser-page", host: HOST, path: "/a/1", sessions: [{ name: "pro", acct: "pro" }], truth: { type: "metered-article", verdict: "server-denial", walled: ["guest"], entitled: ["pro"] } },
    { name: "api-402", host: HOST, path: "/a/2", sessions: [{ name: "pro", acct: "pro" }], truth: { type: "metered-article", verdict: "server-denial", walled: ["guest"], entitled: ["pro"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const pro = K.acctOf(req) === "pro";
    const ld = "<script type=\"application/ld+json\">" + JSON.stringify({ "@context": "https://schema.org", "@type": "NewsArticle", headline: "Canal", isAccessibleForFree: false }) + "</script>";
    if (p === "/login") return K.loginPage(req, res, ctx, C);
    if (p === "/account") return K.accountPage(req, res);
    if (p === "/a/1") {
      const body = "<article><h1>Canal</h1>" + (pro ? PARAS : PARAS.slice(0, 2)).map((t) => "<p>" + t + "</p>").join("") + "</article>" +
        (pro ? "" : "<div class=\"overlay paywall\">This story is for subscribers. <a href=\"/subscribe\">Subscribe</a></div>");
      return K.html(res, K.shell(req, "Canal", body, "", ld));
    }
    if (p === "/a/2") {
      const script = "fetch('/api/articles/2').then(function(r){return r.json().then(function(j){return {s:r.status,j:j};});}).then(function(x){var a=document.querySelector('article');" +
        "if(x.s===200){x.j.paragraphs.forEach(function(t){var p=document.createElement('p');p.textContent=t;a.appendChild(p);});}" +
        "else{var d=document.createElement('div');d.className='overlay paywall';d.innerHTML='Subscribe to continue. <a href=\"/subscribe\">Subscribe</a>';document.body.appendChild(d);}});";
      return K.html(res, K.shell(req, "Canal", "<article><h1>Canal</h1>" + PARAS.slice(0, 2).map((t) => "<p>" + t + "</p>").join("") + "</article>", script, ld));
    }
    if (p === "/api/articles/2") {
      if (!pro) return K.json(res, { error: { code: "subscription_required", message: "Subscribe to read this article" } }, 402);
      return K.json(res, { id: 2, paragraphs: PARAS.slice(2), author: { email: C.email } });
    }
    return K.send(res, 404, "text/plain", "nf");
  },
};
