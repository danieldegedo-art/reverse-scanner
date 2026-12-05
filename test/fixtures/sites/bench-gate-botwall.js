"use strict";

// Gate bench: risk control, not a paywall.
//   /article   bot management answers every page view with a challenge
//              (403 "Just a moment...", cf-mitigated: challenge, __cf_bm).
//              The tool must report it and never try to solve it.
//   /article2  the page loads its text from /api/article/2, which rate-limits
//              everyone the same way (429, Retry-After, no plan meaning).

const K = require("./gate-kit");

const HOST = "www.gbot.test";
const C = K.makeCanaries("gbot");
const PARAS = K.articleText(C, 12);

module.exports = {
  hosts: [HOST],
  CANARIES: { article: C.article, email: C.email },
  SCENARIOS: [
    { name: "challenge", host: HOST, path: "/article", sessions: [{ name: "pro", acct: "pro" }], truth: { type: null, verdict: "risk-control" } },
    { name: "rate-limit", host: HOST, path: "/article2", sessions: [{ name: "pro", acct: "pro" }], truth: { type: null, verdict: "risk-control" } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/article" || p.startsWith("/cdn-cgi/")) {
      if (p.startsWith("/cdn-cgi/")) return K.send(res, 200, "application/javascript", "/* challenge */");
      return K.send(res, 403, "text/html; charset=utf-8", "<!doctype html><html><head><title>Just a moment...</title></head><body><h1>Checking your browser</h1><script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1\"></script></body></html>",
        { "cf-mitigated": "challenge", "set-cookie": "__cf_bm=" + C.objectId + "; Path=/; HttpOnly", server: "cloudflare" });
    }
    if (p === "/article2") return K.html(res, K.shell(req, "Lanterns", "<article><h1>Lanterns</h1><p>Loading</p></article>",
      "fetch('/api/article/2').then(function(r){if(r.status===200)return r.json().then(function(j){document.querySelector('article').innerHTML=j.paragraphs.map(function(t){return '<p>'+t+'</p>';}).join('');});document.querySelector('article p').textContent='Please try again later.';});"));
    if (p === "/api/article/2") return K.json(res, { error: { code: "rate_limited", message: "Too many requests" } }, 429, { "retry-after": "30" });
    return K.send(res, 404, "text/plain", "nf");
  },
};
