"use strict";

// Gate bench: API quota and in-app usage walls.
//   /dashboard/reports  the developer dashboard calls GET /api/v1/reports
//                       with the account's API key; the free plan's monthly
//                       quota is used up: 429 "monthly_quota_exceeded" with
//                       X-RateLimit-* headers (server-side API quota).
//   /dashboard/usage    the dashboard reads /api/v1/usage and only calls the
//                       reports API when quota.remaining is above 0.
//   /assistant          the in-app assistant posts a message; the free plan's
//                       daily messages are used up: 429 "usage_limit_reached"
//                       (no rate-limit headers: a usage wall).

const K = require("./gate-kit");

const HOST = "dev.gquota.test";
const C = K.makeCanaries("gquota");
const quota = (acct) => (acct === "pro" ? { used: 120, limit: 10000, remaining: 9880 } : { used: 100, limit: 100, remaining: 0 });
const KEY = "const API_KEY = " + JSON.stringify(C.jwt) + ";";

module.exports = {
  hosts: [HOST],
  CANARIES: { email: C.email, jwt: C.jwt, personName: C.personName },
  SCENARIOS: [
    { name: "api-quota-denial", host: HOST, path: "/dashboard/reports", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "api-quota", verdict: "server-denial", walled: ["free"], entitled: ["pro"] } },
    { name: "api-quota-decision", host: HOST, path: "/dashboard/usage", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "api-quota", verdict: "server-decision", walled: ["free"], entitled: ["pro"] } },
    { name: "usage-denial", host: HOST, path: "/assistant", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "usage-quota", verdict: "server-denial", walled: ["free"], entitled: ["pro"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const acct = K.acctOf(req);
    const rl = (q) => ({ "x-ratelimit-limit": String(q.limit), "x-ratelimit-remaining": String(q.remaining), "x-ratelimit-reset": "2592000" });
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/dashboard/reports") return K.html(res, K.shell(req, "Reports", "<div id=ui></div>", KEY + "fetch('/api/v1/reports',{headers:{authorization:'Bearer '+API_KEY}}).then(function(r){document.getElementById('ui').innerHTML=r.status===200?'Reports':r.status===401?'<a href=\"/login\">Log in</a>':'Monthly API quota used up. <a href=\"/pricing\">Upgrade plan</a>';});"));
    if (p === "/dashboard/usage") return K.html(res, K.shell(req, "Usage", "<div id=ui></div>", KEY + "fetch('/api/v1/usage',{headers:{authorization:'Bearer '+API_KEY}}).then(function(r){return r.status===200?r.json():null;}).then(function(u){if(!u){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}" +
      "if(u.quota.remaining>0){fetch('/api/v1/reports',{headers:{authorization:'Bearer '+API_KEY}}).then(function(){document.getElementById('ui').textContent='Reports';});}else{document.getElementById('ui').innerHTML='No API calls left this month. <a href=\"/pricing\">Upgrade plan</a>';}});"));
    if (p === "/assistant") return K.html(res, K.shell(req, "Assistant", "<div id=ui></div>", "fetch('/api/usage').then(function(r){return r.status===200?r.json():null;}).then(function(u){if(!u){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}" +
      "fetch('/api/messages',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({text:'hi',thread:1})}).then(function(r){document.getElementById('ui').innerHTML=r.status===200?'Sent':'You used all messages for today. <a href=\"/pricing\">Upgrade</a>';});});"));
    if (p === "/api/v1/reports") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      const q = quota(acct);
      if (q.remaining <= 0) return K.json(res, { error: { code: "monthly_quota_exceeded", message: "Monthly quota exceeded" } }, 429, rl(q));
      return K.json(res, { reports: [{ id: 1, owner: C.email }] }, 200, rl(q));
    }
    if (p === "/api/v1/usage") return acct ? K.json(res, { quota: quota(acct), account: { email: C.email } }) : K.json(res, { error: { code: "login_required" } }, 401);
    if (p === "/api/usage") return acct ? K.json(res, { messages: acct === "pro" ? { used: 3, limit: 500 } : { used: 20, limit: 20 } }) : K.json(res, { error: { code: "login_required" } }, 401);
    if (p === "/api/messages") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      if (acct !== "pro") return K.json(res, { error: { code: "usage_limit_reached", message: "Daily message limit reached" } }, 429);
      return K.json(res, { message: { id: 9, status: "sent" } });
    }
    return K.send(res, 404, "text/plain", "nf");
  },
};
