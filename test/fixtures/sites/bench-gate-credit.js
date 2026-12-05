"use strict";

// Gate bench: freemium credit wall (and one plan-feature wall).
//   /studio   the page renders a preview on load (POST /api/generate). A free
//             account with 0 credits gets 402 "insufficient_credits" and a
//             "Buy credits" button; pro gets the result.
//   /studio2  the page reads credits.remaining from /api/me and only calls
//             /api/generate when it is above 0 (the server decides).
//   /export   the page loads /api/export/pdf; free gets 403
//             "feature_not_in_plan" and an "Upgrade" button.
// A guest is asked to log in (/api/me answers 401).

const K = require("./gate-kit");

const HOST = "app.gcredit.test";
const C = K.makeCanaries("gcredit");
const credits = (acct) => (acct === "pro" ? 120 : 0);

const ME = "fetch('/api/me').then(function(r){return r.status===401?null:r.json();})";
const LOGIN = "function login(){document.getElementById('ui').innerHTML='Please <a href=\"/login\">log in</a>.';}";

module.exports = {
  hosts: [HOST],
  CANARIES: { email: C.email, personName: C.personName, uuid7: C.uuid7, username: C.username },
  SCENARIOS: [
    { name: "credit-denial", host: HOST, path: "/studio", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "credit", verdict: "server-denial", walled: ["free"], entitled: ["pro"] } },
    { name: "credit-decision", host: HOST, path: "/studio2", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "credit", verdict: "server-decision", walled: ["free"], entitled: ["pro"] } },
    { name: "plan-feature-denial", host: HOST, path: "/export", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "plan-feature", verdict: "server-denial", walled: ["free"], entitled: ["pro"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const acct = K.acctOf(req);
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/studio") return K.html(res, K.shell(req, "Studio", "<div id=ui>Loading</div>", LOGIN + ME + ".then(function(me){if(!me)return login();" +
      "fetch('/api/generate',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({prompt:'preview',size:'small'})}).then(function(r){" +
      "document.getElementById('ui').innerHTML=r.status===200?'Preview ready':'Out of credits. <button>Buy credits</button> <a href=\"/billing/credits\">Buy credits</a>';});});"));
    if (p === "/studio2") return K.html(res, K.shell(req, "Studio", "<div id=ui>Loading</div>", LOGIN + ME + ".then(function(me){if(!me)return login();" +
      "if(me.credits.remaining>0){fetch('/api/generate',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({prompt:'preview'})}).then(function(){document.getElementById('ui').textContent='Preview ready';});}" +
      "else{document.getElementById('ui').innerHTML='You have no credits left. <button>Buy credits</button>';}});"));
    if (p === "/export") return K.html(res, K.shell(req, "Export", "<div id=ui>Loading</div>", LOGIN + ME + ".then(function(me){if(!me)return login();" +
      "fetch('/api/export/pdf').then(function(r){document.getElementById('ui').innerHTML=r.status===200?'Export ready':'PDF export is a Pro feature. <button>Upgrade</button> <a href=\"/pricing\">See plans</a>';});});"));
    if (p === "/api/me") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      return K.json(res, K.me(C, acct, { credits: { remaining: credits(acct), monthly: acct === "pro" ? 200 : 10 } }));
    }
    if (p === "/api/generate") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      if (credits(acct) <= 0) return K.json(res, { error: { code: "insufficient_credits", message: "You have run out of credits, " + C.personName } }, 402);
      return K.json(res, { result: { id: C.uuid7, status: "done" }, credits: { remaining: credits(acct) - 1 } });
    }
    if (p === "/api/export/pdf") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      if (acct !== "pro") return K.json(res, { error: { code: "feature_not_in_plan", message: "Upgrade to Pro to export PDF" } }, 403);
      return K.json(res, { export: { id: C.uuid7, format: "pdf", pages: 3 } });
    }
    return K.send(res, 404, "text/plain", "nf");
  },
};
