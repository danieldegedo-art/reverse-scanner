"use strict";

// Gate bench: trial expiry (and one client-side plan-feature wall).
//   /projects   the page loads /api/projects; an expired trial gets 402
//               "trial_expired" (server-side).
//   /dashboard  the page reads /api/subscription and only loads reports when
//               subscription.status is not "expired" (client-side).
//   /sso        the page only loads the SSO settings when the account's
//               entitlements include "sso" (client-side plan feature).

const K = require("./gate-kit");

const HOST = "app.gtrial.test";
const C = K.makeCanaries("gtrial");
const statusOf = (acct) => (acct === "expired" ? "expired" : acct === "active" ? "active" : acct === "pro" ? "active" : "trialing");
const SUB = "fetch('/api/subscription').then(function(r){return r.status===200?r.json():null;})";

module.exports = {
  hosts: [HOST],
  CANARIES: { email: C.email, personName: C.personName, iban: C.iban },
  SCENARIOS: [
    { name: "trial-denial", host: HOST, path: "/projects", sessions: [{ name: "expired", acct: "expired" }, { name: "active", acct: "active" }], truth: { type: "trial-expiry", verdict: "server-denial", walled: ["expired"], entitled: ["active"] } },
    { name: "trial-client", host: HOST, path: "/dashboard", sessions: [{ name: "expired", acct: "expired" }, { name: "active", acct: "active" }], truth: { type: "trial-expiry", verdict: "client-entitlement", walled: ["expired"], entitled: ["active"] } },
    { name: "plan-client", host: HOST, path: "/sso", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "plan-feature", verdict: "client-entitlement", walled: ["free"], entitled: ["pro"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const acct = K.acctOf(req);
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/projects") return K.html(res, K.shell(req, "Projects", "<div id=ui></div>", SUB + ".then(function(s){if(!s){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}" +
      "fetch('/api/projects').then(function(r){document.getElementById('ui').innerHTML=r.status===200?'Projects':'Your free trial has ended. <a href=\"/billing/upgrade\">Upgrade</a>';});});"));
    if (p === "/dashboard") return K.html(res, K.shell(req, "Dashboard", "<div id=ui></div>", SUB + ".then(function(st){if(!st){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}var subscription=st.subscription;" +
      "if (subscription.status === \"expired\") { document.getElementById('ui').innerHTML='Your trial has ended. <a href=\"/billing/upgrade\">Upgrade</a>'; }" +
      "else { fetch('/api/reports').then(function(){document.getElementById('ui').textContent='Reports';}); }});"));
    if (p === "/sso") return K.html(res, K.shell(req, "SSO", "<div id=ui></div>", "fetch('/api/me').then(function(r){return r.status===200?r.json():null;}).then(function(me){if(!me){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}var entitlements=me.entitlements;" +
      "if (entitlements.includes('sso')) { fetch('/api/sso/config').then(function(){document.getElementById('ui').textContent='SSO settings';}); }" +
      "else { document.getElementById('ui').innerHTML='Single sign-on is a Pro feature. <a href=\"/billing/upgrade\">Upgrade</a>'; }});"));
    if (p === "/api/subscription") return acct ? K.json(res, { subscription: { status: statusOf(acct), trialEndsAt: "2026-11-30T00:00:00Z", plan: acct === "pro" ? "pro" : "starter" }, billingEmail: C.email }) : K.json(res, { error: { code: "login_required" } }, 401);
    if (p === "/api/me") return acct ? K.json(res, K.me(C, acct, { entitlements: acct === "pro" ? ["basic", "sso", "audit"] : ["basic"] })) : K.json(res, { error: { code: "login_required" } }, 401);
    if (p === "/api/projects") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      if (statusOf(acct) === "expired") return K.json(res, { error: { code: "trial_expired", message: "Your trial ended" } }, 402);
      return K.json(res, { projects: [{ id: 1, name: "Alpha" }] });
    }
    if (p === "/api/reports") return K.json(res, { reports: [{ id: 1, rows: 10 }] });
    if (p === "/api/sso/config") return K.json(res, { sso: { provider: "saml", enforced: false } });
    return K.send(res, 404, "text/plain", "nf");
  },
};
