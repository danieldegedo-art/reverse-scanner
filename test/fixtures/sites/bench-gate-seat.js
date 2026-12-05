"use strict";

// Gate bench: seat and workspace-role walls.
//   /w/acme/members  the page lists members; a viewer gets 403
//                    "insufficient_permissions" (server-side role wall).
//   /w/acme/home     the page opens the workspace; an account without a
//                    seat gets 402 "no_seats_available" (seat wall).
//   /w/acme/audit    the page only loads the audit log when me.role is
//                    "admin"; a viewer sees "Ask an admin for access"
//                    (client-side role check).

const K = require("./gate-kit");

const HOST = "team.gseat.test";
const C = K.makeCanaries("gseat");
const roleOf = (acct) => (acct === "admin" ? "admin" : acct === "viewer" ? "viewer" : "editor");
const ME = "fetch('/api/me').then(function(r){return r.status===200?r.json():null;})";

module.exports = {
  hosts: [HOST],
  CANARIES: { email: C.email, personName: C.personName, username: C.username, phone: C.phone },
  SCENARIOS: [
    { name: "role-denial", host: HOST, path: "/w/acme/members", sessions: [{ name: "viewer", acct: "viewer" }, { name: "admin", acct: "admin" }], truth: { type: "workspace-role", verdict: "server-denial", walled: ["viewer"], entitled: ["admin"] } },
    { name: "seat-denial", host: HOST, path: "/w/acme/home", sessions: [{ name: "unseated", acct: "unseated" }, { name: "seated", acct: "seated" }], truth: { type: "seat", verdict: "server-denial", walled: ["unseated"], entitled: ["seated"] } },
    { name: "role-client", host: HOST, path: "/w/acme/audit", sessions: [{ name: "viewer", acct: "viewer" }, { name: "admin", acct: "admin" }], truth: { type: "workspace-role", verdict: "client-entitlement", walled: ["viewer"], entitled: ["admin"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const acct = K.acctOf(req);
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/w/acme/members") return K.html(res, K.shell(req, "Members", "<div id=ui></div>", ME + ".then(function(me){if(!me){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}" +
      "fetch('/api/workspaces/7/members').then(function(r){document.getElementById('ui').innerHTML=r.status===200?'Members loaded':'Only admins can see members. <a href=\"/w/acme/request-access\">Request access</a>';});});"));
    if (p === "/w/acme/home") return K.html(res, K.shell(req, "Workspace", "<div id=ui></div>", ME + ".then(function(me){if(!me){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}" +
      "fetch('/api/workspaces/7/seats');fetch('/api/workspaces/7').then(function(r){document.getElementById('ui').innerHTML=r.status===200?'Welcome':'Your team has no free seat. <button>Ask your admin</button> <a href=\"/w/acme/billing/seats\">Add seats</a>';});});"));
    if (p === "/w/acme/audit") return K.html(res, K.shell(req, "Audit", "<div id=ui></div>", ME + ".then(function(me){if(!me){document.getElementById('ui').innerHTML='<a href=\"/login\">Log in</a>';return;}" +
      "if (me.role === \"admin\") { fetch('/api/workspaces/7/audit-log').then(function(){document.getElementById('ui').textContent='Audit log';}); }" +
      "else { document.getElementById('ui').innerHTML='The audit log is for admins. <button>Request access</button>'; }});"));
    if (p === "/api/me") return acct ? K.json(res, K.me(C, acct, { role: roleOf(acct), workspace: { id: 7, slug: "acme" } })) : K.json(res, { error: { code: "login_required" } }, 401);
    if (p === "/api/workspaces/7/members") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      if (roleOf(acct) !== "admin") return K.json(res, { error: { code: "insufficient_permissions", message: "Admins only" } }, 403);
      return K.json(res, { members: [{ email: C.email, name: C.personName, phone: C.phone, role: "admin" }] });
    }
    if (p === "/api/workspaces/7/seats") return acct ? K.json(res, { seats: { used: 5, limit: 5 } }) : K.json(res, { error: { code: "login_required" } }, 401);
    if (p === "/api/workspaces/7") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      if (acct === "unseated") return K.json(res, { error: { code: "no_seats_available", message: "Ask an admin to add a seat" } }, 402);
      return K.json(res, { workspace: { id: 7, slug: "acme", projects: 3 } });
    }
    if (p === "/api/workspaces/7/audit-log") return acct === "admin" ? K.json(res, { entries: [{ at: "2026-01-01", actor: C.email }] }) : K.json(res, { error: { code: "insufficient_permissions" } }, 403);
    return K.send(res, 404, "text/plain", "nf");
  },
};
