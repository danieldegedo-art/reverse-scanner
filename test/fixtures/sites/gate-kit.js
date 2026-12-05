"use strict";

// Shared helpers for the gate-mapping bench fixtures (bench-gate-*.js).
//
// Every fixture is a small synthetic site with a known gate. A state is
// chosen by the HttpOnly cookie `acct` (free, pro, viewer, admin, ...) set by
// a seeded session; no cookie = guest. Pages advance themselves with their own
// scripts (the tool never clicks or types). Each fixture plants unique values
// (an e-mail, a name, a session id, article text, an API key) in the channels
// it uses; the bench sweeps every output for them.
//
// A fixture exports { hosts, CANARIES, SCENARIOS, handle } where a scenario is
//   { name, path, host?, sessions: [{ name, acct }], loads?, env?, truth: {
//       type, verdict, walled?: [state names], entitled?: [...], limit? } }
// ("guest" names the guest state; truth.type is null for variance / risk).

const { html, json, send } = require("../server");
const { makeCanaries } = require("../../lib/canary");

function cookiesOf(req) {
  return Object.fromEntries(String(req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), decodeURIComponent(c.slice(i + 1))]; }));
}
const acctOf = (req) => cookiesOf(req).acct || null;

// A saved session for one account on one host (what the login window saves).
function sessionState(host, acct, C) {
  const exp = Math.round(Date.now() / 1000) + 86400 * 30;
  return { version: 2, savedAt: new Date().toISOString(), cookies: [
    { name: "acct", value: acct, domain: host, hostOnly: true, path: "/", expires: exp, secure: false, httpOnly: true, sameSite: "lax" },
    { name: "sid", value: (C && C.uuid7) || "0190a8b2-7c4e-7d21-9f3a-000000000000", domain: host, hostOnly: true, path: "/", expires: exp, secure: false, httpOnly: true, sameSite: "lax" },
  ], origins: [] };
}

// App shell: account controls the login check reads (Log out / Log in).
function shell(req, title, body, script, extraHead) {
  const a = acctOf(req);
  return "<!doctype html><html><head><title>" + title + "</title>" + (extraHead || "") +
    "<style>.locked{opacity:.4}.overlay{position:fixed;left:0;top:0;right:0;bottom:0;z-index:9999;background:rgba(255,255,255,.96)}.hidden{display:none}</style></head><body>" +
    "<nav>" + (a ? "<a href=\"/account\">Account</a> <a href=\"/logout\">Log out</a>" : "<a href=\"/login\">Log in</a>") + "</nav>" +
    "<main>" + body + "</main>" + (script ? "<script>" + script + "</script>" : "") + "</body></html>";
}

function articleText(C, n) {
  const base = (C && C.article) || "The quiet heron counted seventeen silver lanterns beside the frozen canal before dawn";
  return Array.from({ length: n || 18 }, (_, i) => "Paragraph " + (i + 1) + " " + base + " and the council reviewed item " + (i * 7 + 3) + " of the harbour plan with residents present.");
}

// The account record an app's /api/me returns (planted personal values).
function me(C, acct, extra) {
  return Object.assign({ id: C.uuid7, email: C.email, name: C.personName, username: C.username, plan: acct === "pro" || acct === "admin" || acct === "active" || acct === "seated" ? "pro" : "free" }, extra || {});
}

// Log in: GET shows the form; POST (the person submitting it) sets the
// account cookies and lands on /account, which shows "Log out".
function loginPage(req, res, ctx, C) {
  if (req.method === "POST") {
    const f = new URLSearchParams((ctx && ctx.body ? ctx.body.toString("utf-8") : ""));
    const acct = /pro/.test(f.get("email") || "") ? "pro" : "free";
    const exp = "; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax";
    res.writeHead(302, { location: "/account", "set-cookie": ["acct=" + acct + exp, "sid=" + ((C && C.uuid7) || "s") + exp], "cache-control": "no-store" });
    return res.end();
  }
  return html(res, shell(req, "Log in", "<form method=post action=/login><input name=email autocomplete=username><input type=password name=password autocomplete=current-password><button>Log in</button></form>"));
}
const accountPage = (req, res) => html(res, shell(req, "Your account", "<h1>Your account</h1><p>Plan and billing</p>"));

module.exports = { cookiesOf, acctOf, sessionState, shell, articleText, me, makeCanaries, html, json, send, loginPage, accountPage };
