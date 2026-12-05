"use strict";

// Fixture for the automatic plan's load policy (test/e2e/m3-adaptive.test.js).
//   /busy       the 2nd view of each visitor is answered 429 with
//               Retry-After: 2; every other view is a normal article
//   /down       always 503 with Retry-After: 120 (longer than we wait)
//   /expired    the page never recognises a session (shows "Log in"):
//               a saved login that no longer works
//   /challenge  a bot challenge (403 "Just a moment...", cf-mitigated)

const { html, send } = require("../server");

const PARAS = Array.from({ length: 14 }, (_, i) => "Paragraph " + (i + 1) + " about the river ferry timetable, the new pier and what the harbour board decided at its meeting.");
const cookiesOf = (req) => Object.fromEntries(String(req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; }));
const page = (title) => "<!doctype html><html><head><title>" + title + "</title></head><body><nav><a href=\"/login\">Log in</a></nav><article><h1>" + title + "</h1>" + PARAS.map((t) => "<p>" + t + "</p>").join("") + "</article></body></html>";

function sessionState() {
  return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: "sid", value: "stale-session", domain: "adapt.rsfix.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
}

module.exports = {
  hosts: ["adapt.rsfix.test"],
  sessionState,
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const c = cookiesOf(req);
    if (p === "/busy") {
      const n = (parseInt(c.n || "0", 10) || 0) + 1;
      const h = { "set-cookie": "n=" + n + "; Path=/" };
      if (n === 2) return send(res, 429, "text/html; charset=utf-8", "<!doctype html><title>Slow down</title><p>Too many requests</p>", Object.assign({ "retry-after": "2" }, h));
      return html(res, page("Ferry"), h);
    }
    if (p === "/down") return send(res, 503, "text/html; charset=utf-8", "<!doctype html><title>Maintenance</title><p>Back soon</p>", { "retry-after": "120" });
    if (p === "/expired") return html(res, page("Pier"));
    if (p === "/challenge" || p.startsWith("/cdn-cgi/")) {
      if (p.startsWith("/cdn-cgi/")) return send(res, 200, "application/javascript", "/* challenge */");
      return send(res, 403, "text/html; charset=utf-8", "<!doctype html><html><head><title>Just a moment...</title></head><body><script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1\"></script></body></html>", { "cf-mitigated": "challenge", "set-cookie": "__cf_bm=abc; Path=/; HttpOnly" });
    }
    return send(res, 404, "text/plain", "nf");
  },
};
