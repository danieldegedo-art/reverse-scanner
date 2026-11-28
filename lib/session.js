"use strict";

// Session-state cookie mapping (pure; unit tested).
//
// Capture keeps every attribute needed for a faithful restore (hostOnly,
// sameSite, session). Restore:
//  - host-only cookies and __Host- cookies are set WITHOUT `domain`
//    (passing domain would widen host-only cookies to subdomains and makes
//    Chromium reject __Host- cookies, which forbid a Domain attribute)
//  - sameSite is preserved (Electron defaults to lax otherwise, which silently
//    stops SameSite=None cookies from being sent cross-site)
//  - expired cookies are skipped with a reason instead of being "restored"
//  - every failure is reported by name; nothing is swallowed

function captureCookie(c) {
  return {
    name: c.name,
    value: c.value,
    domain: c.domain,
    hostOnly: !!c.hostOnly,
    path: c.path || "/",
    expires: c.expirationDate || -1,
    httpOnly: !!c.httpOnly,
    secure: !!c.secure,
    sameSite: c.sameSite || "unspecified",
    session: !!c.session,
  };
}

// Accepts Electron values (unspecified|no_restriction|lax|strict) and the
// common spellings found in exported state files (None|Lax|Strict).
function normalizeSameSite(v) {
  if (v == null) return null;
  const s = String(v).toLowerCase();
  if (s === "no_restriction" || s === "none") return "no_restriction";
  if (s === "lax") return "lax";
  if (s === "strict") return "strict";
  if (s === "unspecified") return "unspecified";
  return null;
}

// Saved cookie -> details for session.cookies.set(). Returns { details } or
// { skip: reason }.
function toSetDetails(c, nowSec) {
  if (!c || !c.name) return { skip: "missing name" };
  const rawDomain = String(c.domain || "");
  const host = rawDomain.replace(/^\./, "");
  if (!host) return { skip: "missing domain" };
  const now = nowSec != null ? nowSec : Date.now() / 1000;
  if (c.expires && c.expires > 0 && c.expires < now) return { skip: "expired" };
  const hostOnly = c.hostOnly != null ? !!c.hostOnly : !rawDomain.startsWith(".");
  const path = c.path || "/";
  const details = {
    url: (c.secure ? "https" : "http") + "://" + host + path,
    name: c.name,
    value: c.value == null ? "" : String(c.value),
    path,
    secure: !!c.secure,
    httpOnly: !!c.httpOnly,
  };
  if (!hostOnly && !c.name.startsWith("__Host-")) details.domain = "." + host;
  const ss = normalizeSameSite(c.sameSite);
  if (ss) details.sameSite = ss;
  if (c.expires && c.expires > 0) details.expirationDate = c.expires;
  return { details };
}

// Restore all cookies into an Electron session. Returns a full account:
// { total, applied, failed:[{name,domain,reason}], skipped:[{name,domain,reason}] }
async function restoreCookies(ses, cookies, nowSec) {
  const out = { total: 0, applied: 0, failed: [], skipped: [] };
  for (const c of cookies || []) {
    out.total++;
    const r = toSetDetails(c, nowSec);
    if (r.skip) { out.skipped.push({ name: c && c.name, domain: c && c.domain, reason: r.skip }); continue; }
    try { await ses.cookies.set(r.details); out.applied++; }
    catch (e) { out.failed.push({ name: c.name, domain: c.domain, reason: String(e && e.message || e).slice(0, 160) }); }
  }
  return out;
}

module.exports = { captureCookie, toSetDetails, normalizeSameSite, restoreCookies };
