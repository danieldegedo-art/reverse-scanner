"use strict";

// Saved logins belong to a SITE (a registrable domain such as example.com),
// so a scan can pick them on its own. Pure; unit tested.
//
//   siteOf(url)                       "https://www.example.co.uk/x" -> "example.co.uk"
//   sitesOfExport(exp, urls)          sites the saved cookies / pages belong to
//   matchSessions(list, targetUrl)    the saved logins for the pasted URL's site
//   nameFor(site, existingNames)      "example.com", then "example.com (2)", ...
//   safeLoginUrl(url)                 origin + path only (no query, no fragment:
//                                     login links can carry tokens or e-mails)

const { registrableDomain } = require("../shared/psl");

function hostOf(url) { try { return new URL(url).hostname.toLowerCase(); } catch (e) { return null; } }
function siteOf(urlOrHost) {
  const h = /^[a-z][a-z0-9+.-]*:\/\//i.test(String(urlOrHost || "")) ? hostOf(urlOrHost) : String(urlOrHost || "").toLowerCase().replace(/:\d+$/, "").replace(/^\./, "");
  if (!h) return null;
  return registrableDomain(h) || h;
}

// Sites of a saved export: the domains its cookies were set for, plus the
// pages the login went through. Names only (domains); never a value.
function sitesOfExport(exp, urls) {
  const out = new Set();
  for (const c of (exp && exp.cookies) || []) { const s = siteOf(c.domain); if (s) out.add(s); }
  for (const o of (exp && exp.origins) || []) { const s = siteOf(o.origin || o); if (s) out.add(s); }
  for (const u of urls || []) { const s = siteOf(u); if (s) out.add(s); }
  return Array.from(out).sort();
}

// The site the login was for: where the window ended up after logging in,
// else the login page's site.
function primarySite(loginUrl, finalUrl) {
  const f = siteOf(finalUrl), l = siteOf(loginUrl);
  return f || l || null;
}

function matchSessions(list, targetUrl) {
  const site = siteOf(targetUrl);
  if (!site) return [];
  return (list || []).filter((s) => (s.site && s.site === site) || (Array.isArray(s.sites) && s.sites.includes(site)) || (!s.site && !s.sites && s.loginHost && siteOf(s.loginHost) === site));
}

function nameFor(site, existing) {
  const base = String(site || "session").slice(0, 60);
  const taken = new Set((existing || []).map((x) => String(x).toLowerCase()));
  if (!taken.has(base.toLowerCase())) return base;
  for (let i = 2; i < 100; i++) { const n = base + " (" + i + ")"; if (!taken.has(n.toLowerCase())) return n; }
  return base + " (" + Date.now() + ")";
}

function safeLoginUrl(url) {
  try { const u = new URL(url); if (!/^https?:$/.test(u.protocol)) return null; return u.origin + u.pathname; } catch (e) { return null; }
}

// Does a pasted URL look like a login page? (Decides whether Enter opens the
// login window or scans; the operator can always switch with one click.)
const LOGIN_PATH = /(^|[/._-])(log-?in|sign-?in|signin|login|auth|sso|oauth2?|session|account\/(log-?in|sign-?in)|users?\/(sign_in|login)|idp|saml)([/._?#-]|$)/i;
const LOGIN_HOST = /^(login|signin|sso|auth|accounts?|id|idp)\./i;
function looksLikeLogin(url) {
  try { const u = new URL(url); return LOGIN_PATH.test(u.pathname) || LOGIN_HOST.test(u.hostname) || /[?&](next|return_?to|redirect(_uri)?|continue)=/i.test(u.search) && /log|sign|auth/i.test(u.pathname); } catch (e) { return false; }
}

module.exports = { siteOf, sitesOfExport, primarySite, matchSessions, nameFor, safeLoginUrl, looksLikeLogin, hostOf };
