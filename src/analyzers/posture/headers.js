"use strict";

// Response-header checks: CSP (rules ported from Google csp-evaluator),
// HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
// Permissions-Policy, COOP / COEP / CORP, disclosure headers, plus the
// header grade compatible with the legacy Mozilla Observatory table.
// Pure functions over header maps (lower-case names).

const BYPASS_HOSTS = /^(?:\*\.)?(ajax\.googleapis\.com|cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|www\.google\.com|google\.com|accounts\.google\.com|\*\.google\.com|maps\.googleapis\.com|\*\.googleapis\.com|www\.gstatic\.com|\*\.gstatic\.com|code\.angularjs\.org|yandex\.st|api\.twitter\.com|\*\.twitter\.com|graph\.facebook\.com|\*\.yahooapis\.com|\*\.vk\.com|api\.vk\.com)$/i;
const DEPRECATED = ["block-all-mixed-content", "plugin-types", "referrer", "reflected-xss", "prefetch-src", "disown-opener"];

function parseCsp(v) {
  const d = {};
  for (const part of String(v || "").split(";")) {
    const t = part.trim().split(/\s+/).filter(Boolean);
    if (!t.length) continue;
    const name = t[0].toLowerCase();
    if (!(name in d)) d[name] = t.slice(1);
  }
  return d;
}

// Returns { strict, findings: [{ id, severity, detail }], directives }
function evaluateCsp(value, opts) {
  const o = opts || {};
  const d = parseCsp(value);
  const F = [];
  const add = (id, severity, detail) => F.push({ id, severity, detail });
  const script = d["script-src"] || d["default-src"];
  const obj = d["object-src"] || d["default-src"];
  const has = (arr, re) => (arr || []).some((x) => re.test(x));
  const nonceOrHash = has(script, /^'(nonce-|sha(256|384|512)-)/i);
  const strictDynamic = has(script, /^'strict-dynamic'$/i);
  if (!script) add("csp.script-src-missing", "high", "no script-src and no default-src: scripts are unrestricted");
  else {
    if (has(script, /^'unsafe-inline'$/i)) add("csp.unsafe-inline", nonceOrHash ? "info" : "high", nonceOrHash ? "'unsafe-inline' is ignored by CSP2+ browsers because a nonce/hash is present" : "'unsafe-inline' allows inline script execution");
    if (has(script, /^'unsafe-eval'$/i)) add("csp.unsafe-eval", "medium", "'unsafe-eval' allows eval()/new Function()");
    const wild = (script || []).filter((x) => /^(\*|https?:|data:|blob:|filesystem:)$/i.test(x));
    if (wild.length && !strictDynamic) add("csp.script-wildcard", "high", "script-src allows " + wild.join(" "));
    const bypass = (script || []).filter((x) => BYPASS_HOSTS.test(x.replace(/^https?:\/\//, "").replace(/\/.*$/, "")));
    if (bypass.length && !strictDynamic) add("csp.bypassable-host", "high", "allowlisted host(s) with known JSONP / Angular bypasses: " + bypass.join(" "));
    const hosts = (script || []).filter((x) => !/^'/.test(x) && !/^(\*|https?:|data:|blob:)$/i.test(x));
    if ((hosts.length || has(script, /^'self'$/i)) && !strictDynamic && !nonceOrHash) add("csp.allowlist", "medium", "host / 'self' allowlist without nonces or strict-dynamic can usually be bypassed");
    if (has(script, /^http:\/\//i)) add("csp.http-source", "medium", "plain-http script source");
    const shortNonce = (script || []).filter((x) => /^'nonce-/.test(x) && x.length - 9 < 8);
    if (shortNonce.length) add("csp.short-nonce", "medium", "nonce shorter than 8 characters");
  }
  if (!obj || !(obj.length === 1 && /^'none'$/i.test(obj[0]))) {
    if (!obj) add("csp.object-src-missing", "high", "no object-src / default-src: plugins can load scripts");
    else if (has(obj, /^(\*|https?:|data:)$/i)) add("csp.object-src-wildcard", "high", "object-src allows " + obj.join(" "));
  }
  if (nonceOrHash && !d["base-uri"]) add("csp.base-uri-missing", "high", "nonces/hashes without base-uri: <base> injection can redirect relative scripts");
  if (!d["frame-ancestors"]) add("csp.frame-ancestors-missing", "info", "no frame-ancestors (X-Frame-Options decides framing)");
  if (!d["report-uri"] && !d["report-to"]) add("csp.no-reporting", "info", "no report-uri / report-to");
  const dep = DEPRECATED.filter((x) => x in d);
  if (dep.length) add("csp.deprecated", "info", "deprecated directive(s): " + dep.join(", "));
  if (o.paymentPage) {
    if (!d["form-action"]) add("csp.form-action-missing", "medium", "payment page without form-action");
    for (const k of ["connect-src", "img-src"]) if (has(d[k] || d["default-src"], /^(\*|https:)$/i)) add("csp.exfil-" + k, "low", k + " allows any host (exfiltration channel)");
  }
  const baseOk = d["base-uri"] && d["base-uri"].length === 1 && /^'(none|self)'$/i.test(d["base-uri"][0]);
  const strict = !!(nonceOrHash && strictDynamic && obj && obj.length === 1 && /^'none'$/i.test(obj[0]) && baseOk);
  const nonces = (script || []).filter((x) => /^'nonce-/.test(x)).map((x) => x.slice(7, -1));
  return { strict, findings: F, directives: Object.keys(d), nonceOrHash, nonces };
}

function hsts(v, https) {
  if (!https) return { status: "n/a", note: "not an HTTPS response" };
  if (!v) return { status: "fail", severity: "medium", note: "missing" };
  const m = /max-age\s*=\s*"?(\d+)/i.exec(v);
  const age = m ? parseInt(m[1], 10) : null;
  const sub = /includesubdomains/i.test(v), pre = /preload/i.test(v);
  if (age == null) return { status: "fail", severity: "medium", note: "invalid (no max-age)", maxAge: null };
  if (age === 0) return { status: "fail", severity: "medium", note: "max-age=0 disables HSTS", maxAge: 0 };
  const out = { maxAge: age, includeSubDomains: sub, preload: pre };
  if (age >= 31536000) Object.assign(out, { status: "pass", note: "max-age >= 1 year" + (sub ? "" : "; no includeSubDomains") });
  else if (age >= 15768000) Object.assign(out, { status: "warn", severity: "low", note: "max-age between 6 and 12 months" });
  else Object.assign(out, { status: "fail", severity: "medium", note: "max-age below 6 months" });
  if (!sub && out.status === "pass") { out.status = "warn"; out.severity = "low"; }
  out.preloadEligible = age >= 31536000 && sub && pre;
  return out;
}

function headerChecks(h, opts) {
  const o = opts || {};
  const R = {};
  const csp = h["content-security-policy"], cspRo = h["content-security-policy-report-only"], metaCsp = o.metaCsp || null;
  const enforced = [csp, metaCsp].filter(Boolean).join(";");
  R.csp = enforced ? Object.assign({ present: true, source: csp ? "header" : "meta" }, evaluateCsp(enforced, o)) : { present: false, reportOnly: !!cspRo };
  if (cspRo) R.cspReportOnly = evaluateCsp(cspRo, o);
  R.hsts = hsts(h["strict-transport-security"], o.https);
  const xfo = String(h["x-frame-options"] || "").trim().toUpperCase();
  const fa = enforced && /frame-ancestors/i.test(csp || "");
  R.xfo = xfo === "DENY" || xfo === "SAMEORIGIN" ? { status: "pass", value: xfo } : /^ALLOW-FROM/.test(xfo) ? { status: "warn", value: xfo, note: "ALLOW-FROM is not supported by modern browsers" } : xfo ? { status: "fail", value: xfo, note: "invalid value" } : fa ? { status: "pass", note: "via CSP frame-ancestors" } : { status: "fail", severity: o.paymentPage ? "high" : "medium", note: "no X-Frame-Options and no frame-ancestors: clickjacking" + (o.paymentPage ? " of purchase / cancel buttons" : "") };
  R.xcto = /nosniff/i.test(h["x-content-type-options"] || "") ? { status: "pass" } : { status: "warn", severity: "low", note: "X-Content-Type-Options: nosniff missing" };
  const rp = String(h["referrer-policy"] || o.metaReferrer || "").toLowerCase().split(",").map((x) => x.trim()).filter(Boolean).pop() || "";
  R.referrer = !rp ? { status: "info", note: "absent (browser default strict-origin-when-cross-origin applies)" } : /^(strict-origin|strict-origin-when-cross-origin|same-origin|no-referrer)$/.test(rp) ? { status: "pass", value: rp } : /^(unsafe-url|no-referrer-when-downgrade|origin-when-cross-origin)$/.test(rp) ? { status: "warn", severity: "medium", value: rp, note: "leaks full URLs cross-origin" } : { status: "info", value: rp };
  const pp = h["permissions-policy"] || h["feature-policy"];
  R.permissions = pp ? { status: "info", value: String(pp).slice(0, 200), paymentAllowed: /payment=\(\)/.test(pp) ? "blocked (Apple Pay / Payment Request disabled)" : /payment/.test(pp) ? "restricted" : "not listed" } : { status: "info", note: "absent" };
  const coop = String(h["cross-origin-opener-policy"] || "").toLowerCase();
  R.coop = /^same-origin(-allow-popups)?/.test(coop) ? { status: "pass", value: coop } : { status: "info", value: coop || null, note: coop ? "" : "absent (popup-based PSP flows may require same-origin-allow-popups)" };
  R.coep = { status: "info", value: h["cross-origin-embedder-policy"] || null };
  R.corp = { status: h["cross-origin-resource-policy"] ? "pass" : "info", value: h["cross-origin-resource-policy"] || null };
  return R;
}

const DISCLOSE = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via", "x-runtime", "x-version", "x-backend-server", "x-served-by"];
function disclosure(h) {
  const out = [];
  for (const k of Object.keys(h || {})) {
    // A value redacted at ingest proves presence only (never print the placeholder).
    const v = /^\[REDACTED/.test(String(h[k] || "")) ? "(present; value redacted)" : String(h[k] || "");
    if (DISCLOSE.includes(k) && (k !== "server" || /\d/.test(v)) && (k !== "via" || /\d/.test(v))) out.push({ header: k, value: v.slice(0, 80), severity: "low" });
    else if (/^x-envoy-/.test(k)) out.push({ header: k, value: v.slice(0, 40), severity: "low" });
    else if (k === "x-debug-token-link" || k === "x-debug-token") out.push({ header: k, value: "(present)", severity: "medium" });
    else if (k === "sourcemap" || k === "x-sourcemap") out.push({ header: k, value: "(present)", severity: "medium" });
    if (/\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/.test(v)) out.push({ header: k, value: "(private IP address)", severity: "low" });
  }
  return out;
}

// Legacy Mozilla Observatory scoring (values from the legacy GitHub table;
// the current MDN v2 values are unverified). Bonuses only at >= 90.
function observatoryGrade(input) {
  const i = input || {};
  const items = [];
  let score = 100; const bonus = [];
  const pen = (n, why) => { score -= n; items.push({ delta: -n, why }); };
  const bon = (n, why) => { bonus.push({ delta: n, why }); };
  if (!i.csp || !i.csp.present) pen(25, "CSP not implemented");
  else if (i.csp.findings.some((f) => f.id === "csp.unsafe-inline" && f.severity === "high") || i.csp.findings.some((f) => f.id === "csp.script-wildcard")) pen(20, "CSP allows unsafe-inline / wildcard scripts");
  else if (i.csp.findings.some((f) => f.id === "csp.unsafe-eval")) pen(10, "CSP allows unsafe-eval");
  else if (i.csp.strict) bon(10, "strict CSP");
  else bon(5, "CSP without unsafe-inline / unsafe-eval");
  if (i.sessionCookie) {
    if (!i.sessionCookie.secure && i.https) pen(40, "session cookie without Secure");
    else if (!i.sessionCookie.httpOnly) pen(30, "session cookie without HttpOnly");
    else if (i.sessionCookie.sameSite && i.sessionCookie.sameSite !== "no_restriction") bon(5, "session cookies Secure + HttpOnly + SameSite");
  }
  if (i.https) {
    if (!i.hsts || i.hsts.status === "fail") pen(i.hsts && i.hsts.maxAge ? 10 : 20, i.hsts && i.hsts.maxAge ? "HSTS max-age below 6 months" : "HSTS not implemented");
    else if (i.hsts.preloadEligible) bon(5, "HSTS preload-eligible");
  }
  if (!i.xfo || i.xfo.status === "fail") pen(20, "X-Frame-Options / frame-ancestors missing");
  else if (i.xfo.note === "via CSP frame-ancestors") bon(5, "framing restricted via CSP frame-ancestors");
  if (!i.xcto || i.xcto.status !== "pass") pen(5, "X-Content-Type-Options missing");
  if (i.sri) {
    if (i.sri.thirdPartyHttp) pen(50, "third-party scripts over HTTP without SRI");
    else if (i.sri.thirdPartyWithout) pen(5, "third-party scripts without SRI (loaded over HTTPS)");
    else if (i.sri.thirdPartyWith) bon(5, "all third-party scripts use SRI");
  }
  if (i.corsUniversal) pen(50, "CORS: universal access on first-party resources");
  if (i.referrer && i.referrer.status === "pass") bon(5, "Referrer-Policy private");
  else if (i.referrer && i.referrer.status === "warn") pen(5, "Referrer-Policy unsafe");
  if (score >= 90) for (const b of bonus) { score += b.delta; items.push(b); }
  const g = score >= 100 ? "A+" : score >= 90 ? "A" : score >= 85 ? "A-" : score >= 80 ? "B+" : score >= 70 ? "B" : score >= 65 ? "B-" : score >= 60 ? "C+" : score >= 50 ? "C" : score >= 45 ? "C-" : score >= 40 ? "D+" : score >= 30 ? "D" : score >= 25 ? "D-" : "F";
  return { score: Math.max(0, score), grade: g, items, note: "legacy Mozilla Observatory scoring table (current MDN Observatory v2 values unverified); redirection test NOT performed" };
}

module.exports = { parseCsp, evaluateCsp, hsts, headerChecks, disclosure, observatoryGrade };
