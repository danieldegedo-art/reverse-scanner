"use strict";

// Security posture, payment and privacy analyzer (M8). Pure.
// Produces facts.posture (page class, TLS, header matrix + CSP breakdown,
// authenticated caching, cookie table, storage & tokens, auth flow, CORS,
// script inventory + PCI DSS 6.4.3 / 11.6.1 support tables and baseline,
// payment integration, guest-vs-session access, disclosure, privacy, public
// metadata) and findings. Two scores, never merged: a header grade
// compatible with the legacy Mozilla Observatory table, and a risk rating
// over ALL findings of the scan.

const { makeFinding } = require("../../model/finding");
const { primaryOf } = require("../../model/evidence");
const { makeFirstParty, parseUrl, hostPath } = require("../derive");
const H = require("./headers");
const C = require("./checks");

const A = "posture@1";
const NOT_TESTED = [
  "forced browsing / sensitive-path probes (/.git, /.env, backups, admin wordlists)",
  "CORS origin reflection with a foreign or null Origin", "HTTP method tampering, request replay or modification",
  "price / plan / coupon / ID / cookie / storage / JWT tampering", "IDOR enumeration, open-redirect probes, cache deception / poisoning, host-header injection",
  "TLS version / cipher enumeration (only the negotiated parameters are reported)", "clicking buy / subscribe / cancel, creating payment intents, logout automation",
  "anything inside PSP iframes or PSP infrastructure", "clickjacking or CSRF proof-of-concept submissions, brute force",
  "logout / session rotation (observable only in a manual Record Flow)", "HTTP -> HTTPS redirection (needs an http:// start URL)",
];

function pageClass(passes) {
  const pay = [], acct = [];
  for (const p of passes) {
    const e = p.evidence;
    const inputs = (e.dom && e.dom.sensitiveInputs) || [];
    if (inputs.some((x) => /card|cvc|expiry/.test(x.kind))) pay.push("card input (" + p.label + ")");
    if ((e.frameDoms || []).some((fd) => { const u = parseUrl(fd.url); return u && C.PSP.some(([re]) => re.test(u.hostname)); })) pay.push("PSP iframe (" + p.label + ")");
    if ((e.requests || []).some((r) => /^(POST|PUT)$/.test(r.method || "") && /checkout|payment_intents|subscriptions|\/pay\b|\/billing/i.test(r.url))) pay.push("checkout call (" + p.label + ")");
    if (inputs.some((x) => x.kind === "password")) acct.push("password input (" + p.label + ")");
    if (/\/(account|profile|settings|my-?account|billing)/i.test(String(e.finalUrl || ""))) acct.push("account URL");
  }
  return { payment: Array.from(new Set(pay)), account: Array.from(new Set(acct)) };
}

function cachingAuthenticated(passes, fp) {
  const rows = [];
  const { isGuestPass, isSessionPass } = require("../../model/evidence");
  const guest = passes.find((p) => isGuestPass(p, { passes }));
  const gmap = guest ? new Map((guest.evidence.requests || []).map((r) => [(r.method || "GET") + " " + r.url, r])) : new Map();
  for (const p of passes.filter((x) => isSessionPass(x, { passes }))) for (const r of p.evidence.requests || []) {
    const u = parseUrl(r.url); if (!u || !fp(u.hostname) || r.status == null || r.status >= 400) continue;
    if (!/^(document|xhr|fetch)$/.test(r.resourceType || "")) continue;
    const authed = (r.cookiesSent || []).length > 0 || !!(r.reqHeaders && r.reqHeaders.authorization);
    if (!authed) continue;
    const g = gmap.get((r.method || "GET") + " " + r.url);
    const bh = (x) => x.bodySha256 || x.bodyHmac || null;
    const personalized = (g && bh(g) && bh(r) && bh(g) !== bh(r)) || r.pii || (r.content && r.content.keys && r.content.keys.length);
    if (!personalized) continue;
    const cc = String(r.respHeaders["cache-control"] || "").toLowerCase();
    const vary = String(r.respHeaders.vary || "").toLowerCase();
    const shared = !/\b(private|no-store)\b/.test(cc) && (/\bpublic\b/.test(cc) || /s-maxage=[1-9]/.test(cc) || (/max-age=[1-9]/.test(cc) && !/no-cache/.test(cc)));
    const hit = ["x-cache", "cf-cache-status", "x-vercel-cache", "x-nextjs-cache"].some((k) => /\bhit\b/i.test(String(r.respHeaders[k] || ""))) || (parseInt(r.respHeaders.age, 10) || 0) > 0;
    const setCookie = !!r.respHeaders["set-cookie"];
    rows.push({ pass: p.label, endpoint: (r.method || "GET") + " " + hostPath(u), cacheControl: cc || null, vary: vary || null, sharedCacheable: shared, varyCookie: /\b(cookie|authorization|\*)\b/.test(vary), cdnHit: hit, setCookieOnCacheable: shared && setCookie, fromServiceWorker: !!r.fromServiceWorker, ref: { t: "req", pass: p.label, id: r.requestId } });
    if (rows.length >= 30) break;
  }
  return rows;
}

function run(view) {
  const bundle = view.bundle;
  // Crawled pages contribute headers, scripts, payment and access evidence;
  // leak-channel loads (crawler UA / no-JS) do not.
  const { isLeakPass } = require("../../model/evidence");
  const passes = (bundle.passes || []).filter((p) => !isLeakPass(p, bundle));
  const primary = primaryOf(bundle);
  const target = parseUrl(bundle.scan.target) || { hostname: "", protocol: "https:" };
  const fp = makeFirstParty(target.hostname, (bundle.scan.config && bundle.scan.config.scope && bundle.scan.config.scope.extraFirstPartyHosts) || []);
  const facts0 = view.facts || {};
  const pc = pageClass(passes);
  const ctx = { fp, https: target.protocol === "https:", paymentPage: pc.payment.length > 0, accountPage: pc.account.length > 0, targetHost: target.hostname, static: facts0.static || null };
  ctx.cardFieldsTop = passes.some((p) => ((p.evidence.dom && p.evidence.dom.sensitiveInputs) || []).some((x) => /card|cvc/.test(x.kind)));
  const issues = [];
  const P = { pageClass: pc, notTested: NOT_TESTED };

  // Headers per main document (each state) and per first-party API host.
  P.headers = [];
  for (const p of passes) {
    const d = (p.evidence.requests || []).find((r) => r.isDocument && (r.step || 1) === 1) || (p.evidence.requests || []).find((r) => r.isDocument);
    if (!d) { P.headers.push({ pass: p.label, missing: "main document NOT CAPTURED" }); continue; }
    const dom = p.evidence.dom || {};
    const hc = H.headerChecks(d.respHeaders || {}, { https: /^https:/.test(d.url), paymentPage: ctx.paymentPage, metaCsp: dom.metaSecurity && dom.metaSecurity.csp, metaReferrer: dom.metaSecurity && dom.metaSecurity.referrer });
    P.headers.push({ pass: p.label, url: d.url, status: d.status, checks: hc, disclosure: H.disclosure(d.respHeaders || {}), ref: { t: "req", pass: p.label, id: d.requestId } });
  }
  const main = P.headers.find((h) => h.checks) || null;
  if (main) {
    const hc = main.checks, ev = [main.ref];
    if (!hc.csp.present) issues.push({ rule: "csp.missing", category: "csp", severity: ctx.paymentPage ? "high" : "medium", confidence: "confirmed", title: "No enforced Content-Security-Policy on the main document" + (hc.csp.reportOnly ? " (Report-Only only)" : ""), evidence: ev, refs: ["ASVS 3.4.3"] });
    else for (const f of hc.csp.findings.filter((x) => x.severity !== "info")) issues.push({ rule: f.id, category: "csp", severity: f.severity, confidence: "confirmed", title: "CSP: " + f.detail, evidence: ev, refs: ["csp-evaluator", "ASVS 3.4.3"] });
    if (hc.cspReportOnly && !hc.csp.present) issues.push({ rule: "csp.report-only", category: "csp", severity: "low", confidence: "confirmed", title: "CSP is Report-Only (not enforced)", evidence: ev });
    if (hc.hsts.status === "fail") issues.push({ rule: "hsts." + (hc.hsts.note || "").split(" ")[0], category: "headers", severity: hc.hsts.severity || "medium", confidence: "confirmed", title: "HSTS " + hc.hsts.note, evidence: ev, refs: ["ASVS 3.4.1"] });
    else if (hc.hsts.status === "warn") issues.push({ rule: "hsts.weak", category: "headers", severity: "low", confidence: "confirmed", title: "HSTS weak: " + hc.hsts.note + (hc.hsts.includeSubDomains === false ? "; no includeSubDomains" : ""), evidence: ev });
    if (hc.xfo.status === "fail") issues.push({ rule: "headers.clickjacking", category: "headers", severity: hc.xfo.severity || "medium", confidence: "confirmed", title: "Framing not restricted: " + hc.xfo.note, evidence: ev, refs: ["ASVS 3.4.6"] });
    if (hc.xcto.status !== "pass") issues.push({ rule: "headers.xcto", category: "headers", severity: "low", confidence: "confirmed", title: hc.xcto.note, evidence: ev, refs: ["ASVS 3.4.4"] });
    if (hc.referrer.status === "warn") issues.push({ rule: "headers.referrer", category: "headers", severity: "medium", confidence: "confirmed", title: "Referrer-Policy " + hc.referrer.value + " " + hc.referrer.note, evidence: ev });
    for (const d of main.disclosure) issues.push({ rule: "headers.disclosure." + d.header, category: "headers", severity: d.severity, confidence: "confirmed", title: "Disclosure header " + d.header + ": " + d.value, evidence: ev });
    // Static CSP nonce across states.
    const nonces = P.headers.filter((h) => h.checks && h.checks.csp.nonces && h.checks.csp.nonces.length).map((h) => h.checks.csp.nonces[0]);
    if (nonces.length >= 2 && new Set(nonces).size === 1) issues.push({ rule: "csp.static-nonce", category: "csp", severity: "high", confidence: "confirmed", title: "CSP nonce is identical across states / loads (static nonce defeats CSP)", evidence: ev });
  }
  // Disclosure on first-party API responses (deduped by header).
  const seenDisc = new Set((main ? main.disclosure : []).map((d) => d.header));
  for (const p of passes) for (const r of p.evidence.requests || []) {
    const u = parseUrl(r.url); if (!u || !fp(u.hostname) || r.isDocument) continue;
    for (const d of H.disclosure(r.respHeaders || {})) if (!seenDisc.has(d.header)) { seenDisc.add(d.header); issues.push({ rule: "headers.disclosure." + d.header, category: "headers", severity: d.severity, confidence: "confirmed", title: "Disclosure header " + d.header + ": " + d.value + " (" + u.host + ")", evidence: [{ t: "req", pass: p.label, id: r.requestId }] }); }
  }

  // Authenticated caching.
  P.caching = cachingAuthenticated(passes, fp);
  for (const c of P.caching) {
    if (c.sharedCacheable) issues.push({ rule: "cache.authenticated-shared", category: "headers", severity: "high", confidence: c.cdnHit ? "confirmed" : "inferred", title: "Personalized / authenticated response is shared-cacheable" + (c.cdnHit ? " and was served from a CDN cache" : "") + ": " + c.endpoint + " (Cache-Control: " + (c.cacheControl || "none") + (c.varyCookie ? "" : ", no Vary: Cookie") + ")", evidence: [c.ref] });
    else if (!c.cacheControl) issues.push({ rule: "cache.authenticated-no-cc", category: "headers", severity: "medium", confidence: "confirmed", title: "Authenticated response without Cache-Control: " + c.endpoint, evidence: [c.ref] });
    if (c.setCookieOnCacheable) issues.push({ rule: "cache.set-cookie-cacheable", category: "headers", severity: "high", confidence: "confirmed", title: "Set-Cookie on a shared-cacheable response: " + c.endpoint, evidence: [c.ref] });
  }

  // Cookies, tokens & auth, CORS, TLS per state (deduplicated by rule+title).
  P.cookies = []; P.tokens = []; P.cors = []; P.tls = [];
  for (const p of passes) {
    const ck = C.cookies(p, ctx); P.cookies.push({ pass: p.label, rows: ck.rows, blocked: ck.blocked }); issues.push(...ck.issues);
    const ta = C.tokensAndAuth(p, ctx, ck.rows); P.tokens.push({ pass: p.label, stored: ta.stored, inUrl: ta.inUrl.map((x) => ({ endpoint: x.endpoint, thirdParty: x.thirdParty })), authz: ta.authz, csrf: ta.csrf.map((x) => ({ endpoint: x.endpoint, signals: x.signals })), oauth: ta.oauth }); issues.push(...ta.issues);
    const co = C.cors(p, ctx); P.cors.push({ pass: p.label, rows: co.rows }); issues.push(...co.issues);
    const tl = C.tls(p, ctx); P.tls.push({ pass: p.label, hosts: tl.hosts, mixed: tl.mixed }); issues.push(...tl.issues);
  }
  // Tamperable client state: entitlement / meter values readable & writable by page scripts.
  const tamper = [];
  for (const p of passes) {
    const last = ((p.evidence.storage && p.evidence.storage.snapshots) || []).slice(-1)[0]; if (!last) continue;
    for (const it of last.items || []) if ((it.num != null || it.bool != null) && /(premium|subscri|plan|tier|entitle|member|paid|meter|views?_?left|article.{0,8}count|access)/i.test(it.key)) tamper.push({ pass: p.label, where: it.area + "['" + it.key + "']", value: it.bool != null ? it.bool : it.num });
    for (const c of last.cookies || []) if (!c.httpOnly && (c.num != null || c.bool != null) && /(premium|subscri|plan|tier|entitle|member|paid|meter|views?_?left|article.{0,8}count)/i.test(c.name)) tamper.push({ pass: p.label, where: "cookie '" + c.name + "' (readable by page scripts)", value: c.bool != null ? c.bool : c.num });
  }
  P.tamperable = tamper.slice(0, 20);
  if (tamper.length) issues.push({ rule: "client-state.tamperable", category: "access", severity: "medium", confidence: "inferred", title: "Entitlement / meter state kept as plain values the browser can change: " + Array.from(new Set(tamper.map((t) => t.where))).slice(0, 4).join(", ") + " - server trust NOT OBSERVED (never modified)", evidence: [] });

  // Scripts / PCI, payment, access, privacy, metadata.
  const sc = C.scripts(passes, ctx); issues.push(...sc.issues);
  P.scripts = { inventory: sc.inventory, tagManagers: sc.tagManagers, sessionReplay: sc.sessionReplay, listeners: sc.listeners, listenersCaptured: sc.listenersCaptured };
  P.pci = {
    note: "Support tables only: the tool supports PCI DSS 6.4.3 / 11.6.1 evidence collection; it does not satisfy the requirements (one user agent, one location; skimmers can cloak).",
    req643: sc.inventory.map((s) => ({ script: s.url, party: s.firstParty ? "first" : "third", sri: s.sri, sha384: s.sri384, authorized: "", justification: "" })),
  };
  P.baseline = {
    headers: main && main.checks ? (() => { const d = (primary && (primary.evidence.requests || []).find((r) => r.isDocument)) || {}; const h = d.respHeaders || {}; const out = {}; for (const k of ["content-security-policy", "content-security-policy-report-only", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy"]) out[k] = h[k] || null; return out; })() : null,
    scripts: sc.inventory.map((s) => ({ url: s.url, sri384: s.sri384, sha256: s.sha256 })).sort((a, b) => a.url.localeCompare(b.url)),
  };
  const pay = C.payment(passes, ctx, facts0.secrets || []); P.payment = pay.facts; issues.push(...pay.issues);
  if (facts0.paywall) { const c5 = (facts0.paywall.claims || []).find((c) => c.id === "C5"); if (c5) P.payment.entitlementDifferential = c5.status + ": " + (c5.value || c5.reason || "?"); }
  const ac = C.access(passes, ctx); P.access = ac.facts; issues.push(...ac.issues);
  const pr = C.privacy(passes, ctx, (facts0.paywall && facts0.paywall.vendors) || []); P.privacy = pr.facts; issues.push(...pr.issues);
  const md = C.metadata(bundle.metadata || []); P.metadata = md.facts; issues.push(...md.issues);
  // Browser-reported issues (Audits) summary.
  P.browserIssues = {};
  for (const p of passes) for (const x of (p.evidence.diagnostics && p.evidence.diagnostics.issues) || []) P.browserIssues[x.code] = (P.browserIssues[x.code] || 0) + x.count;

  // Context: raise one level on payment / account pages for header & cookie findings.
  const RAISE = { low: "medium", medium: "high", high: "high", critical: "critical", info: "info" };
  for (const i of issues) if ((ctx.paymentPage || ctx.accountPage) && /^(cookies|headers|csp)$/.test(i.category) && !/disclosure|xcto/.test(i.rule) && !i.raised) { i.severity = RAISE[i.severity]; i.raised = true; i.title += " [raised: " + (ctx.paymentPage ? "payment" : "account") + " page]"; }

  // Score (a): header grade.
  const authCookie = (P.cookies[0] && P.cookies[0].rows.find((c) => c.class === "auth" && c.firstParty)) || null;
  const third = sc.inventory.filter((s) => !s.firstParty);
  P.grade = H.observatoryGrade({ csp: main && main.checks ? main.checks.csp : null, https: ctx.https, sessionCookie: authCookie, hsts: main && main.checks ? main.checks.hsts : null, xfo: main && main.checks ? main.checks.xfo : null, xcto: main && main.checks ? main.checks.xcto : null, referrer: main && main.checks ? main.checks.referrer : null,
    sri: { thirdPartyWithout: third.some((s) => s.sri === false), thirdPartyWith: third.length > 0 && third.every((s) => s.sri), thirdPartyHttp: third.some((s) => !s.https) }, corsUniversal: !!ctx.corsUniversal });
  if (!main || !main.checks) P.grade = { grade: "NOT DETERMINED", score: null, items: [], note: "main document headers NOT CAPTURED" };

  // Findings (dedupe by rule + title).
  const seen = new Set(), findings = [];
  for (const i of issues) {
    const k = i.rule + "|" + i.title; if (seen.has(k)) continue; seen.add(k);
    const cat = ["paywall", "network", "payment", "secrets", "headers", "cookies", "cors", "csp", "tls", "pci", "privacy", "structure", "coverage", "auth", "access", "scripts"].includes(i.category) ? i.category : "headers";
    findings.push(makeFinding({ analyzer: A, rule: "posture." + i.rule, category: cat, severity: i.severity, confidence: i.confidence, title: i.title, detail: i.detail || null, evidence: i.evidence || [], refs: i.refs || [], fingerprint: i.rule + "|" + i.title.replace(/\d+ (ms|days?|bytes)/g, "") }));
  }

  // Score (b): risk rating over ALL findings of the scan (this analyzer's + earlier ones).
  const all = (view.findingsSoFar || []).concat(findings).filter((f) => f.confidence !== "unknown");
  const PTS = { critical: 40, high: 20, medium: 8, low: 3, info: 0 }, CONF = { confirmed: 1, inferred: 0.5, unverified: 0.25 };
  const byCat = {};
  for (const f of all) byCat[f.category] = (byCat[f.category] || 0) + (PTS[f.severity] || 0) * (CONF[f.confidence] || 0.25);
  const total = Object.values(byCat).reduce((a, v) => a + Math.min(v, 80), 0);
  const counts = {}; for (const f of all) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const top = ["critical", "high", "medium", "low", "info"].find((s) => counts[s]) || "none";
  P.risk = { points: Math.round(total), rating: total >= 100 ? "critical" : total >= 50 ? "high" : total >= 20 ? "medium" : total > 0 ? "low" : "minimal", highestSeverity: top, counts, byCategory: Object.fromEntries(Object.entries(byCat).map(([k, v]) => [k, Math.round(Math.min(v, 80))])), note: "points: critical 40, high 20, medium 8, low 3; x confidence (confirmed 1, inferred 0.5, candidate 0.25); capped at 80 per category" };
  return { findings, facts: { posture: P } };
}

module.exports = { run, pageClass, NOT_TESTED };
