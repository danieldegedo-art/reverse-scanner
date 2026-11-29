"use strict";

// Report Part II: security posture, payment and privacy (sections 19-32),
// built from facts.posture. Two scores are printed side by side and never
// merged.

const { redactUrl } = require("../redact/mask");
const ru = (u) => redactUrl(u);
const pad = (s, n) => { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); };
const yn = (v) => (v === true ? "yes" : v === false ? "NO" : "-");

const TITLES = ["19. SECURITY POSTURE SUMMARY (two separate scores)", "20. TLS & TRANSPORT", "21. SECURITY HEADERS & CSP", "22. CACHING OF AUTHENTICATED / PERSONALIZED RESPONSES", "23. COOKIE TABLE (names and attributes only)", "24. BROWSER STORAGE & TOKENS", "25. AUTH FLOW (OAuth / OIDC, CSRF, logout)", "26. CORS & ISOLATION", "27. SCRIPT INVENTORY & PCI DSS 6.4.3 / 11.6.1 SUPPORT", "28. PAYMENT INTEGRATION", "29. GUEST VS SESSION ACCESS DIFFERENCES", "30. DISCLOSURE, ERRORS & DEBUG", "31. PRIVACY & CONSENT", "32. PUBLIC METADATA FILES (opt-in)"];

function renderPosture(section, push, P, findings) {
  const F = (findings || []).filter((f) => /^posture@/.test(f.analyzer));
  const byRule = (re) => F.filter((f) => re.test(f.rule));
  const list = (arr, max) => { arr.slice(0, max || 12).forEach((f) => push("    [" + f.severity.toUpperCase() + "/" + f.confidence + "] " + f.title)); if (arr.length > (max || 12)) push("    ... and " + (arr.length - (max || 12)) + " more"); };

  if (!P) {
    for (const t of TITLES) { section(t); push("  NOT DETERMINED (the security posture analyzer did not run)."); }
    return;
  }
  section(TITLES[0]);
  push("  (a) Header grade (legacy Mozilla Observatory table): " + P.grade.grade + (P.grade.score != null ? "  (" + P.grade.score + "/100)" : ""));
  P.grade.items.forEach((i) => push("        " + (i.delta > 0 ? "+" : "") + i.delta + "  " + i.why));
  push("      " + P.grade.note);
  push("  (b) Risk rating over all findings: " + P.risk.rating.toUpperCase() + "  (" + P.risk.points + " points; highest severity: " + P.risk.highestSeverity + "; " + Object.entries(P.risk.counts).map(([k, v]) => k + "=" + v).join(", ") + ")");
  push("      " + P.risk.note);
  push("  Page class: " + (P.pageClass.payment.length ? "PAYMENT page (" + P.pageClass.payment.join(", ") + ")" : "not a payment page") + "; " + (P.pageClass.account.length ? "ACCOUNT page (" + P.pageClass.account.join(", ") + ")" : "not an account page") + " - header and cookie findings are raised one level on payment / account pages.");
  const top = F.filter((f) => /critical|high/.test(f.severity)).slice(0, 8);
  push("  Top findings:"); if (!top.length) push("    none at high / critical"); else list(top, 8);
  push("  NOT TESTED (observe-only by design):"); P.notTested.forEach((t) => push("    - " + t));

  section(TITLES[1]);
  for (const t of P.tls) {
    push("  " + t.pass + ": " + t.hosts.length + " HTTPS host(s)" + (t.mixed ? "; mixed-content requests loaded: " + t.mixed : ""));
    t.hosts.slice(0, 12).forEach((h) => push("    * " + pad(h.host, 34) + (h.firstParty ? "[1P] " : "[3P] ") + (h.protocol || "?") + "  " + (h.cipher || "") + (h.keyExchange ? " / " + h.keyExchange : "") + "  issuer=" + (h.issuer || "?") + "  valid to " + (h.validTo || "?") + (h.daysLeft != null ? " (" + h.daysLeft + " d)" : "") + "  CT=" + (h.ct || "?")));
  }
  push("  Negotiated parameters only; the server's full supported protocol / cipher set is NOT enumerated (active test).");
  list(byRule(/^posture\.tls\./));

  section(TITLES[2]);
  for (const h of P.headers) {
    if (!h.checks) { push("  " + h.pass + ": " + h.missing); continue; }
    const c = h.checks;
    push("  " + h.pass + " main document (HTTP " + h.status + "):");
    push("    CSP: " + (c.csp.present ? "enforced via " + c.csp.source + (c.csp.strict ? " - STRICT (nonce/hash + strict-dynamic + object-src 'none' + base-uri)" : "") + "; directives: " + c.csp.directives.join(", ") : "NONE" + (c.csp.reportOnly ? " (Report-Only present)" : "")));
    if (c.csp.present) c.csp.findings.forEach((f) => push("      - [" + f.severity + "] " + f.detail));
    push("    HSTS: " + c.hsts.status + (c.hsts.note ? " (" + c.hsts.note + ")" : "") + "   X-Frame-Options: " + c.xfo.status + (c.xfo.value ? " " + c.xfo.value : "") + (c.xfo.note ? " (" + c.xfo.note + ")" : ""));
    push("    X-Content-Type-Options: " + c.xcto.status + "   Referrer-Policy: " + c.referrer.status + (c.referrer.value ? " " + c.referrer.value : "") + "   COOP: " + (c.coop.value || "-") + "   CORP: " + (c.corp.value || "-") + "   COEP: " + (c.coep.value || "-"));
    push("    Permissions-Policy: " + (c.permissions.value ? c.permissions.value.slice(0, 120) + " (payment: " + c.permissions.paymentAllowed + ")" : "absent"));
    if (h.disclosure.length) push("    Disclosure: " + h.disclosure.map((d) => d.header + ": " + d.value).join("; "));
  }
  list(byRule(/^posture\.(csp|hsts|headers)\./), 16);

  section(TITLES[3]);
  if (!P.caching.length) push("  No authenticated + personalized first-party response identified" + (P.cookies.some((c) => /^session/.test(c.pass)) ? "." : " (no session state)."));
  P.caching.forEach((c) => push("  * [" + c.pass + "] " + c.endpoint + "  Cache-Control: " + (c.cacheControl || "(none)") + "  Vary: " + (c.vary || "(none)") + "  shared-cacheable: " + yn(c.sharedCacheable) + "  CDN hit: " + yn(c.cdnHit)));
  push("  How the CDN keys its cache is not observable.");
  list(byRule(/^posture\.cache\./));

  section(TITLES[4]);
  for (const c of P.cookies) {
    push("  " + c.pass + ": " + c.rows.length + " cookie(s)");
    if (!c.rows.length) continue;
    push("    " + pad("name", 28) + pad("class", 12) + pad("Sec", 5) + pad("HttpO", 6) + pad("SameSite", 14) + pad("prefix", 9) + pad("scope", 8) + pad("life", 8) + pad("size", 6) + "JS");
    c.rows.slice(0, 40).forEach((r) => push("    " + pad(r.name.slice(0, 27), 28) + pad(r.class, 12) + pad(yn(r.secure), 5) + pad(yn(r.httpOnly), 6) + pad(r.sameSite, 14) + pad(r.prefix ? r.prefix + (r.prefixOk ? "" : "!") : "-", 9) + pad(r.hostOnly ? "host" : "domain", 8) + pad(r.session ? "session" : r.lifetimeDays != null ? r.lifetimeDays + "d" : "-", 8) + pad(r.size || "-", 6) + (r.readByPage ? "read" : r.jsReadable ? "yes" : "no") + (r.firstParty ? "" : "  [3P]")));
    if (Object.keys(c.blocked || {}).length) push("    blocked by the browser: " + Object.entries(c.blocked).map(([k, v]) => k + " x" + v).join(", "));
  }
  push("  Classes are INFERRED from names. JS 'read' = name observed in document.cookie.");
  list(byRule(/^posture\.cookie\./), 16);

  section(TITLES[5]);
  for (const t of P.tokens) {
    if (t.stored.length) push("  " + t.pass + " token-like values in storage: " + t.stored.map((s) => s.area + "['" + s.key + "'] (" + s.shape + ", " + s.length + " chars)").join("; "));
    if (t.inUrl.length) push("  " + t.pass + " tokens / codes in URLs: " + t.inUrl.slice(0, 6).map((x) => x.endpoint + (x.thirdParty ? " [3P]" : "")).join("; "));
    if (t.authz.length) push("  " + t.pass + " Authorization header sent to: " + Array.from(new Set(t.authz.map((a) => a.scheme + " -> " + a.endpoint.split(" ")[1].split("/")[0] + (a.firstParty ? "" : a.idp ? " (IdP)" : " [3P]")))).slice(0, 8).join("; "));
  }
  if (P.tamperable.length) push("  Tamperable client state (plain values): " + P.tamperable.slice(0, 8).map((t) => "[" + t.pass + "] " + t.where + "=" + t.value).join("; "));
  list(byRule(/^posture\.(token|client-state)\./));

  section(TITLES[6]);
  const oauth = P.tokens.flatMap((t) => t.oauth.map((o) => Object.assign({ pass: t.pass }, o)));
  if (!oauth.length) push("  No OAuth / OIDC authorize request observed.");
  oauth.slice(0, 6).forEach((o) => push("  * [" + o.pass + "] " + o.host + o.path + "  response_type=" + (o.responseType || "?") + "  PKCE=" + (o.pkce ? o.pkceMethod : "no") + "  state=" + yn(o.state) + "  nonce=" + yn(o.nonce) + (o.redirectHost ? "  redirect_uri host=" + o.redirectHost : "")));
  const csrf = P.tokens.flatMap((t) => t.csrf.map((c) => Object.assign({ pass: t.pass }, c)));
  push("  State-changing cookie-authenticated first-party calls: " + csrf.length + (csrf.length ? " (with CSRF signals: " + csrf.filter((c) => c.signals.length).length + ")" : ""));
  csrf.slice(0, 8).forEach((c) => push("    * [" + c.pass + "] " + c.endpoint + "  signals: " + (c.signals.join(", ") || "NONE OBSERVED")));
  push("  Logout / session rotation: NOT OBSERVED (only a manual Record Flow can show it).");
  list(byRule(/^posture\.(oauth|csrf|auth)\./));

  section(TITLES[7]);
  const corsRows = P.cors.flatMap((c) => c.rows.map((r) => Object.assign({ pass: c.pass }, r)));
  if (!corsRows.length) push("  No first-party response carried Access-Control-Allow-Origin.");
  corsRows.slice(0, 12).forEach((r) => push("  * [" + r.pass + "] " + r.endpoint + "  ACAO=" + r.acao + "  credentials=" + yn(r.credentials) + "  Vary: Origin=" + yn(r.varyOrigin)));
  push("  Only our own Origin was ever sent: reflection of arbitrary origins is NOT TESTED.");
  list(byRule(/^posture\.cors\./));

  section(TITLES[8]);
  const inv = P.scripts.inventory;
  push("  Scripts loaded: " + inv.length + " (" + inv.filter((s) => !s.firstParty).length + " third-party, " + inv.filter((s) => s.sri).length + " with SRI)" + (P.scripts.tagManagers.length ? "; tag managers: " + P.scripts.tagManagers.join(", ") : "") + (P.scripts.sessionReplay.length ? "; session replay: " + P.scripts.sessionReplay.join(", ") : ""));
  push("  " + P.pci.note);
  push("  6.4.3 inventory (authorization / justification columns are for the merchant to fill in):");
  push("    " + pad("script", 58) + pad("party", 7) + pad("SRI", 5) + "sha384 (served bytes)");
  P.pci.req643.slice(0, 40).forEach((r) => push("    " + pad(ru(r.script).slice(0, 57), 58) + pad(r.party, 7) + pad(r.sri == null ? "?" : r.sri ? "yes" : "no", 5) + (r.sha384 ? r.sha384.slice(0, 30) + "..." : "(body not captured)")));
  push("  11.6.1 baseline: " + Object.keys(P.baseline.headers || {}).filter((k) => P.baseline.headers[k]).length + " security header(s) + " + P.baseline.scripts.length + " script hash(es) stored in bundle.json (facts.posture.baseline) for scan-to-scan diffing.");
  push("  Event listeners on card / password / e-mail inputs, forms, document and window: " + (P.scripts.listenersCaptured ? P.scripts.listeners.length + " listener(s); third-party: " + P.scripts.listeners.filter((l) => l.thirdParty).length : "NOT CAPTURED"));
  list(byRule(/^posture\.scripts\./));

  section(TITLES[9]);
  const pay = P.payment;
  push("  Payment providers observed: " + (pay.providers.join(", ") || "none"));
  push("  Card-field location: top document " + pay.cardFields.top.filter((x) => !x.psp).length + ", PSP iframes " + pay.cardFields.pspFrames.length + ", card keys POSTed to first party " + pay.cardFields.firstPartyPost.length + (pay.cardFields.topTokenize ? ", tokenized from the top frame " + pay.cardFields.topTokenize : ""));
  push("  SAQ inference (NOT a compliance determination): " + (pay.saq || "NOT DETERMINED (no payment integration observed)"));
  if (pay.amounts.length) pay.amounts.slice(0, 5).forEach((a) => push("  * client-supplied amount CANDIDATE: " + a.endpoint + " keys: " + a.keys.join(", ")));
  if (pay.priceIds.length) push("  Price / plan IDs sent by the browser (by design): " + pay.priceIds.slice(0, 4).map((x) => x.endpoint).join("; "));
  if (pay.redirects.length) push("  Off-site return / redirect parameters: " + Array.from(new Set(pay.redirects.map((r) => r.param + " -> " + r.host))).slice(0, 6).join("; "));
  if (pay.webhooks.length) push("  Webhook paths referenced in JS (never called): " + pay.webhooks.join(", "));
  push("  Idempotency-Key headers: " + pay.idempotency + "   3-D Secure hosts: " + (pay.threeDS.join(", ") || "none"));
  if (pay.entitlementDifferential) push("  Entitlement differential (paywall C5): " + pay.entitlementDifferential);
  list(byRule(/^posture\.payment\./));

  section(TITLES[10]);
  const acc = P.access;
  push("  User-type endpoints identical for guest and session: " + acc.identical.length);
  acc.identical.slice(0, 6).forEach((x) => push("    * " + x.endpoint));
  push("  PII in first-party responses (counts by type, values never stored): " + (Object.entries(acc.pii).map(([k, v]) => k + "=" + v).join(", ") || "none"));
  if (acc.idCandidates.length) push("  IDOR candidates (report only): " + acc.idCandidates.slice(0, 6).map((x) => x.endpoint + " [" + x.shape + "]").join("; "));
  list(byRule(/^posture\.access\.(identical|guest-pii|idor|card)/));

  section(TITLES[11]);
  if (acc.errors.length) acc.errors.slice(0, 6).forEach((x) => push("  * HTTP " + x.status + " " + x.endpoint + ": " + x.kinds.join(", ")));
  else push("  No stack traces / debug error pages in captured 4xx/5xx bodies.");
  list(byRule(/^posture\.(headers\.disclosure|access\.(error|debug|jsonp|pii-in))/));

  section(TITLES[12]);
  const pv = P.privacy;
  push("  Consent management: " + (pv.cmps.join(", ") || "none detected") + "   consent cookie in the fresh guest state: " + yn(pv.consentCookiePresent));
  push("  Trackers in the guest state: " + (pv.trackersBeforeConsent.length ? pv.trackersBeforeConsent.slice(0, 10).join(", ") : "none"));
  if (pv.consentMode.length) push("  Google Consent Mode: " + pv.consentMode.slice(0, 4).map((c) => "gcs=" + (c.gcs || "?") + " gcd=" + (c.gcd || "?") + " (" + c.host + ")").join("; ") + "  (G100 = denied, cookieless pings by design)");
  push("  Fingerprinting / fraud scripts: " + (pv.fingerprinting.join(", ") || "none") + (pv.fingerprintApis ? "; fingerprinting APIs in code: " + pv.fingerprintApis.join(", ") : "") + (pv.gpc != null ? "; reads navigator.globalPrivacyControl: " + yn(pv.gpc) : ""));
  push("  Browser-reported issues: " + (Object.entries(P.browserIssues).map(([k, v]) => k + " x" + v).join(", ") || "none"));
  list(byRule(/^posture\.privacy\./));

  section(TITLES[13]);
  if (!P.metadata.requested) push("  Not requested (opt-in, off by default).");
  for (const m of P.metadata.files) push("  * " + pad(m.kind, 28) + (m.error ? "ERROR: " + m.error : "HTTP " + m.status + (m.present ? "" : m.softNotFound ? " (HTML soft-404)" : " (absent)")) + (m.kind === "robots" && m.present ? "  disallow=" + m.disallow + " sitemaps=" + m.sitemaps + (m.interesting && m.interesting.length ? " notable: " + m.interesting.join(" ") : "") : "") + (m.kind === "security.txt" && m.present ? "  contact=" + yn(m.contact) + " expires=" + (m.expires || "-") + (m.expired ? " EXPIRED" : "") : "") + (m.kind === "openid-configuration" && m.present ? "  response types=" + (m.responseTypes || []).join(",") + " PKCE=" + ((m.pkceMethods || []).join(",") || "none") : ""));
  push("  Sensitive paths (/.git, /.env, backups, admin, actuator) are never requested.");
  list(byRule(/^posture\.meta\./));
}

module.exports = { renderPosture };
