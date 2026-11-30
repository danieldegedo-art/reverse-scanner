"use strict";

// Passive security-posture checks (docs/research/05-security-posture.md).
// Each returns { facts, issues: [{ rule, category, severity, confidence,
// title, detail, evidence, refs }] }. confidence: confirmed | inferred |
// unverified (= CANDIDATE: would need active testing, which is never done).

const { parseUrl, hostPath } = require("../derive");

const DAY = 86400;
const I = (rule, category, severity, confidence, title, o) => Object.assign({ rule, category, severity, confidence, title, evidence: [], refs: [] }, o || {});
const reqRef = (pass, r, note) => ({ t: "req", pass, id: r.requestId, note: note || null });
const hdr = (r, n) => (r && r.respHeaders ? r.respHeaders[n] : null);
const ep = (r) => { const u = parseUrl(r.url); return (r.method || "GET") + " " + (u ? hostPath(u) : r.url); };

const AUTH_COOKIE = /(^|[_.-])(sess|session|sid|auth|token|jwt|remember|refresh|login)([_.-]|$)|^(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|laravel_session|_session_id|next-auth\.session-token|__Secure-next-auth\.session-token|__Host-next-auth|wordpress_logged_in_\w+)$/i;
const CSRF_COOKIE = /(csrf|xsrf)/i;
const ENT_COOKIE = /(premium|subscri|plan|tier|entitle|member|paid)/i;
const METER_COOKIE = /(meter|views?_?left|article.{0,10}count|pv$|^pv_)/i;
const CONSENT_COOKIE = /^(euconsent-v2|OptanonConsent|OptanonAlertBoxClosed|CookieConsent|cookieyes-consent|UC_UI|uc_settings|_sp_v1_consent|didomi_token|consentUUID|cmapi_cookie_privacy|borlabs-cookie|__cmpcc)/i;
const ANALYTICS_COOKIE = /^(_ga|_gid|_gat|_fbp|_fbc|_gcl|_hj|ajs_|amplitude|mp_|_clck|_clsk|__utm)/i;

function classifyCookie(c) {
  if (CONSENT_COOKIE.test(c.name)) return "consent";
  if (CSRF_COOKIE.test(c.name)) return "csrf";
  if (AUTH_COOKIE.test(c.name)) return "auth";
  if (ENT_COOKIE.test(c.name)) return "entitlement";
  if (METER_COOKIE.test(c.name)) return "meter";
  if (ANALYTICS_COOKIE.test(c.name)) return "analytics";
  return "other";
}

// ---- cookies -------------------------------------------------------------
function cookies(pass, ctx) {
  const e = pass.evidence;
  const jar = (e.storage && e.storage.cookies) || [];
  const readable = new Set(((e.dom && e.dom.storage && e.dom.storage.documentCookieNames) || []).map(String));
  const now = Date.now() / 1000;
  const rows = jar.slice(0, 300).map((c) => {
    const cls = classifyCookie(c);
    const lifetimeDays = c.session || !c.expires ? null : Math.round((c.expires - now) / DAY);
    const prefix = /^__Host-/.test(c.name) ? "__Host-" : /^__Secure-/.test(c.name) ? "__Secure-" : null;
    const prefixOk = prefix === "__Host-" ? c.secure && c.path === "/" && c.hostOnly : prefix === "__Secure-" ? c.secure : null;
    const firstParty = ctx.fp(String(c.domain || "").replace(/^\./, ""));
    return { name: c.name, domain: c.domain, path: c.path, class: cls, secure: !!c.secure, httpOnly: !!c.httpOnly, sameSite: c.sameSite || "unspecified", prefix, prefixOk, hostOnly: !!c.hostOnly,
      session: !!c.session, lifetimeDays, size: c.size || null, partitioned: !!c.partitionKey, sourceScheme: c.sourceScheme || null, jsReadable: !c.httpOnly, readByPage: readable.has(c.name), firstParty };
  });
  const issues = [];
  const L = pass.label;
  for (const r of rows.filter((x) => x.firstParty)) {
    const ev = [{ t: "cookie", pass: L, id: r.name }];
    if (r.class === "auth") {
      if (!r.secure && ctx.https) issues.push(I("cookie.auth-not-secure", "cookies", "high", "confirmed", "Auth cookie '" + r.name + "' without Secure", { evidence: ev, refs: ["ASVS 3.3.1"] }));
      if (!r.httpOnly) issues.push(I("cookie.auth-not-httponly", "cookies", "high", "confirmed", "Auth cookie '" + r.name + "' without HttpOnly" + (r.readByPage ? " - CONFIRMED readable via document.cookie" : ""), { evidence: ev, refs: ["ASVS 3.3.4"] }));
      if (r.sameSite === "unspecified") issues.push(I("cookie.auth-samesite-unset", "cookies", "medium", "confirmed", "Auth cookie '" + r.name + "' without an explicit SameSite attribute", { evidence: ev, refs: ["ASVS 3.3.2"] }));
      else if (r.sameSite === "no_restriction" || /^none$/i.test(r.sameSite)) issues.push(I("cookie.auth-samesite-none", "cookies", "medium", "confirmed", "Auth cookie '" + r.name + "' is SameSite=None (sent on cross-site requests; 3DS / PSP iframes can justify it)", { evidence: ev }));
      if (!r.hostOnly) issues.push(I("cookie.auth-parent-domain", "cookies", "medium", "confirmed", "Auth cookie '" + r.name + "' is scoped to " + r.domain + " (every subdomain can read / overwrite it)", { evidence: ev }));
      if (r.lifetimeDays != null && r.lifetimeDays > 30) issues.push(I("cookie.auth-long-lived", "cookies", "low", "confirmed", "Persistent auth cookie '" + r.name + "' lives " + r.lifetimeDays + " days", { evidence: ev }));
      if (!r.prefix) issues.push(I("cookie.auth-no-host-prefix", "cookies", "info", "confirmed", "Session cookie '" + r.name + "' does not use the __Host- prefix", { evidence: ev, refs: ["ASVS 3.3.3"] }));
    } else if (!r.secure && ctx.https && r.class !== "analytics") issues.push(I("cookie.not-secure", "cookies", "low", "confirmed", "Cookie '" + r.name + "' (" + r.class + ") without Secure", { evidence: ev }));
    if (r.class === "csrf" && r.sameSite === "unspecified") issues.push(I("cookie.csrf-samesite", "cookies", "medium", "confirmed", "CSRF cookie '" + r.name + "' without SameSite", { evidence: ev }));
    if (r.prefix && !r.prefixOk) issues.push(I("cookie.invalid-prefix", "cookies", "low", "confirmed", "Cookie '" + r.name + "' violates its " + r.prefix + " prefix rules", { evidence: ev }));
    if (r.size && r.size > 4096) issues.push(I("cookie.oversized", "cookies", "low", "confirmed", "Cookie '" + r.name + "' is " + r.size + " bytes (> 4096)", { evidence: ev, refs: ["ASVS 3.3.5"] }));
    if (r.sourceScheme === "NonSecure" && ctx.https && r.class === "auth") issues.push(I("cookie.set-over-http", "cookies", "high", "confirmed", "Auth cookie '" + r.name + "' was set over plain HTTP", { evidence: ev }));
  }
  // Blocked cookies (browser-reported).
  const blocked = {};
  for (const r of e.requests || []) for (const b of r.blockedCookies || []) for (const reason of b.reasons || []) blocked[reason] = (blocked[reason] || 0) + 1;
  if (blocked.SameSiteNoneInsecure) issues.push(I("cookie.samesite-none-insecure", "cookies", "low", "confirmed", blocked.SameSiteNoneInsecure + " cookie(s) blocked: SameSite=None without Secure", { evidence: [{ t: "evt", pass: L, id: "blockedCookies" }] }));
  if (blocked.InvalidPrefix) issues.push(I("cookie.prefix-blocked", "cookies", "low", "confirmed", blocked.InvalidPrefix + " cookie(s) blocked for an invalid prefix", { evidence: [{ t: "evt", pass: L, id: "blockedCookies" }] }));
  return { rows, blocked, issues };
}

// ---- storage, tokens, auth headers, CSRF, OAuth -----------------------------
const TOKEN_KEY = /(token|jwt|auth|access|refresh|id_?token|bearer|credential|session)/i;
const URL_TOKEN_PARAM = /[?&#](access_token|id_token|refresh_token|token|code|session|sessionid|sid|jwt|auth|apikey|api_key)=/i;
const IDP_HOST = /(auth0\.com|okta\.com|oktacdn\.com|login\.microsoftonline\.com|accounts\.google\.com|googleapis\.com|appleid\.apple\.com|amazoncognito\.com|cognito-idp\.|clerk\.|supabase\.co|firebaseapp\.com|onelogin\.com|pingidentity\.com|keycloak|fusionauth\.io|stytch\.com|workos\.com)/i;

function tokensAndAuth(pass, ctx, cookieRows) {
  const e = pass.evidence, L = pass.label, issues = [];
  const last = ((e.storage && e.storage.snapshots) || []).slice(-1)[0];
  const stored = [];
  for (const it of (last && last.items) || []) {
    if ((it.shape === "jwt" || (TOKEN_KEY.test(it.key) && it.length >= 20 && /base64|hex|text|jwt/.test(it.shape || ""))) && !/consent|theme|locale|lang/i.test(it.key)) stored.push({ area: it.area, key: it.key, shape: it.shape, length: it.length, refresh: /refresh/i.test(it.key) });
  }
  for (const s of stored) issues.push(I(s.refresh ? "token.refresh-in-storage" : "token.in-storage", "auth", s.refresh ? "high" : "medium", "confirmed", (s.refresh ? "Refresh token" : "Token-like value") + " in " + s.area + "['" + s.key + "'] (" + s.shape + ", " + s.length + " chars) - readable by any script on the page (XSS-exfiltratable)", { evidence: [{ t: "evt", pass: L, id: "rs.storageSnapshot", note: s.area + "[" + s.key + "]" }], refs: ["ASVS 3.5.3"] }));
  const inUrl = [];
  for (const r of e.requests || []) {
    if (URL_TOKEN_PARAM.test(r.url) && !/^data:/.test(r.url)) { const u = parseUrl(r.url); const tp = u && !ctx.fp(u.hostname); inUrl.push({ endpoint: ep(r), thirdParty: tp, ref: reqRef(L, r) }); }
    if (r.hasUrlFragment && /(access_token|id_token)/.test(r.url)) inUrl.push({ endpoint: ep(r) + " (#fragment)", thirdParty: false, ref: reqRef(L, r) });
  }
  for (const x of inUrl.slice(0, 10)) issues.push(I("token.in-url", "auth", x.thirdParty ? "high" : "medium", "confirmed", "Token / code / session parameter in a URL: " + x.endpoint + (x.thirdParty ? " (sent to a third party)" : ""), { evidence: [x.ref], refs: ["ASVS 3.5.4"] }));
  const sig = e.urlSignals || [];
  const reqById = new Map((e.requests || []).map((r) => [r.requestId, r]));
  for (const s of sig.filter((x) => x.refererToken).slice(0, 5)) { const r = reqById.get(s.requestId); issues.push(I("token.referer-leak", "auth", "high", "confirmed", "Token-bearing Referer sent to third party " + s.refererToken.host, { evidence: r ? [reqRef(L, r)] : [] })); }
  // Authorization header destinations.
  const authz = [];
  for (const s of sig.filter((x) => x.authScheme)) {
    const r = reqById.get(s.requestId); if (!r) continue;
    const u = parseUrl(r.url); const h = u ? u.hostname : "";
    authz.push({ endpoint: ep(r), scheme: s.authScheme, firstParty: ctx.fp(h), idp: IDP_HOST.test(h) });
  }
  for (const a of authz.filter((x) => !x.firstParty && !x.idp).slice(0, 5)) issues.push(I("auth.authorization-third-party", "auth", "high", "confirmed", "Authorization header (" + a.scheme + ") sent to a third party: " + a.endpoint, { evidence: [] }));
  if (authz.some((a) => /^basic$/i.test(a.scheme))) issues.push(I("auth.basic", "auth", "low", "confirmed", "HTTP Basic credentials sent by the page (" + authz.filter((a) => /^basic$/i.test(a.scheme)).length + " request(s))", { evidence: [] }));
  // CSRF signals on first-party state-changing calls with cookie auth.
  const sessionCookies = cookieRows.filter((c) => c.class === "auth" && c.firstParty);
  const lax = sessionCookies.length && sessionCookies.every((c) => /^(lax|strict)$/i.test(c.sameSite));
  const csrf = [];
  for (const r of e.requests || []) {
    if (!/^(POST|PUT|PATCH|DELETE)$/.test(r.method || "")) continue;
    const u = parseUrl(r.url); if (!u || !ctx.fp(u.hostname)) continue;
    if (!(r.cookiesSent || []).length) continue;
    const names = (r.reqHeaderNames || []).map((x) => String(x).toLowerCase());
    const ct = String((r.reqHeaders || {})["content-type"] || "").toLowerCase();
    const signals = [];
    if (names.some((n) => /^(x-csrf-token|x-xsrf-token|x-csrftoken|csrf-token|x-requested-with)$/.test(n))) signals.push("token / X-Requested-With header");
    if ((r.postKeys || []).some((k) => /^(csrf|_csrf|_token|authenticity_token|__RequestVerificationToken|csrfmiddlewaretoken|csrf_token)$/i.test(k))) signals.push("token body field");
    if (/json/.test(ct)) signals.push("JSON content type (preflighted cross-site)");
    if (lax) signals.push("session cookie SameSite Lax/Strict");
    if (sig.some((s) => s.requestId === r.requestId && /bearer/i.test(s.authScheme || ""))) signals.push("bearer auth");
    csrf.push({ endpoint: ep(r), signals, ref: reqRef(L, r) });
  }
  for (const c of csrf.filter((x) => !x.signals.length).slice(0, 6)) issues.push(I("csrf.no-signal", "auth", "medium", "unverified", "CSRF CANDIDATE: state-changing cookie-authenticated call without any observed CSRF protection signal: " + c.endpoint + " (server-side Origin / Sec-Fetch checks cannot be observed)", { evidence: [c.ref], refs: ["ASVS 3.5.1-3.5.3"] }));
  // OAuth / OIDC.
  const oauth = sig.filter((x) => x.oauth).map((x) => x.oauth);
  for (const o of oauth.slice(0, 5)) {
    const where = o.host + o.path;
    if (/\btoken\b/.test(o.responseType || "")) issues.push(I("oauth.implicit", "auth", "medium", "confirmed", "OAuth implicit flow (response_type=" + o.responseType + ") at " + where + " - deprecated by RFC 9700", { refs: ["RFC 9700"] }));
    else if (/\bcode\b/.test(o.responseType || "") && !o.pkce) issues.push(I("oauth.no-pkce", "auth", "medium", "confirmed", "OAuth code flow without PKCE at " + where, { refs: ["RFC 9700"] }));
    if (o.pkce && /plain/i.test(o.pkceMethod || "")) issues.push(I("oauth.pkce-plain", "auth", "medium", "confirmed", "PKCE with the 'plain' method at " + where + " (only S256 is secure)"));
    if (!o.state) issues.push(I("oauth.no-state", "auth", "medium", "confirmed", "OAuth authorize request without state at " + where));
    if (/id_token/.test(o.responseType || "") && !o.nonce) issues.push(I("oauth.no-nonce", "auth", "medium", "confirmed", "OIDC id_token requested without nonce at " + where));
  }
  return { stored, inUrl, authz, csrf, oauth, issues };
}

// ---- CORS ------------------------------------------------------------------
function cors(pass, ctx) {
  const e = pass.evidence, L = pass.label, issues = [], rows = [];
  for (const r of e.requests || []) {
    const acao = hdr(r, "access-control-allow-origin"); if (!acao) continue;
    const u = parseUrl(r.url); if (!u || !ctx.fp(u.hostname)) continue;
    const acac = /true/i.test(hdr(r, "access-control-allow-credentials") || "");
    const vary = String(hdr(r, "vary") || "").toLowerCase();
    rows.push({ endpoint: ep(r), acao: String(acao).slice(0, 80), credentials: acac, varyOrigin: /origin|\*/.test(vary) });
    if (acao === "*" && acac) issues.push(I("cors.wildcard-credentials", "cors", "low", "confirmed", "ACAO * with credentials on " + ep(r) + " (browsers reject it; hints at origin-reflection logic)", { evidence: [reqRef(L, r)] }));
    if (acao === "null" && acac) issues.push(I("cors.null-credentials", "cors", "high", "confirmed", "ACAO null with credentials on " + ep(r), { evidence: [reqRef(L, r)] }));
    if (acao !== "*" && !/origin|\*/.test(vary)) issues.push(I("cors.no-vary-origin", "cors", "medium", "confirmed", "Dynamic ACAO without Vary: Origin on " + ep(r) + " (cache poisoning across origins)", { evidence: [reqRef(L, r)] }));
    if (acao === "*" && (r.pii || (r.cookiesSent || []).length)) issues.push(I("cors.wildcard-sensitive", "cors", "medium", "confirmed", "ACAO * on a response with PII or cookie auth: " + ep(r), { evidence: [reqRef(L, r)], refs: ["ASVS 3.4.2"] }));
    if (acao === "*" && !acac) ctx.corsUniversal = ctx.corsUniversal || r.isDocument;
    if (/^\*$/.test(hdr(r, "timing-allow-origin") || "") && (r.cookiesSent || []).length) issues.push(I("cors.tao-wildcard", "cors", "low", "confirmed", "Timing-Allow-Origin: * on an authenticated response " + ep(r), { evidence: [reqRef(L, r)] }));
  }
  const dedupe = new Map(); for (const i of issues) if (!dedupe.has(i.rule + i.title)) dedupe.set(i.rule + i.title, i);
  return { rows: rows.slice(0, 40), issues: Array.from(dedupe.values()).slice(0, 20) };
}

// ---- TLS, mixed content, redirects ---------------------------------------------
function tls(pass, ctx) {
  const e = pass.evidence, L = pass.label, issues = [], hosts = new Map();
  for (const r of e.requests || []) {
    const u = parseUrl(r.url); if (!u || u.protocol !== "https:" || !r.security) continue;
    if (hosts.has(u.host)) continue;
    const s = r.security;
    const validTo = s.validTo ? s.validTo * 1000 : null;
    const days = validTo ? Math.floor((validTo - Date.now()) / 86400000) : null;
    hosts.set(u.host, { host: u.host, firstParty: ctx.fp(u.hostname), protocol: s.protocol, cipher: s.cipher, keyExchange: s.keyExchangeGroup || s.keyExchange || null, issuer: s.issuer, validTo: validTo ? new Date(validTo).toISOString().slice(0, 10) : null, daysLeft: days, ct: s.certificateTransparencyCompliance || null, ech: !!s.encryptedClientHello, ref: reqRef(L, r) });
  }
  for (const h of hosts.values()) {
    if (!h.firstParty) continue;
    if (/^TLS 1\.[01]$|SSL/.test(h.protocol || "")) issues.push(I("tls.old-protocol", "tls", "high", "confirmed", h.host + " negotiated " + h.protocol, { evidence: [h.ref] }));
    if (h.daysLeft != null && h.daysLeft < 0) issues.push(I("tls.cert-expired", "tls", "high", "confirmed", h.host + " certificate expired on " + h.validTo, { evidence: [h.ref] }));
    else if (h.daysLeft != null && h.daysLeft <= 14) issues.push(I("tls.cert-expiring", "tls", "medium", "confirmed", h.host + " certificate expires in " + h.daysLeft + " day(s) (" + h.validTo + ")", { evidence: [h.ref] }));
    if (h.ct && !/compliant/i.test(h.ct) && !/unknown/i.test(h.ct)) issues.push(I("tls.ct", "tls", "low", "confirmed", h.host + " Certificate Transparency: " + h.ct, { evidence: [h.ref] }));
  }
  const mixed = (e.requests || []).filter((r) => r.mixedContentType && r.mixedContentType !== "none" && r.status != null);
  if (mixed.length) issues.push(I("tls.mixed-content", "tls", mixed.some((r) => r.mixedContentType === "blockable") ? "medium" : "low", "confirmed", mixed.length + " mixed-content request(s) loaded (" + Array.from(new Set(mixed.map((r) => r.mixedContentType))).join(", ") + ")", { evidence: mixed.slice(0, 3).map((r) => reqRef(L, r)) }));
  const mcIssues = ((e.diagnostics && e.diagnostics.issues) || []).filter((x) => /MixedContent/.test(x.code));
  if (mcIssues.length && !mixed.length) issues.push(I("tls.mixed-content-blocked", "tls", "low", "confirmed", "Browser blocked / upgraded mixed content (" + mcIssues.reduce((a, x) => a + x.count, 0) + " issue(s))", { evidence: [{ t: "evt", pass: L, id: "Audits.issueAdded" }] }));
  const insecure = (e.requests || []).filter((r) => r.securityState === "insecure" && r.isDocument);
  if (insecure.length && ctx.https) issues.push(I("tls.insecure-state", "tls", "high", "confirmed", "Main document security state 'insecure'", { evidence: insecure.slice(0, 1).map((r) => reqRef(L, r)) }));
  const rc = e.redirectChain || [];
  for (const h of rc) if (h.status === 302 || h.status === 307) { issues.push(I("tls.temp-redirect", "tls", "low", "confirmed", "Main-frame redirect uses " + h.status + " (temporary)", { evidence: [] })); break; }
  return { hosts: Array.from(hosts.values()).map((h) => Object.assign({}, h, { ref: undefined })), mixed: mixed.length, issues };
}

// ---- scripts, SRI, tag managers, listeners, PCI ------------------------------
const TAG_MANAGERS = [[/googletagmanager\.com\/gtm\.js|googletagmanager\.com\/gtag/, "Google Tag Manager"], [/tags\.tiqcdn\.com|tealiumiq\.com/, "Tealium"], [/assets\.adobedtm\.com|launch-[\w-]+\.adobedtm/, "Adobe Launch"], [/cdn\.segment\.com|cdn\.segment\.io/, "Segment"], [/cdn\.ensighten\.com/, "Ensighten"]];
const REPLAY = [[/static\.hotjar\.com|script\.hotjar\.com/, "Hotjar"], [/edge\.fullstory\.com|fullstory\.com\/s\/fs\.js/, "FullStory"], [/clarity\.ms/, "Microsoft Clarity"], [/cdn\.logrocket\.io|cdn\.lr-ingest\.io|cdn\.lr-in\.com/, "LogRocket"], [/cdn\.mouseflow\.com/, "Mouseflow"], [/cdn\.smartlook\.com|rec\.smartlook/, "Smartlook"], [/sessioncam|quantummetric/, "Quantum Metric / SessionCam"]];
const DYNAMIC_OK = /(js\.stripe\.com|www\.paypal\.com\/sdk|googletagmanager\.com|google-analytics\.com|js\.braintreegateway\.com|checkoutshopper-[\w-]+\.adyen\.com|pay\.google\.com|appleid\.cdn-apple\.com|www\.google\.com\/recaptcha|www\.gstatic\.com\/recaptcha)/;
const SENSITIVE_EVENTS = /^(keydown|keyup|keypress|input|change|blur|focusout|paste|copy|submit|beforeinput)$/;

function scripts(passes, ctx) {
  const rows = new Map(), issues = [];
  for (const p of passes) {
    const e = p.evidence;
    const tagInfo = new Map(((e.dom && e.dom.scripts && e.dom.scripts.external) || []).map((s) => [s.src, s]));
    for (const r of e.requests || []) {
      if (r.resourceType !== "script") continue;
      const u = parseUrl(r.url); if (!u) continue;
      const key = u.origin + u.pathname;
      if (rows.has(key)) continue;
      const tag = tagInfo.get(r.url) || null;
      rows.set(key, { url: r.url, host: u.host, firstParty: ctx.fp(u.hostname), https: u.protocol === "https:", status: r.status, sri: tag ? !!tag.integrity : null, crossorigin: tag ? tag.crossorigin : null, nonce: tag ? !!tag.nonce : null, via: tag ? "script tag" : r.initiator && r.initiator.url ? "loaded by " + r.initiator.url : "dynamic", sha256: r.bodySha256 || null, sri384: r.bodySri384 || null, size: r.bodySize || null, pass: p.label, ref: reqRef(p.label, r) });
    }
  }
  const list = Array.from(rows.values());
  const third = list.filter((s) => !s.firstParty);
  const hpOf = (url) => { const u = parseUrl(url); return u ? u.hostname + u.pathname : String(url); };
  for (const s of third.filter((x) => x.sri === false && !DYNAMIC_OK.test(hpOf(x.url)))) issues.push(I("scripts.no-sri", "scripts", ctx.paymentPage ? "medium" : "low", "confirmed", "Third-party script without Subresource Integrity: " + s.host + (ctx.paymentPage ? " (payment page)" : ""), { evidence: [s.ref], refs: ["PCI DSS 6.4.3"] }));
  for (const s of third.filter((x) => !x.https)) issues.push(I("scripts.http", "scripts", "high", "confirmed", "Third-party script over plain HTTP: " + s.host, { evidence: [s.ref] }));
  const tm = [], rp = [];
  for (const s of list) { const u = parseUrl(s.url); const hp = u ? u.hostname + u.pathname : s.url; for (const [re, n] of TAG_MANAGERS) if (re.test(hp) && !tm.includes(n)) tm.push(n); for (const [re, n] of REPLAY) if (re.test(hp) && !rp.includes(n)) rp.push(n); }
  if (tm.length && ctx.paymentPage) issues.push(I("scripts.tag-manager-payment", "pci", ctx.cardFieldsTop ? "high" : "medium", "confirmed", "Tag manager (" + tm.join(", ") + ") on a payment page" + (ctx.cardFieldsTop ? " with card fields in the same document" : " (card fields in PSP iframes)"), { evidence: [], refs: ["PCI DSS 6.4.3", "11.6.1"] }));
  if (rp.length && (ctx.paymentPage || ctx.accountPage)) issues.push(I("scripts.session-replay", "privacy", "medium", "confirmed", "Session-replay tool (" + rp.join(", ") + ") on a " + (ctx.paymentPage ? "payment" : "account") + " page (masking settings cannot be observed)", { evidence: [] }));
  // Listeners on sensitive inputs.
  const lst = [];
  for (const p of passes) {
    const L = p.evidence.listeners; if (!L || !L.ok) continue;
    for (const t of L.targets || []) for (const l of t.listeners || []) {
      const u = parseUrl(l.script); const tp = u ? !ctx.fp(u.hostname) : false;
      lst.push({ pass: p.label, target: t.target, type: l.type, capture: l.capture, script: l.script, thirdParty: tp });
    }
  }
  const hp2 = (url) => { const u = parseUrl(url); return u ? u.hostname + u.pathname : String(url); };
  const sens = lst.filter((l) => l.thirdParty && SENSITIVE_EVENTS.test(l.type) && !/^(document|window)$/.test(l.target) && !DYNAMIC_OK.test(hp2(l.script)));
  if (sens.length) issues.push(I("scripts.third-party-listeners", "pci", "high", "inferred", "Third-party script listeners on sensitive inputs: " + Array.from(new Set(sens.map((l) => l.type + " on " + l.target + " by " + (parseUrl(l.script) || {}).host))).slice(0, 5).join("; ") + " (could read card / password input; React-style delegation and monitoring tools also add listeners)", { evidence: [], refs: ["PCI DSS 6.4.3", "11.6.1"] }));
  const docCap = lst.filter((l) => l.thirdParty && l.capture && /^(document|window)$/.test(l.target) && SENSITIVE_EVENTS.test(l.type) && !DYNAMIC_OK.test(hp2(l.script)));
  if (docCap.length) issues.push(I("scripts.third-party-capture", "pci", "medium", "inferred", "Third-party document/window capture listeners: " + Array.from(new Set(docCap.map((l) => l.type + " by " + (parseUrl(l.script) || {}).host))).slice(0, 5).join("; "), { evidence: [] }));
  return { inventory: list.map((s) => Object.assign({}, s, { ref: undefined })), tagManagers: tm, sessionReplay: rp, listeners: lst.slice(0, 120), listenersCaptured: passes.some((p) => p.evidence.listeners && p.evidence.listeners.ok), issues };
}

// ---- payment integration ----------------------------------------------------------
const PSP = [[/(^|\.)stripe\.(com|network)$/, "Stripe"], [/braintreegateway\.com|braintree-api\.com/, "Braintree"], [/checkoutshopper-[\w-]+\.adyen\.com|\.adyen\.com$/, "Adyen"], [/(^|\.)paypal\.com$|paypalobjects\.com/, "PayPal"], [/cdn\.checkout\.com|\.checkout\.com$/, "Checkout.com"], [/js\.recurly\.com|\.recurly\.com$/, "Recurly"], [/js\.chargebee\.com|\.chargebee\.com$/, "Chargebee"], [/cdn\.paddle\.com|\.paddle\.com$/, "Paddle"], [/web\.squarecdn\.com|squareup\.com$/, "Square"], [/pay\.google\.com/, "Google Pay"], [/klarna(cdn)?\.(com|net)$/, "Klarna"], [/mollie\.com$/, "Mollie"], [/razorpay\.com$/, "Razorpay"]];
const AMOUNT_KEY = /(^|\.|\[)(amount|unit_amount|price|total|subtotal|currency|discount|coupon|promo(_?code)?|quantity|qty|trial(_period_days|_days)?)(\]|$|\.)/i;
const CARD_KEY = /(card\[number\]|card_number|cardnumber|\bpan\b|\bcc_?number|number.*cvc|\bcvc\b|\bcvv\b)/i;
const CHECKOUT_PATH = /(checkout|payment|subscri|billing|order|purchase|cart|invoice|charge|plan)/i;
const THREE_DS = /(cardinalcommerce\.com|3dsecure\.io|\b3ds\b|acs\.|secure5?\.arcot|netcetera|songbird)/i;

function payment(passes, ctx, secretsFacts) {
  const issues = [], facts = { providers: [], cardFields: { top: [], pspFrames: [], firstPartyPost: [] }, saq: null, amounts: [], priceIds: [], redirects: [], webhooks: [], idempotency: 0, threeDS: [], billingPortal: [] };
  for (const p of passes) {
    const e = p.evidence, L = p.label;
    for (const r of e.requests || []) {
      const u = parseUrl(r.url); if (!u) continue;
      for (const [re, n] of PSP) if (re.test(u.hostname) && !facts.providers.includes(n)) facts.providers.push(n);
      const keys = (r.postKeyPaths || []).concat(r.postKeys || []);
      if (/^(POST|PUT|PATCH)$/.test(r.method || "") && keys.length) {
        if (CHECKOUT_PATH.test(u.pathname) || /stripe|paypal|braintree|adyen/.test(u.hostname)) {
          const amt = keys.filter((k) => AMOUNT_KEY.test(k) && !/price_?id|plan_?id|product_?id/i.test(k));
          if (amt.length && ctx.fp(u.hostname)) facts.amounts.push({ endpoint: ep(r), keys: Array.from(new Set(amt)).slice(0, 8), ref: reqRef(L, r) });
          const ids = keys.filter((k) => /(price_?id|plan_?id|product_?id|sku)/i.test(k)); if (ids.length) facts.priceIds.push({ endpoint: ep(r), keys: ids.slice(0, 5) });
        }
        if (keys.some((k) => CARD_KEY.test(k))) {
          if (ctx.fp(u.hostname)) facts.cardFields.firstPartyPost.push({ endpoint: ep(r), ref: reqRef(L, r) });
          else if (/api\.stripe\.com|braintreegateway|adyen/.test(u.hostname)) facts.cardFields.topTokenize = (facts.cardFields.topTokenize || 0) + 1;
        }
      }
      if ((r.reqHeaderNames || []).some((h) => /^idempotency-key$/i.test(h))) facts.idempotency++;
      if (THREE_DS.test(u.hostname) && !facts.threeDS.includes(u.hostname)) facts.threeDS.push(u.hostname);
      if (/billing\.stripe\.com\/p\/session|\/customer_portal|billing-portal/i.test(r.url)) facts.billingPortal.push(ep(r));
    }
    for (const s of e.urlSignals || []) for (const rd of s.redirects || []) facts.redirects.push({ param: rd.param, host: rd.host });
    for (const x of (e.dom && e.dom.sensitiveInputs) || []) if (/card|cvc|expiry/.test(x.kind)) facts.cardFields.top.push({ pass: L, kind: x.kind, formAction: x.formAction });
    for (const fd of e.frameDoms || []) {
      const u = parseUrl(fd.url); const psp = u && PSP.find(([re]) => re.test(u.hostname));
      const inputs = (fd.dom && fd.dom.sensitiveInputs) || [];
      if (inputs.some((x) => /card|cvc|expiry/.test(x.kind))) (psp ? facts.cardFields.pspFrames : facts.cardFields.top).push({ pass: L, frame: u ? u.host : "?", kind: "card fields in frame", psp: psp ? psp[1] : null });
    }
    if (((e.frameDoms || []).some((fd) => { const u = parseUrl(fd.url); return u && PSP.some(([re]) => re.test(u.hostname)); }) || facts.providers.length) && !facts.pspFrame) facts.pspFrame = true;
  }
  const topCard = facts.cardFields.top.filter((x) => !x.psp);
  if (facts.cardFields.firstPartyPost.length) { facts.saq = "consistent with SAQ D (card data POSTed to a first-party endpoint)"; issues.push(I("payment.card-to-first-party", "payment", "high", "confirmed", "Card field names POSTed to a first-party endpoint: " + facts.cardFields.firstPartyPost.map((x) => x.endpoint).slice(0, 3).join(", ") + " - " + facts.saq + " (INFERENCE, not a compliance determination)", { evidence: facts.cardFields.firstPartyPost.slice(0, 3).map((x) => x.ref), refs: ["PCI DSS SAQ D"] })); }
  else if (topCard.length || facts.cardFields.topTokenize) facts.saq = "consistent with SAQ A-EP (card fields in the merchant page, tokenized by the browser)";
  else if (facts.cardFields.pspFrames.length) facts.saq = "consistent with SAQ A (card fields only inside PSP iframes)";
  else if (facts.providers.length) facts.saq = "no card fields observed on this page (PSP present; redirect / hosted checkout would be SAQ A)";
  for (const a of facts.amounts.slice(0, 5)) issues.push(I("payment.client-amount", "payment", "medium", "unverified", "CANDIDATE: the browser sends amount / price fields to " + a.endpoint + " (" + a.keys.join(", ") + ") - server-side recomputation NOT TESTED", { evidence: [a.ref], refs: ["ASVS 2.x business logic"] }));
  const offsite = Array.from(new Map(facts.redirects.map((r) => [r.param + r.host, r])).values());
  for (const r of offsite.slice(0, 5)) issues.push(I("payment.offsite-redirect-param", "payment", "low", "unverified", "Open-redirect CANDIDATE: '" + r.param + "' carries an absolute off-site URL (" + r.host + ") - not probed", { refs: ["ASVS 3.7.2"] }));
  for (const s of (secretsFacts || []).filter((x) => x.patternId === "stripe_client_secret")) {
    const locs = (s.locations || [s.source]).join(" ");
    if (/storage|console|dataLayer/i.test(locs) || /third-party/.test(s.provenance || "")) issues.push(I("payment.client-secret-leak", "payment", "high", "confirmed", "Stripe PaymentIntent/SetupIntent client_secret in " + (/storage/i.test(locs) ? "browser storage" : /console/i.test(locs) ? "the console" : "a third-party context") + " (Stripe: never store or log it)", { evidence: [] }));
  }
  if ((secretsFacts || []).some((x) => x.patternId === "stripe_publishable_key" && /pk_test/.test(x.masked)) && !/localhost|127\.0\.0\.1|staging|test/.test(ctx.targetHost || "")) issues.push(I("payment.test-key-production", "payment", "low", "confirmed", "Stripe TEST publishable key on what appears to be a production host", { evidence: [] }));
  if (facts.billingPortal.length) issues.push(I("payment.billing-portal-url", "payment", "medium", "confirmed", "Billing-portal session URL observed: " + facts.billingPortal[0] + " (bearer URL: anyone holding it can manage the subscription)", { evidence: [] }));
  if (ctx.static) facts.webhooks = (ctx.static.endpoints || []).filter((x) => /webhook/i.test(x.url)).map((x) => x.url).slice(0, 10);
  return { facts, issues };
}

// ---- access control (guest vs session), IDs, PII, errors, JSONP ---------------
// The ID shape of an API path, if any. URLs are redacted at ingest, so UUIDs
// and ObjectIds arrive as typed tags ("[REDACTED:uuid-v1:len=36]"); numbers
// stay raw for templating. Date paths (/2024/11/29/...) are not IDs.
function idSegmentShape(pathname) {
  const segs = String(pathname || "").split("/");
  const datePath = /\/(19|20)\d\d\/\d{1,2}(\/\d{1,2})?(\/|$)/.test(pathname);
  for (const sg of segs) {
    if (/^\d{3,12}$/.test(sg)) {
      if (/^(19|20)\d\d$/.test(sg)) continue; // a year, not a record ID
      if (datePath && /^\d{1,2}$/.test(sg)) continue;
      return "sequential-looking number";
    }
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(sg) || /\[REDACTED:uuid-v1:/.test(sg)) return "UUIDv1 (time-based)";
    if (/^[0-9a-f]{24}$/i.test(sg) || /\[REDACTED:objectid:/.test(sg)) return "ObjectId (time-based)";
  }
  return null;
}
const USER_PATH = /(\/user|\/users|\/account|\/me\b|\/profile|\/subscription|\/order|\/invoice|\/billing|\/entitlement|\/settings|\/customer)/i;
function access(passes, ctx) {
  const issues = [], facts = { identical: [], idCandidates: [], pii: {}, piiGuest: [], errors: [], jsonp: [], debugCalls: [] };
  const { isGuestPass, isSessionPass, passRole } = require("../../model/evidence");
  const guest = passes.find((p) => isGuestPass(p, { passes }));
  const sess = passes.filter((p) => isSessionPass(p, { passes }));
  if (guest && sess.length) {
    // Body identity: unkeyed sha256 for code, keyed HMAC for everything else
    // (same key within a scan, so guest and session bodies stay comparable).
    const bh = (r) => r.bodySha256 || r.bodyHmac || null;
    const gmap = new Map((guest.evidence.requests || []).filter((r) => bh(r)).map((r) => [ep(r), r]));
    for (const s of sess) for (const r of s.evidence.requests || []) {
      const g = gmap.get(ep(r)); if (!g || !bh(r)) continue;
      const u = parseUrl(r.url); if (!u || !ctx.fp(u.hostname) || !USER_PATH.test(u.pathname)) continue;
      if (g.status === r.status && bh(g) === bh(r) && r.status === 200) facts.identical.push({ endpoint: ep(r), ref: reqRef(s.label, r) });
    }
    for (const x of facts.identical.slice(0, 5)) issues.push(I("access.identical-guest-session", "access", "medium", "inferred", "User-type endpoint returns identical data to guest and session: " + x.endpoint + " (no authorization difference observed)", { evidence: [x.ref], refs: ["WSTG-ATHZ-02"] }));
  }
  for (const p of passes) {
    const L = p.label;
    for (const r of p.evidence.requests || []) {
      const u = parseUrl(r.url); if (!u) continue;
      const fpHost = ctx.fp(u.hostname);
      const shape = idSegmentShape(u.pathname);
      if (shape && fpHost && /^(xhr|fetch|other|eventsource)$/.test(r.resourceType || "other") && facts.idCandidates.length < 20) facts.idCandidates.push({ endpoint: ep(r), shape });
      if (r.pii && fpHost) {
        for (const [k, v] of Object.entries(r.pii)) facts.pii[k] = (facts.pii[k] || 0) + v;
        if (passRole(p, { passes }).state === "guest" && r.status === 200 && (r.pii.email || r.pii.phone || r.pii.iban || r.pii.card) && (r.resourceType === "xhr" || r.resourceType === "fetch")) facts.piiGuest.push({ endpoint: ep(r), types: Object.keys(r.pii), ref: reqRef(L, r) });
        if (r.pii.card) issues.push(I("access.card-number", "privacy", "critical", "confirmed", "Luhn-valid card number(s) in a first-party response: " + ep(r) + " (" + r.pii.card + ")", { evidence: [reqRef(L, r)], refs: ["PCI DSS 3.4"] }));
        if (r.resourceType === "script" && (r.pii.email || r.pii.phone)) issues.push(I("access.pii-in-js", "privacy", "medium", "confirmed", "PII in a JavaScript response (XSSI risk): " + ep(r), { evidence: [reqRef(L, r)], refs: ["ASVS 3.5.7"] }));
      }
      if (r.errorDisclosure && r.status >= 400) facts.errors.push({ endpoint: ep(r), kinds: r.errorDisclosure, status: r.status, ref: reqRef(L, r) });
      if (r.jsonp && fpHost) facts.jsonp.push({ endpoint: ep(r), ref: reqRef(L, r) });
      if (/(webpack-hmr|__webpack_hmr|\/graphiql|\/actuator|\/_debug|\/__debug__|\/debug\/|\/phpinfo|\/telescope|\/_profiler)/i.test(u.pathname) && fpHost) facts.debugCalls.push({ endpoint: ep(r), ref: reqRef(L, r) });
    }
    for (const s of p.evidence.urlSignals || []) if (s.urlEmail) facts.piiInUrl = (facts.piiInUrl || 0) + s.urlEmail;
  }
  for (const x of facts.piiGuest.slice(0, 5)) issues.push(I("access.guest-pii", "access", "high", "unverified", "CANDIDATE: a guest (no session) request returned PII (" + x.types.join(", ") + "): " + x.endpoint, { evidence: [x.ref] }));
  for (const x of facts.errors.slice(0, 5)) issues.push(I("access.error-disclosure", "headers", "medium", "confirmed", "Error details in a " + x.status + " response: " + x.kinds.join(", ") + " at " + x.endpoint, { evidence: [x.ref] }));
  for (const x of facts.jsonp.slice(0, 3)) issues.push(I("access.jsonp", "access", "low", "confirmed", "JSONP endpoint: " + x.endpoint, { evidence: [x.ref], refs: ["ASVS 3.5.6"] }));
  for (const x of facts.debugCalls.slice(0, 3)) issues.push(I("access.debug-endpoint", "access", "medium", "confirmed", "The app itself called a debug / dev endpoint: " + x.endpoint, { evidence: [x.ref] }));
  if (facts.piiInUrl) issues.push(I("access.pii-in-url", "privacy", "medium", "confirmed", facts.piiInUrl + " e-mail address(es) in request URLs (logged by servers, proxies and analytics)", { evidence: [] }));
  if (facts.idCandidates.length) issues.push(I("access.idor-candidates", "access", "info", "unverified", "IDOR CANDIDATES (report only, never enumerated): " + facts.idCandidates.slice(0, 5).map((x) => x.endpoint + " [" + x.shape + "]").join("; "), { refs: ["WSTG-ATHZ-04"] }));
  return { facts, issues };
}

// ---- privacy & consent ----------------------------------------------------
const TRACKER = /(google-analytics\.com|analytics\.google\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|connect\.facebook\.net|facebook\.com\/tr|analytics\.tiktok\.com|bat\.bing\.com|snap\.licdn\.com|px\.ads\.linkedin\.com|ads-twitter\.com|static\.ads-twitter|scorecardresearch\.com|quantserve\.com|criteo\.(com|net)|taboola\.com|outbrain\.com|amazon-adsystem\.com|adnxs\.com|pubmatic\.com|rubiconproject\.com|hotjar\.com|clarity\.ms|mixpanel\.com|amplitude\.com|segment\.(io|com)|mc\.yandex\.ru|chartbeat\.(com|net)|parsely\.com|newrelic\.com|nr-data\.net)/i;
const FINGERPRINT = [[/online-metrix\.net|threatmetrix/i, "ThreatMetrix"], [/cdn\.sift\.com|sift\.com\/s\.js/i, "Sift"], [/m\.stripe\.network/i, "Stripe fraud signals (m.stripe.network)"], [/fpjs\.io|fpcdn\.io|fingerprintjs/i, "FingerprintJS"], [/px-cdn\.net|perimeterx\.net|px-cloud\.net/i, "PerimeterX / HUMAN"], [/js\.datadome\.co|datadome\.co/i, "DataDome"], [/forter\.com/i, "Forter"], [/riskified\.com/i, "Riskified"]];
function privacy(passes, ctx, vendors) {
  const issues = [], facts = { cmps: [], trackersBeforeConsent: [], consentCookiePresent: false, consentMode: [], fingerprinting: [], pixelPii: [], gpc: null };
  facts.cmps = (vendors || []).filter((v) => v.kind === "consent").map((v) => v.name + " [" + v.status + "]");
  const { isGuestPass: isGuestP } = require("../../model/evidence");
  const guest = passes.find((p) => isGuestP(p, { passes }));
  if (guest) {
    const jar = (guest.evidence.storage && guest.evidence.storage.cookies) || [];
    facts.consentCookiePresent = jar.some((c) => CONSENT_COOKIE.test(c.name));
    const hosts = new Map();
    for (const r of guest.evidence.requests || []) { const u = parseUrl(r.url); if (u && TRACKER.test(u.hostname + u.pathname) && !hosts.has(u.hostname)) hosts.set(u.hostname, reqRef(guest.label, r)); }
    facts.trackersBeforeConsent = Array.from(hosts.keys());
    if (hosts.size && !facts.consentCookiePresent) issues.push(I("privacy.trackers-before-consent", "privacy", "medium", "inferred", "Tracker / ad requests in the fresh guest state without any consent cookie: " + Array.from(hosts.keys()).slice(0, 8).join(", ") + " (depends on jurisdiction and the scan's location)", { evidence: Array.from(hosts.values()).slice(0, 3), refs: ["GDPR Art. 6/7", "ePrivacy 5(3)"] }));
    for (const s of guest.evidence.urlSignals || []) if (s.consent) facts.consentMode.push(Object.assign({ pass: guest.label }, s.consent));
    const granted = facts.consentMode.filter((c) => /^G1[01]1$|^G11[01]$/.test(c.gcs || ""));
    if (granted.length) issues.push(I("privacy.consent-mode-granted", "privacy", "medium", "confirmed", "Google Consent Mode reports consent GRANTED (gcs=" + granted[0].gcs + ") in a fresh guest state before any interaction", { evidence: [] }));
  }
  for (const p of passes) for (const s of p.evidence.urlSignals || []) if (s.pixelPii) facts.pixelPii.push(Object.assign({ pass: p.label }, s.pixelPii));
  if (facts.pixelPii.length) issues.push(I("privacy.pii-in-pixels", "privacy", "medium", "confirmed", "PII sent to third-party pixels: " + facts.pixelPii.slice(0, 4).map((x) => x.host + " (" + (x.email ? x.email + " e-mail" : "") + (x.sha256Hex ? (x.email ? ", " : "") + x.sha256Hex + " sha256-hex" : "") + ")").join("; ") + " - counts only", { evidence: [] }));
  const hostsAll = new Set(); for (const p of passes) for (const r of p.evidence.requests || []) { const u = parseUrl(r.url); if (u) hostsAll.add(u.hostname + u.pathname); }
  for (const [re, n] of FINGERPRINT) if (Array.from(hostsAll).some((h) => re.test(h))) facts.fingerprinting.push(n);
  if (ctx.static && ctx.static.privacy) { facts.gpc = !!ctx.static.privacy.gpcRead; const fpApis = ["canvasFingerprint", "webglUnmasked", "audioFingerprint"].filter((k) => ctx.static.privacy[k]); if (fpApis.length) facts.fingerprintApis = fpApis; }
  return { facts, issues };
}

// ---- public metadata (opt-in) -------------------------------------------------
function metadata(list) {
  const issues = [], facts = { requested: (list || []).length, files: list || [] };
  const sec = (list || []).find((m) => m.kind === "security.txt");
  if (sec) {
    if (!sec.present) issues.push(I("meta.no-security-txt", "headers", "info", "confirmed", "No /.well-known/security.txt (RFC 9116)", { refs: ["RFC 9116"] }));
    else if (sec.expired) issues.push(I("meta.security-txt-expired", "headers", "low", "confirmed", "security.txt expired (" + sec.expires + ")", { refs: ["RFC 9116"] }));
    else if (!sec.contact || !sec.expires) issues.push(I("meta.security-txt-incomplete", "headers", "low", "confirmed", "security.txt missing required " + (!sec.contact ? "Contact" : "Expires"), { refs: ["RFC 9116"] }));
  }
  const oidc = (list || []).find((m) => m.kind === "openid-configuration" && m.present);
  if (oidc && oidc.implicit) issues.push(I("meta.oidc-implicit", "auth", "low", "confirmed", "OpenID configuration advertises the implicit flow (" + oidc.responseTypes.filter((r) => /token/.test(r)).join(", ") + ")", { refs: ["RFC 9700"] }));
  if (oidc && oidc.noS256) issues.push(I("meta.oidc-no-s256", "auth", "low", "confirmed", "OpenID configuration does not list PKCE S256", { refs: ["RFC 9700"] }));
  return { facts, issues };
}

module.exports = { idSegmentShape, classifyCookie, cookies, tokensAndAuth, cors, tls, scripts, payment, access, privacy, metadata, PSP };
