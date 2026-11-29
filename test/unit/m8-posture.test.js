"use strict";

// M8 unit tests: CSP evaluator (csp-evaluator rules), HSTS, header checks,
// Observatory-compatible grade, cookie classification and ASVS rules, token /
// CSRF / OAuth checks, CORS, payment SAQ inference, metadata parsing, PII
// counting and the posture analyzer's two scores.

const test = require("node:test");
const assert = require("node:assert");
const H = require("../../src/analyzers/posture/headers");
const C = require("../../src/analyzers/posture/checks");
const posture = require("../../src/analyzers/posture");
const { parse: parseMeta } = require("../../src/engine/metadata-parse");
const PII = require("../../src/analyzers/content/pii");
const { makeFirstParty } = require("../../src/analyzers/derive");

const ids = (r) => r.findings.map((f) => f.id);

test("CSP evaluator: unsafe-inline, wildcards, bypassable hosts, object-src, base-uri, strict CSP", () => {
  assert.ok(ids(H.evaluateCsp("script-src 'self' 'unsafe-inline' https:")).includes("csp.unsafe-inline"));
  assert.ok(ids(H.evaluateCsp("script-src 'self' 'unsafe-inline' https:")).includes("csp.script-wildcard"));
  assert.ok(ids(H.evaluateCsp("script-src 'self'")).includes("csp.object-src-missing"));
  assert.ok(ids(H.evaluateCsp("default-src 'none'; script-src ajax.googleapis.com")).includes("csp.bypassable-host"));
  assert.ok(ids(H.evaluateCsp("script-src 'nonce-abcdefgh123'; object-src 'none'")).includes("csp.base-uri-missing"));
  assert.strictEqual(H.evaluateCsp("script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'").findings.find((f) => f.id === "csp.unsafe-inline").severity, "info", "ignored with a nonce");
  const strict = H.evaluateCsp("script-src 'nonce-r4nd0mN0nce' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; report-uri /r");
  assert.strictEqual(strict.strict, true);
  assert.ok(!strict.findings.some((f) => f.severity === "high"), JSON.stringify(strict.findings));
  assert.ok(ids(H.evaluateCsp("default-src 'self'", { paymentPage: true })).includes("csp.form-action-missing"));
  assert.ok(ids(H.evaluateCsp("script-src 'self'; plugin-types application/pdf")).includes("csp.deprecated"));
});

test("HSTS, framing, nosniff, referrer, disclosure", () => {
  assert.strictEqual(H.hsts("max-age=31536000; includeSubDomains; preload", true).preloadEligible, true);
  assert.strictEqual(H.hsts("max-age=600", true).status, "fail");
  assert.strictEqual(H.hsts("max-age=20000000", true).status, "warn");
  assert.strictEqual(H.hsts(null, true).note, "missing");
  assert.strictEqual(H.hsts(null, false).status, "n/a");
  const hc = H.headerChecks({ "content-security-policy": "frame-ancestors 'none'; script-src 'self'", "x-content-type-options": "nosniff", "referrer-policy": "unsafe-url" }, { https: true });
  assert.strictEqual(hc.xfo.status, "pass"); assert.strictEqual(hc.xfo.note, "via CSP frame-ancestors");
  assert.strictEqual(hc.xcto.status, "pass"); assert.strictEqual(hc.referrer.status, "warn");
  const d = H.disclosure({ server: "Apache/2.4.1 (Ubuntu)", "x-powered-by": "PHP/7.2", via: "1.1 varnish", "x-backend-server": "10.0.0.12" });
  assert.deepStrictEqual(d.map((x) => x.header).sort(), ["server", "via", "x-backend-server", "x-backend-server", "x-powered-by"].sort());
  assert.deepStrictEqual(H.disclosure({ server: "nginx" }), [], "no version, no finding");
});

test("Observatory-compatible grade: penalties, bonuses only at >= 90", () => {
  const bad = H.observatoryGrade({ csp: null, https: true, hsts: { status: "fail" }, xfo: { status: "fail" }, xcto: { status: "warn" }, sessionCookie: { secure: true, httpOnly: false } });
  assert.strictEqual(bad.score, 100 - 25 - 30 - 20 - 20 - 5); assert.strictEqual(bad.grade, "F");
  const good = H.observatoryGrade({ csp: Object.assign({ present: true }, H.evaluateCsp("script-src 'nonce-r4nd0mN0nce' 'strict-dynamic'; object-src 'none'; base-uri 'none'")), https: true, hsts: { status: "pass", preloadEligible: true }, xfo: { status: "pass", note: "via CSP frame-ancestors" }, xcto: { status: "pass" }, referrer: { status: "pass" }, sessionCookie: { secure: true, httpOnly: true, sameSite: "lax" } });
  assert.ok(good.score > 100 && good.grade === "A+", JSON.stringify(good));
});

test("cookies: classification and ASVS rules", () => {
  assert.strictEqual(C.classifyCookie({ name: "PHPSESSID" }), "auth");
  assert.strictEqual(C.classifyCookie({ name: "XSRF-TOKEN" }), "csrf");
  assert.strictEqual(C.classifyCookie({ name: "euconsent-v2" }), "consent");
  assert.strictEqual(C.classifyCookie({ name: "views_left" }), "meter");
  const pass = { label: "session", evidence: { requests: [], dom: { storage: { documentCookieNames: ["sid"] } }, storage: { cookies: [
    { name: "sid", domain: ".shop.example", path: "/", secure: false, httpOnly: false, sameSite: null, hostOnly: false, session: false, expires: Date.now() / 1000 + 90 * 86400, size: 30 },
    { name: "__Host-x", domain: "shop.example", path: "/a", secure: true, httpOnly: true, sameSite: "lax", hostOnly: true, session: true },
  ] } } };
  const r = C.cookies(pass, { fp: makeFirstParty("shop.example"), https: true });
  const rules = r.issues.map((i) => i.rule);
  for (const want of ["cookie.auth-not-secure", "cookie.auth-not-httponly", "cookie.auth-samesite-unset", "cookie.auth-parent-domain", "cookie.auth-long-lived", "cookie.invalid-prefix"]) assert.ok(rules.includes(want), want + " in " + rules);
  assert.match(r.issues.find((i) => i.rule === "cookie.auth-not-httponly").title, /CONFIRMED readable/);
});

test("tokens, CSRF and OAuth checks", () => {
  const fp = makeFirstParty("shop.example");
  const pass = { label: "session", evidence: {
    storage: { snapshots: [{ step: 1, items: [{ area: "localStorage", key: "refresh_token", shape: "base64-like", length: 40 }, { area: "localStorage", key: "theme", shape: "text", length: 4 }] }] },
    requests: [
      { requestId: "1", url: "https://shop.example/api/order", method: "POST", cookiesSent: ["sid"], reqHeaderNames: ["content-type"], reqHeaders: { "content-type": "application/x-www-form-urlencoded" }, postKeys: ["amount"] },
      { requestId: "2", url: "https://shop.example/api/profile", method: "POST", cookiesSent: ["sid"], reqHeaderNames: ["x-csrf-token"], reqHeaders: {}, postKeys: [] },
      { requestId: "3", url: "https://cdn.other.example/x?access_token=[REDACTED:len=30]", method: "GET" },
    ],
    urlSignals: [{ requestId: "9", oauth: { host: "id.example", path: "/authorize", responseType: "code", pkce: false, state: false, nonce: false } }],
  } };
  const r = C.tokensAndAuth(pass, { fp }, [{ class: "auth", firstParty: true, sameSite: "unspecified" }]);
  const rules = r.issues.map((i) => i.rule);
  for (const want of ["token.refresh-in-storage", "csrf.no-signal", "token.in-url", "oauth.no-pkce", "oauth.no-state"]) assert.ok(rules.includes(want), want + " in " + rules);
  assert.strictEqual(r.issues.filter((i) => i.rule === "csrf.no-signal").length, 1, "the call with a CSRF header is not flagged");
  assert.strictEqual(r.issues.find((i) => i.rule === "csrf.no-signal").confidence, "unverified");
  assert.strictEqual(r.issues.find((i) => i.rule === "token.in-url").severity, "high", "third-party");
});

test("CORS rules", () => {
  const pass = { label: "g", evidence: { requests: [
    { requestId: "1", url: "https://api.shop.example/me", method: "GET", respHeaders: { "access-control-allow-origin": "null", "access-control-allow-credentials": "true" } },
    { requestId: "2", url: "https://api.shop.example/x", method: "GET", respHeaders: { "access-control-allow-origin": "https://shop.example" } },
    { requestId: "3", url: "https://api.shop.example/y", method: "GET", respHeaders: { "access-control-allow-origin": "https://shop.example", vary: "Origin" } },
  ] } };
  const r = C.cors(pass, { fp: makeFirstParty("shop.example") });
  const rules = r.issues.map((i) => i.rule);
  assert.ok(rules.includes("cors.null-credentials") && rules.includes("cors.no-vary-origin"));
  assert.strictEqual(r.issues.filter((i) => i.rule === "cors.no-vary-origin").length, 2, "null and /x lack Vary: Origin; /y has it");
});

test("payment: SAQ inference and client-supplied amounts", () => {
  const fp = makeFirstParty("shop.example");
  const mk = (inputs, frames, reqs) => [{ label: "guest-primary", evidence: { dom: { sensitiveInputs: inputs }, frameDoms: frames || [], requests: reqs || [] } }];
  assert.match(C.payment(mk([], [{ url: "https://js.stripe.com/v3/elements-inner-card.html", dom: { sensitiveInputs: [{ kind: "card" }] } }], [{ requestId: "1", url: "https://js.stripe.com/v3/", method: "GET" }]), { fp }).facts.saq, /SAQ A \(/);
  assert.match(C.payment(mk([{ kind: "card" }, { kind: "cvc" }]), { fp }).facts.saq, /SAQ A-EP/);
  const d = C.payment(mk([], [], [{ requestId: "2", url: "https://shop.example/api/checkout", method: "POST", postKeys: ["card[number]", "card[cvc]", "amount"], postKeyPaths: null }]), { fp });
  assert.match(d.facts.saq, /SAQ D/);
  assert.ok(d.issues.some((i) => i.rule === "payment.card-to-first-party" && i.severity === "high"));
  assert.ok(d.issues.some((i) => i.rule === "payment.client-amount" && i.confidence === "unverified"));
});

test("metadata parsing and PII counting", () => {
  const r = parseMeta("robots", "User-agent: *\nDisallow: /admin\nDisallow: /internal/x\nSitemap: /s.xml\n", 200);
  assert.deepStrictEqual([r.disallow, r.sitemaps, r.interesting], [2, 1, ["/admin", "/internal/x"]]);
  const s = parseMeta("security.txt", "Contact: mailto:a@b.c\nExpires: 2020-01-01T00:00:00Z\n", 200);
  assert.ok(s.contact && s.expired === true);
  const o = parseMeta("openid-configuration", JSON.stringify({ issuer: "https://id.example", response_types_supported: ["code", "id_token token"], code_challenge_methods_supported: ["plain"] }), 200);
  assert.ok(o.implicit && o.noS256);
  assert.ok(PII.luhn("4111111111111111") && !PII.luhn("4111111111111112"));
  assert.ok(PII.ibanOk("DE89 3704 0044 0532 0130 00"));
  const c = PII.countPii('{"n":"4012888888881881","e":"x.y@corp.io"}', "json");
  assert.deepStrictEqual([c.card, c.email], [1, 1]);
  assert.deepStrictEqual(PII.errorDisclosure("SQLSTATE[42000]: Syntax error"), ["SQL error"]);
});

test("posture analyzer: page class, two separate scores, raised severities on payment pages", () => {
  const doc = { requestId: "d", url: "https://shop.example/checkout", isDocument: true, step: 1, status: 200, respHeaders: { "content-security-policy": "script-src 'unsafe-inline'" } };
  const bundle = { scan: { target: "https://shop.example/checkout", config: null }, passes: [{ label: "guest-primary", evidence: { requests: [doc], dom: { sensitiveInputs: [{ kind: "card" }] }, storage: { cookies: [], snapshots: [] }, frameDoms: [], urlSignals: [] } }], metadata: [] };
  const prior = [{ category: "secrets", severity: "critical", confidence: "confirmed" }];
  const r = posture.run({ bundle, facts: {}, findingsSoFar: prior });
  const P = r.facts.posture;
  assert.ok(P.pageClass.payment.length);
  assert.ok(P.grade.grade && P.risk.rating);
  assert.ok(P.risk.byCategory.secrets === 40, "risk includes earlier analyzers' findings");
  const xfo = r.findings.find((f) => f.rule === "posture.headers.clickjacking");
  assert.strictEqual(xfo.severity, "high"); assert.match(xfo.title, /raised: payment page/);
  assert.ok(P.notTested.length >= 8);
});
