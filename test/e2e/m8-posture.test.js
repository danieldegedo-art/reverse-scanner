"use strict";

// M8 end-to-end over HTTPS: header grade + risk rating, CSP evaluation, HSTS,
// clickjacking, disclosure headers, cookie table and ASVS rules, token in
// storage, CSRF candidate, OAuth implicit flow, CORS null + credentials,
// TLS facts, PCI 6.4.3 inventory, tag manager / session replay / third-party
// listener on a payment page, SAQ inference, client-supplied amount,
// off-site redirect parameter, trackers before consent, Consent Mode, PII in
// pixels and API responses, error disclosure, opt-in metadata files.

const test = require("node:test");
const assert = require("node:assert");
const { createFixtureServer } = require("../fixtures/server");
const { makeCert } = require("../fixtures/certs");
const site = require("../fixtures/sites/shop");
const { runScan, e2eAvailable } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("security posture, payment and privacy (shop fixture, HTTPS, metadata opt-in)", { skip, timeout: 300000 }, async (t) => {
  const tls = makeCert(site.certHosts);
  if (!tls) { t.skip("openssl unavailable"); return; }
  const server = createFixtureServer({ sites: [site], tls });
  await server.start();
  try {
    const res = await runScan({ url: server.url("shop.rsfix.test", "/checkout", "https"), certSha256: tls.sha256, timeoutMs: 280000, env: { RS_HOST_RULES: site.hostRules, RS_SMOKE_METADATA: "1" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const b = res.bundle, P = b.facts.posture;
    const rules = new Set(b.findings.map((f) => f.rule));
    const has = (r) => assert.ok(rules.has(r), r + " missing; have: " + Array.from(rules).filter((x) => /^posture/.test(x)).join(", "));
    assert.ok(P.pageClass.payment.length >= 1, JSON.stringify(P.pageClass));
    assert.ok(["D", "D-", "F", "D+"].includes(P.grade.grade), JSON.stringify(P.grade));
    assert.ok(["high", "critical"].includes(P.risk.rating), JSON.stringify(P.risk));
    for (const r of ["posture.csp.unsafe-inline", "posture.csp.script-wildcard", "posture.hsts.max-age", "posture.headers.clickjacking", "posture.headers.disclosure.server", "posture.headers.disclosure.x-powered-by",
      "posture.cookie.auth-not-httponly", "posture.cookie.auth-samesite-unset", "posture.token.refresh-in-storage", "posture.csrf.no-signal", "posture.oauth.implicit", "posture.oauth.no-state",
      "posture.cors.null-credentials", "posture.scripts.tag-manager-payment", "posture.scripts.session-replay", "posture.scripts.third-party-listeners", "posture.payment.client-amount",
      "posture.payment.offsite-redirect-param", "posture.privacy.trackers-before-consent", "posture.privacy.consent-mode-granted", "posture.privacy.pii-in-pixels", "posture.access.error-disclosure",
      "posture.meta.security-txt-expired"]) has(r);
    const sid = P.cookies[0].rows.find((c) => c.name === "sid");
    assert.ok(sid && sid.class === "auth" && !sid.httpOnly && sid.readByPage, JSON.stringify(sid));
    assert.match(b.findings.find((f) => f.rule === "posture.cookie.auth-not-httponly").title, /CONFIRMED readable via document\.cookie/);
    assert.match(P.payment.saq, /SAQ A-EP/);
    assert.ok(P.payment.providers.includes("Stripe"));
    assert.ok(P.tls[0].hosts.some((h) => h.host.startsWith("shop.rsfix.test") && /^TLS 1\.[23]$/.test(h.protocol)), JSON.stringify(P.tls[0].hosts));
    assert.ok(P.pci.req643.length >= 4 && P.pci.req643.some((r) => r.party === "third" && /^sha384-/.test(r.sha384 || "")));
    assert.ok(P.baseline.headers["content-security-policy"] && P.baseline.scripts.length >= 4);
    assert.ok(P.access.pii.email >= 1 && P.access.pii.phone >= 1, JSON.stringify(P.access.pii));
    const robots = P.metadata.files.find((m) => m.kind === "robots");
    assert.ok(robots && robots.present && robots.disallow === 2 && robots.interesting.includes("/admin"));
    assert.ok(b.activeRequests.filter((a) => /metadata file/.test(a.purpose)).length === 8);
    // Observe-only: the scanner never submitted the payment form; metadata requests carried no cookies.
    assert.strictEqual(server.requestsTo("shop.rsfix.test", "/api/pay").length, 0);
    assert.ok(server.requestsTo("shop.rsfix.test", "/robots.txt").every((e) => !e.headers.cookie));
    // Report Part II.
    for (let n = 19; n <= 32; n++) assert.match(res.report, new RegExp("^" + n + "\\. [A-Z]", "m"));
    assert.match(res.report, /\(a\) Header grade/);
    assert.match(res.report, /\(b\) Risk rating/);
    assert.match(res.report, /SAQ inference \(NOT a compliance determination\): consistent with SAQ A-EP/);
    assert.strictEqual(res.guardHits, 0);
  } finally { await server.stop(); }
});
