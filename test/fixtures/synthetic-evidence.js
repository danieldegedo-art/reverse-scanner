"use strict";

// Deterministic synthetic evidence bundle (fixed timestamps) used by unit and
// golden tests of the report builder. Values that look like secrets are
// already masked; nothing secret-shaped is committed.

const secrets = require("../../lib/secrets");

const T0 = "2026-01-01T00:00:00.000Z";

function syntheticEvidence() {
  const data = {
    meta: { name: "reverse-scanner", version: "1.0.0", generatedAt: T0 },
    scan: {
      targetUrl: "https://news.example.com/premium/story",
      startedAt: T0, finishedAt: T0, durationMs: 4200,
      usedSession: true,
      sessionInfo: { cookieCount: 3, origins: ["https://news.example.com"], savedAt: T0 },
      sessionCookieNames: ["sid", "csrf", "pref"],
      sessionPresent: true,
      authorization: { host: "news.example.com", acknowledged: true, at: T0, by: "operator" },
      sessionRestore: { total: 3, applied: 3, failed: [], skipped: [] },
      authContext: { observed: ["saved session cookies applied (3)", "CSRF/XSRF request header"], inferred: ["token-like localStorage keys: auth_token"], mechanisms: [] },
      caps: { navTimeoutMs: 30000, settleMaxMs: 12000, settleIdleMs: 1500, minDwellMs: 2000, longLivedMs: 5000, maxBodyBytes: 3145728, maxTotalBodyBytesPerPass: 41943040, maxBodiesPerPass: 400, maxSourceMaps: 5, maxSourceMapBytes: 15728640 },
      notes: ["Single authenticated page load.", "One guest comparison load."],
    },
    auth: {
      ok: true, reachable: true, label: "session", requestedUrl: "https://news.example.com/premium/story", finalUrl: "https://news.example.com/premium/story",
      status: 200, statusText: "OK", loadError: null,
      redirectChain: [{ url: "https://news.example.com/premium/story", status: 200 }],
      dom: {
        ok: true, title: "Premium Story", charset: "UTF-8", referrer: null,
        location: { href: "https://news.example.com/premium/story", origin: "https://news.example.com", host: "news.example.com" },
        meta: { description: "A premium article", generator: "WordPress 6.4", viewport: "width=device-width" },
        headings: { counts: { h1: 1, h2: 3, h3: 0, h4: 0, h5: 0, h6: 0 }, samples: { h1: ["Premium Story"] } },
        links: { total: 40, internal: 30, external: 10, externalHosts: [{ host: "twitter.com", count: 2 }] },
        scripts: { total: 12, externalCount: 8, inlineCount: 4, external: [{ src: "https://js.stripe.com/v3/", module: false, integrity: false }, { src: "https://news.example.com/app.js", module: true, integrity: true }] },
        stylesheets: ["https://news.example.com/main.css"], imagesCount: 14,
        iframes: [{ src: "https://js.stripe.com/v3/elements-inner", title: "Secure payment" }],
        forms: [{ action: "https://news.example.com/subscribe", method: "POST", inputs: [{ name: "email", type: "email" }, { name: "plan", type: "hidden" }] }],
        frameworks: ["React", "Stripe.js", "Google Tag Manager"],
        jsonld: [{ type: "NewsArticle", isAccessibleForFree: false, hasPart: [{ type: "WebPageElement", isAccessibleForFree: false, cssSelector: ".paywall" }] }],
        paywall: { indicatorHits: { paywall: 2, subscribe: 3, premium: 1 }, indicatorSamples: [{ tag: "div", id: "paywall", cls: "paywall-overlay", matched: "paywall" }], overlayElements: 1, blurredElements: 2, providerScripts: [], totalIndicators: 6 },
        content: { bodyTextLength: 5200, bodyHtmlLength: 24000, paragraphCount: 22, articleCount: 1, wordCountApprox: 900, textSample: "The full premium article text..." },
        storage: { localStorageKeys: ["auth_token", "theme"], sessionStorageKeys: ["nav"], documentCookieNames: ["sid", "pref"] },
        authUi: { counts: { logout: 1, login: 0, account: 1, subscribe: 2 }, samples: { logout: ["Log out"], login: [], account: ["My account"], subscribe: ["Subscribe"] } },
        inlineScripts: [], storageValues: [], inlineSourceMaps: [],
      },
      requests: [
        { url: "https://news.example.com/premium/story", method: "GET", resourceType: "document", status: 200, mimeType: "text/html", reqHeaderNames: ["Cookie"], respHeaderNames: ["content-type"], postKeys: [], respSampleKeys: [], bodyCaptured: true, initiator: { type: "other", url: null }, isDocument: true },
        { url: "https://news.example.com/api/v2/entitlements?articleId=42", method: "GET", resourceType: "xhr", status: 200, mimeType: "application/json", reqHeaderNames: ["Cookie", "X-CSRF-Token"], respHeaderNames: ["content-type"], postKeys: [], respSampleKeys: ["entitled", "plan"], bodyCaptured: true, initiator: { type: "script", url: "https://news.example.com/app.js" }, isDocument: false },
        { url: "https://api.stripe.com/v1/payment_intents", method: "POST", resourceType: "fetch", status: 200, mimeType: "application/json", reqHeaderNames: ["Authorization"], respHeaderNames: ["content-type"], postKeys: ["amount", "currency"], respSampleKeys: ["id", "client_secret"], bodyCaptured: false, initiator: { type: "script", url: "https://js.stripe.com/v3/" }, isDocument: false },
      ],
      bodies: [], bodiesSkipped: 1,
    },
    guest: {
      attempted: true, ok: true, reachable: true, label: "guest", status: 200, finalUrl: "https://news.example.com/premium/story",
      requests: [
        { url: "https://news.example.com/premium/story", method: "GET", resourceType: "document", status: 200, mimeType: "text/html", isDocument: true },
        { url: "https://news.example.com/api/v2/entitlements?articleId=42", method: "GET", resourceType: "xhr", status: 403, mimeType: "application/json", respSampleKeys: ["error", "reason"] },
      ],
      redirectChain: [], dom: { content: { bodyTextLength: 1200, wordCountApprox: 180, paragraphCount: 4 }, paywall: { totalIndicators: 6, overlayElements: 1, blurredElements: 2 } },
    },
    network: null, // filled below
    bodies: { capturedCount: 2, skipped: 1 },
    sourceMaps: [{ url: "https://news.example.com/app.js.map", fetched: true, status: 200, bytes: 50000, sourceCount: 12, sampleSources: ["index.js", "paywall.js"], secretsFound: 0 }],
    secrets: secrets.sortFindings([
      { patternId: "stripe_secret_key", label: "Stripe SECRET key", severity: "critical", confidence: "confirmed", publicByDesign: false, source: "https://news.example.com/app.js", masked: "sk_l…7c (len=32)", keyName: "stripeKey", context: "near stripeKey: ...[REDACTED]...", note: null },
      { patternId: "stripe_publishable_key", label: "Stripe publishable key", severity: "info", confidence: "informational", publicByDesign: true, source: "https://news.example.com/app.js", masked: "pk_l…ij (len=28)", keyName: null, context: "...", note: null },
      { patternId: "generic_assignment", label: 'Possible secret assigned to "password"', severity: "high", confidence: "suspected", publicByDesign: false, source: "inline <script> #1", masked: "s3cr…0! (len=14)", keyName: "password", context: "near password: ...", note: "verify" },
    ]),
    coverage: [
      { pass: "session", steps: { clearPartition: { status: "ok" }, cookieRestore: { status: "ok", applied: 3, total: 3, failed: 0, skipped: 0 }, debugger: { status: "ok" }, network: { status: "ok" }, page: { status: "ok" }, navigation: { status: "ok" }, settle: { status: "ok", waitedMs: 2300, pendingAtEnd: 0, longLived: 0 }, domscan: { status: "ok" }, bodies: { status: "ok", captured: 2, failed: 0, truncated: 1, skippedCap: 0, skippedType: 4, skippedNoBody: 0 } } },
      { pass: "guest", steps: { clearPartition: { status: "ok" }, debugger: { status: "ok" }, network: { status: "ok" }, page: { status: "ok" }, navigation: { status: "ok" }, settle: { status: "ok", waitedMs: 2100, pendingAtEnd: 0, longLived: 0 }, domscan: { status: "ok" }, bodies: { status: "ok", captured: 1, failed: 0, truncated: 0, skippedCap: 0, skippedType: 2, skippedNoBody: 0 } } },
    ],
    diagnostics: ["Authenticated navigation completed."],
  };
  data.network = data.auth.requests;
  return toBundle(data);
}

// The readable shape above -> the bundle (rs.bundle/2) the report templates
// read: scan, passes (evidence + coverage), facts, sourceMaps, findings.
function toBundle(d) {
  const passOf = (label, ev) => ({ label, evidence: ev, coverage: (d.coverage || []).find((c) => c.pass === label) || null });
  const bodyStats = Object.assign({ captured: (d.bodies && d.bodies.capturedCount) || 0 }, d.bodies && d.bodies.skipped ? { skipped: d.bodies.skipped } : {});
  const auth = Object.assign({}, d.auth, { sessionRestore: d.scan.sessionRestore || null, bodyStats });
  const passes = [passOf(d.auth.label || "session", auth)];
  if (d.guest && d.guest.attempted) { const g = Object.assign({}, d.guest); delete g.attempted; passes.push(passOf(g.label || "guest", g)); }
  return {
    tool: { name: d.meta.name, version: d.meta.version },
    scan: {
      target: d.scan.targetUrl, startedAt: d.scan.startedAt, finishedAt: d.scan.finishedAt || d.meta.generatedAt, durationMs: d.scan.durationMs,
      sessionApplied: !!d.scan.usedSession, sessionPresent: !!d.scan.sessionPresent,
      sessionInfo: d.scan.sessionInfo ? Object.assign({}, d.scan.sessionInfo, { cookieNames: d.scan.sessionCookieNames || [] }) : null,
      authorization: d.scan.authorization || null, caps: d.scan.caps, notes: d.scan.notes, config: d.scan.config || null,
    },
    passes,
    facts: { authContext: d.scan.authContext, secrets: d.secrets || [] },
    sourceMaps: { results: d.sourceMaps || [] },
    diagnostics: d.diagnostics || [],
    findings: [],
  };
}

module.exports = { syntheticEvidence, toBundle, T0 };
