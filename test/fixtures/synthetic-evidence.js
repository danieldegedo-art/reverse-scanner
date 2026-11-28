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
      authContext: { mechanisms: ["session cookies", "CSRF/XSRF header"] },
      notes: ["Single authenticated page load.", "One guest comparison load."],
    },
    auth: {
      ok: true, requestedUrl: "https://news.example.com/premium/story", finalUrl: "https://news.example.com/premium/story",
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
      attempted: true, ok: true, status: 200, finalUrl: "https://news.example.com/premium/story",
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
    diagnostics: ["Authenticated navigation completed."],
  };
  data.network = data.auth.requests;
  return data;
}

module.exports = { syntheticEvidence, T0 };
