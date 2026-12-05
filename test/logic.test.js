"use strict";

// Electron-independent tests for the pure logic modules (secrets, report, domscan
// syntax). Run with:  node test/logic.test.js   (no display / no Electron needed).

const assert = require("assert");
const vm = require("vm");
const secrets = require("../lib/secrets");
const { buildReport, regDomain, classifyThirdParty } = require("../lib/report");
const { DOMSCAN_SOURCE } = require("../lib/domscan");

let passed = 0;
function ok(name, cond) {
  if (!cond) { console.error("  FAIL: " + name); process.exitCode = 1; }
  else { passed++; console.log("  ok  : " + name); }
}

console.log("\n[secrets] detection + redaction");
{
  // IMPORTANT: assemble every secret-SHAPED fixture from fragments at runtime so
  // no scannable key literal is ever committed to source control (GitHub push
  // protection blocks that - correctly). scanText still receives the contiguous
  // string, so detection is exercised exactly as in the real world. All values
  // below are fabricated, not real credentials.
  const J = (...p) => p.join("");
  // Pseudo-random bodies derived from hashes at runtime: M7 suppresses
  // documentation / "EXAMPLE" / low-entropy values (asserted further below).
  const H = (seed, n, alpha) => { const b = require("crypto").createHash("sha512").update(seed).digest(); let o = ""; for (let i = 0; o.length < n; i++) o += alpha[b[i % b.length] % alpha.length]; return o; };
  const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const SK_LIVE = J("sk", "_live_", H("sk", 26, ALNUM));               // fabricated Stripe secret
  const PK_LIVE = J("pk", "_live_", H("pk", 24, ALNUM));               // fabricated Stripe publishable
  const AWS_SECRET = H("aws-secret", 40, ALNUM + "/+");                  // 40 chars
  const AKIA = J("AKIA", H("akia", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")); // AKIA + 16 base32
  const GHP = J("ghp", "_", "FAKE000000000000000000000000000000ab");  // ghp_ + 36 (bad checksum)
  const DOC_KEY = J("AKIA", "IOSFODNN7", "EXAMPLE");                     // AWS documentation key
  const sample = [
    'const stripe = "' + SK_LIVE + '";',
    'var pub = "' + PK_LIVE + '";',
    'aws_secret_access_key: "' + AWS_SECRET + '"',
    AKIA,
    'GITHUB_TOKEN=' + GHP,
    'password: "s3cr3tP@ssw0rd!"',
    '-----BEGIN RSA PRIVATE KEY-----',
    'let colour = "#ffffff";',                                       // must NOT match
    'let v = "1.2.3";',                                              // must NOT match
    'docs = "' + DOC_KEY + '";',                                     // must be suppressed
  ].join("\n");

  const f = secrets.scanText(sample, "bundle.js");
  const ids = f.map((x) => x.patternId);
  ok("finds Stripe sk_live", ids.includes("stripe_secret_key"));
  ok("finds Stripe pk_live as informational", f.some((x) => x.patternId === "stripe_publishable_key" && x.confidence === "informational"));
  ok("finds AWS key id", ids.includes("aws_access_key_id"));
  ok("finds AWS secret (contextual)", ids.includes("aws_secret_access_key_ctx"));
  ok("finds GitHub token", ids.includes("github_token"));
  ok("GitHub token with a failed CRC32 is informational", f.some((x) => x.patternId === "github_token" && x.confidence === "informational" && (x.tags || []).includes("checksum-failed")));
  ok("AWS documentation example key is suppressed", f.filter((x) => x.patternId === "aws_access_key_id").length === 1);
  ok("finds private key block", ids.includes("private_key_block"));
  ok("finds generic password assignment", f.some((x) => x.keyName === "password"));
  ok("does NOT flag hex color", !f.some((x) => x.masked.includes("ffffff")));
  ok("does NOT flag version string", !f.some((x) => x.context && x.context.includes("1.2.3") && x.patternId === "generic_assignment"));

  // Redaction: raw secret value must never appear in any field.
  const raw = SK_LIVE;
  const leaks = f.some((x) => JSON.stringify(x).includes(raw));
  ok("never leaks the raw secret value", !leaks);
  ok("masked value hides the middle", f.some((x) => x.masked.includes("…") || x.masked.includes("(len=")));

  const deduped = secrets.dedupe(f.concat(f));
  ok("dedupe collapses duplicates", deduped.length === f.length);
  const sorted = secrets.sortFindings(f);
  ok("sort puts critical first", ["critical", "high"].includes(sorted[0].severity));
}

console.log("\n[report] helpers");
{
  ok("regDomain handles subdomain", regDomain("api.sub.example.com") === "example.com");
  ok("regDomain handles co.uk", regDomain("www.shop.example.co.uk") === "example.co.uk");
  ok("classifyThirdParty knows Stripe", /Stripe/.test(classifyThirdParty("js.stripe.com") || ""));
  ok("classifyThirdParty unknown -> null", classifyThirdParty("random-host.internal") === null);
}

console.log("\n[report] full build with synthetic evidence");
{
  const data = {
    meta: { name: "reverse-scanner", version: "1.0.0", generatedAt: new Date().toISOString() },
    scan: {
      targetUrl: "https://news.example.com/premium/story",
      startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), durationMs: 4200,
      usedSession: true,
      sessionInfo: { cookieCount: 3, origins: ["https://news.example.com"], savedAt: new Date().toISOString() },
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

  const report = buildReport(require("./fixtures/synthetic-evidence").toBundle(data));
  ok("report is a non-trivial string", typeof report === "string" && report.length > 1500);
  // Each numbered section heading must start its own line (v1's check matched
  // "1. " inside "11. " and passed trivially).
  const headings = report.split("\n").filter((l) => /^\d+\. [A-Z]/.test(l)).map((l) => parseInt(l, 10));
  ok("has Part 0 (decoded backend) and all 32 numbered sections (Part I 1-18, Part II 19-32), in order", headings.length === 33 && headings.every((n, i) => n === i));
  ok("includes target URL", report.includes("news.example.com/premium/story"));
  ok("reports the observed API endpoint", report.includes("/api/v2/entitlements"));
  ok("marks Stripe as third party", report.includes("Stripe (payments)"));
  ok("shows isAccessibleForFree marker", report.includes("isAccessibleForFree"));
  ok("CONFIRMED section present", report.includes("CONFIRMED (directly observed)"));
  ok("INFERRED section present", report.includes("INFERRED"));
  ok("NOT OBSERVED / UNKNOWN section present", report.includes("NOT OBSERVED / UNKNOWN"));
  ok("states server-side logic is not observable", /NOT OBSERVABLE|does not attempt bypass|NOT TESTED/.test(report));
  ok("content delta computed (auth vs guest)", report.includes("OBSERVED DELTA"));
  ok("report contains no unredacted sk_live-shaped key", !/sk_live_[0-9a-zA-Z]{16,}/.test(report));
  // Save a copy for manual inspection.
  try { require("fs").writeFileSync(require("path").join(__dirname, "sample-report.out.txt"), report); } catch (e) {}
}

console.log("\n[domscan] source is syntactically valid");
{
  let okSyntax = true;
  try { new vm.Script("(" + "function(){ return " + DOMSCAN_SOURCE + "\n; }" + ")"); }
  catch (e) { okSyntax = false; console.error("  syntax error: " + e.message); }
  ok("DOMSCAN_SOURCE parses as valid JS", okSyntax);
  ok("DOMSCAN_SOURCE is a self-invoking expression", /^\(\(\)\s*=>/.test(DOMSCAN_SOURCE.trim()));
}

console.log("\nDONE. " + passed + " checks passed." + (process.exitCode ? "  (with failures)" : ""));
