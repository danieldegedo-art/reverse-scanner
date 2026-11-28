"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { registrableDomain, sameSite } = require("../../lib/psl");
const { toSetDetails, captureCookie, normalizeSameSite } = require("../../lib/session");
const { extractPostKeys, findSourceMapRef, decodeDataUri } = require("../../lib/capture-helpers");
const { matchPaywallToken } = require("../../lib/paywall-tokens");
const { payStages, payClassify } = require("../../lib/report");

const ROOT = path.resolve(__dirname, "..", "..");

test("vendored files match the checksums recorded in vendor/VENDOR.json", () => {
  const v = JSON.parse(fs.readFileSync(path.join(ROOT, "vendor", "VENDOR.json"), "utf-8"));
  for (const [name, entry] of Object.entries(v)) {
    const sha = crypto.createHash("sha256").update(fs.readFileSync(path.join(ROOT, entry.file))).digest("hex");
    assert.strictEqual(sha, entry.sha256, name + " checksum");
    assert.ok(entry.license, name + " has a license");
  }
});

test("registrable domain uses the Public Suffix List (ICANN + PRIVATE)", () => {
  assert.strictEqual(registrableDomain("api.sub.example.com"), "example.com");
  assert.strictEqual(registrableDomain("www.shop.example.co.uk"), "example.co.uk");
  assert.strictEqual(registrableDomain("a.b.example.com.au"), "example.com.au");
  assert.strictEqual(registrableDomain("myapp.vercel.app"), "myapp.vercel.app");
  assert.strictEqual(registrableDomain("user.github.io"), "user.github.io");
  assert.strictEqual(registrableDomain("d111abc.cloudfront.net"), "d111abc.cloudfront.net");
  assert.ok(!sameSite("a.vercel.app", "b.vercel.app"), "different tenants are different sites");
  assert.strictEqual(registrableDomain("app.x.com:8443"), "x.com", "port stripped");
  assert.strictEqual(registrableDomain("10.0.1.10"), "10.0.1.10", "IPs unchanged");
});

test("cookie restore keeps host-only, __Host- and sameSite semantics", () => {
  const host = toSetDetails({ name: "sid", value: "v", domain: "news.example.com", hostOnly: true, path: "/", secure: true, httpOnly: true, sameSite: "lax", expires: -1 });
  assert.strictEqual(host.details.domain, undefined, "host-only cookie set without domain");
  assert.strictEqual(host.details.sameSite, "lax");
  const hp = toSetDetails({ name: "__Host-sid", value: "v", domain: "news.example.com", hostOnly: false, path: "/", secure: true, sameSite: "strict" });
  assert.strictEqual(hp.details.domain, undefined, "__Host- never gets a domain");
  const dom = toSetDetails({ name: "d", value: "v", domain: ".example.com", hostOnly: false, path: "/", secure: false });
  assert.strictEqual(dom.details.domain, ".example.com");
  const none = toSetDetails({ name: "x", value: "v", domain: ".example.com", secure: true, sameSite: "no_restriction" });
  assert.strictEqual(none.details.sameSite, "no_restriction");
  assert.strictEqual(normalizeSameSite("None"), "no_restriction");
  const old = toSetDetails({ name: "o", value: "v", domain: "example.com", expires: 1000 }, 2000);
  assert.strictEqual(old.skip, "expired");
  const legacy = toSetDetails({ name: "l", value: "v", domain: "example.com" });
  assert.strictEqual(legacy.details.domain, undefined, "legacy without hostOnly: no leading dot = host-only");
  const cap = captureCookie({ name: "a", value: "b", domain: "x.com", hostOnly: true, path: "/", expirationDate: 5, httpOnly: true, secure: true, sameSite: "strict", session: false });
  assert.deepStrictEqual([cap.hostOnly, cap.sameSite, cap.expires], [true, "strict", 5]);
});

test("request bodies are only parsed into keys for structured content types", () => {
  const tok = Buffer.from("x".repeat(30)).toString("base64"); // ends with "="
  assert.deepStrictEqual(extractPostKeys(tok, "text/plain").keys, [], "text/plain token yields no keys");
  assert.deepStrictEqual(extractPostKeys(tok, null).keys, [], "unknown type yields no keys");
  assert.deepStrictEqual(extractPostKeys("a=1&b=2", "application/x-www-form-urlencoded").keys, ["a", "b"]);
  assert.deepStrictEqual(extractPostKeys('{"amount":5,"currency":"usd"}', "application/json").keys, ["amount", "currency"]);
  const mp = '------WebKitFormBoundaryX\r\nContent-Disposition: form-data; name="email"\r\n\r\na@b.c\r\n------WebKitFormBoundaryX--';
  assert.deepStrictEqual(extractPostKeys(mp, "multipart/form-data; boundary=----WebKitFormBoundaryX").keys, ["email"]);
});

test("source map discovery: last reference wins, CSS form, data: URIs decode", () => {
  const js = "var s='//# sourceMappingURL=fake.map';\nfoo();\n//# sourceMappingURL=real.js.map";
  assert.strictEqual(findSourceMapRef(js, "js"), "real.js.map");
  assert.strictEqual(findSourceMapRef("a{}\n/*# sourceMappingURL=style.css.map */", "css"), "style.css.map");
  const map = JSON.stringify({ version: 3, sources: ["a.js"], sourcesContent: ["x"] });
  const d = decodeDataUri("data:application/json;base64," + Buffer.from(map).toString("base64"));
  assert.ok(d.ok && JSON.parse(d.text).sources[0] === "a.js");
});

test("paywall tokens match whole words only", () => {
  assert.strictEqual(matchPaywallToken("site-navigate main-nav"), null, "navigate != gate");
  assert.strictEqual(matchPaywallToken("remember-me"), null, "remember != member");
  assert.strictEqual(matchPaywallToken("blocked-item"), null, "blocked != locked");
  assert.strictEqual(matchPaywallToken("paywall-overlay"), "paywall");
  assert.strictEqual(matchPaywallToken("PaywallModal"), "paywall");
  assert.strictEqual(matchPaywallToken("tp-modal subscribe-cta"), "subscribe");
  assert.strictEqual(matchPaywallToken("members-only-banner"), "members-only");
});

test("payment stages: assets never labelled; API paths labelled on whole tokens", () => {
  const r = (url, type, extra) => Object.assign({ url, method: "GET", resourceType: type }, extra || {});
  assert.strictEqual(payClassify(r("https://x.com/img/product-hero.jpg", "image")), null);
  assert.strictEqual(payClassify(r("https://x.com/fonts/quote-serif.woff2", "font")), null);
  assert.strictEqual(payClassify(r("https://js.stripe.com/v3/", "script")), null, "provider script load is not a charge");
  assert.strictEqual(payClassify(r("https://x.com/search/autocomplete", "xhr")), null);
  assert.strictEqual(payClassify(r("https://us.i.posthog.com/capture/", "fetch")), null, "analytics not charge");
  assert.strictEqual(payClassify(r("https://x.com/api/me", "xhr")), null, "identity alone is not payment");
  assert.ok(payStages("https://x.com/api/checkout/session").includes("checkout / session"));
  assert.ok(payStages("https://api.stripe.com/v1/payment_intents").includes("payment / charge"));
  const prov = payClassify(r("https://api.stripe.com/v1/tokens", "fetch"));
  assert.ok(prov && prov.provider, "provider API call kept");
});
