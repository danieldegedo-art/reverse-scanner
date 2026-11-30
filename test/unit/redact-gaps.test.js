"use strict";

// M0c: every gap found by the v3 research (docs/research/v3/09, 10, 03)
// becomes an assertion. Inputs are assembled at runtime.

const test = require("node:test");
const assert = require("node:assert");
const { redactUrl, redactFreeText, idShape } = require("../../src/redact/mask");
const { guardPii, guardValue } = require("../../src/redact/guard");
const { redactCdpEvent, redactDomResult } = require("../../src/redact/ingest");
const { maskValue } = require("../../src/analyzers/secrets/util");

const EMAIL = ["bob", "ex.io"].join("@");
const CARD = ["4000", "7741", "2093", "1557"].join(""); // Luhn-valid, not a documented test card
const PHONE = "+1" + "4155551234";

test("URL paths: e-mails, @handles, usernames, cards, phones, one-time tokens are redacted (typed)", () => {
  const cases = [
    ["https://x.test/users/" + EMAIL + "/profile", /\/users\/\[REDACTED:email:len=\d+\]\/profile$/],
    ["https://x.test/@johnsmith", /\/\[REDACTED:handle:len=10\]$/],
    ["https://x.test/u/janedoe", /\/u\/\[REDACTED:handle:len=7\]$/],
    ["https://x.test/api/profiles/jake/follow", /\/profiles\/\[REDACTED:handle:len=4\]\/follow$/],
    ["https://x.test/cards/" + CARD, /\[REDACTED:card:len=16\]$/],
    ["https://x.test/phone/" + PHONE, /\[REDACTED:phone:len=12\]$/],
    ["https://x.test/v1/reset/abc123def456", /\/reset\/\[REDACTED:token:len=12\]$/],
    ["https://x.test/api/tweets/1529877576591609861", /\[REDACTED:snowflake:len=19\]$/],
    ["https://x.test/api/customers/cus_NffrFeUfNV2Hib", /\[REDACTED:prefixed:cus:len=18\]$/],
    ["https://x.test/o/550e8400-e29b-11d4-a716-446655440000", /\[REDACTED:uuid-v1:len=36\]$/],
  ];
  for (const [u, re] of cases) assert.match(redactUrl(u), re, u);
  for (const keep of ["https://x.test/users/123", "https://x.test/users/settings", "https://x.test/2024/11/29/how-to-add-a-theme", "https://x.test/api/v1/users/me"]) assert.strictEqual(redactUrl(keep), keep);
});

test("URL queries: personal / ID / geo / free-text values redacted; GraphQL variables keep structure only", () => {
  const r = redactUrl("https://x.test/s?q=jane+doe+cancer&ref=" + CARD + "&user_id=77&customerId=9&lat=52.5&page=2&sort=new");
  assert.ok(!/jane|cancer/.test(r), r);
  assert.ok(!r.includes(CARD) && /user_id=\[REDACTED/.test(r) && /customerId=\[REDACTED/.test(r) && /lat=\[REDACTED/.test(r), r);
  assert.ok(/page=2/.test(r) && /sort=new/.test(r), "ordinary parameters stay: " + r);
  const g = redactUrl("https://x.test/graphql?operationName=Me&variables=" + encodeURIComponent(JSON.stringify({ email: EMAIL, first: 10 })) + "&extensions=" + encodeURIComponent(JSON.stringify({ persistedQuery: { version: 1, sha256Hash: "a".repeat(64) } })));
  assert.ok(!g.includes(EMAIL) && /"email":"<[a-z]+:\d+>"/.test(g) && g.includes("a".repeat(64)), g);
  assert.strictEqual(redactUrl("https://x.test/p?x=a%26b"), "https://x.test/p?x=a%26b", "kept values are re-encoded");
});

test("free text (console / log / dialogs): URLs, e-mails, phones, cards, long numbers", () => {
  const t = redactFreeText("GET https://x.test/a?session=abc123def&email=" + EMAIL + " failed for " + EMAIL + " order 123456789 tel " + PHONE + " card " + CARD);
  for (const leak of [EMAIL, "abc123def", "123456789", PHONE, CARD]) assert.ok(!t.includes(leak), leak + " in " + t);
});

test("Audits issue details: the raw Set-Cookie line is reduced to attributes", () => {
  const ev = redactCdpEvent("Audits.issueAdded", { issue: { code: "CookieIssue", details: { cookieIssueDetails: { rawCookieLine: "session=s%3AabcDEF123secretvalue; Path=/; HttpOnly", cookieWarningReasons: ["WarnSameSiteUnspecifiedCrossSiteContext"], cookieUrl: "https://x.test/?token=abc", request: { requestId: "1", url: "https://x.test/a?email=" + EMAIL } } } } });
  const s = JSON.stringify(ev);
  assert.ok(!s.includes("abcDEF123secretvalue") && !s.includes(EMAIL), s);
  assert.ok(s.includes("WarnSameSiteUnspecifiedCrossSiteContext") && /Path=\//.test(s));
});

test("Log.entryAdded text is redacted like the url field next to it", () => {
  const ev = redactCdpEvent("Log.entryAdded", { entry: { source: "network", level: "error", text: "Failed to load https://x.test/a?session=abc123def&email=" + EMAIL, url: "https://x.test/a?session=abc123def" } });
  assert.ok(!JSON.stringify(ev).includes(EMAIL) && !JSON.stringify(ev).includes("abc123def"));
});

test("DOM scan: no page text from session passes; guest titles go through the free-text redactor", () => {
  const dom = { ok: true, title: "Hi Quillon - " + EMAIL, headings: { counts: { h1: 1, h2: 2 }, samples: { h1: ["Welcome back Quillon"], h2: ["a", "b"] } }, links: { sample: [{ href: "https://x.test/u/quillon", text: "Quillon Vardema" }] }, iframes: [{ src: "https://x.test/f", title: "Account of Quillon" }], authUi: { counts: { logout: 1 }, samples: { logout: ["Log out Quillon"] } }, meta: { description: "Profile of " + EMAIL, generator: "WordPress 6.4" } };
  const s = JSON.stringify(redactDomResult(dom, { session: true }));
  assert.ok(!/Quillon/.test(s) && !s.includes(EMAIL), s);
  assert.ok(/"generator":"WordPress 6.4"/.test(s) && /"h1":1/.test(s));
  const g = JSON.stringify(redactDomResult(dom, { session: false }));
  assert.ok(!g.includes(EMAIL), g);
});

test("maskValue reveals only structural prefixes and length", () => {
  assert.strictEqual(maskValue("CorrectHorseBatteryStaple"), "•••• (len=25)");
  assert.strictEqual(maskValue("sk_live_" + "x".repeat(24)), "sk_live_… (len=32)");
  assert.strictEqual(maskValue("Summer2024!"), "•••• (len=11)");
});

test("PII guard tier masks what upstream redaction missed (role addresses and test cards stay)", () => {
  const out = guardPii("contact " + EMAIL + " or security@x.test; card " + CARD + " test 4242424242424242; " + PHONE + "; DE89370400440532013000");
  assert.ok(!out.includes(EMAIL) && !out.includes(CARD) && !out.includes(PHONE) && !out.includes("DE89370400440532013000"), out);
  assert.ok(out.includes("security@x.test") && out.includes("4242424242424242"));
  assert.ok(guardValue("bob " + EMAIL).includes("[RS-PII:email"));
});

test("idShape recognizes identifier families without keeping values", () => {
  assert.strictEqual(idShape("01ARZ3NDEKTSV4RRFFQ69G5FAV"), "ulid");
  assert.strictEqual(idShape("507f1f77bcf86cd799439011"), "objectid");
  assert.strictEqual(idShape("1529877576591609861"), "snowflake");
  assert.strictEqual(idShape(CARD), "card");
  assert.strictEqual(idShape("hello"), null);
});
