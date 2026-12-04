"use strict";

// v3 M8: authorization matrix + gate classifier (G0-G6) and bot / WAF /
// CAPTCHA / rate-limit posture - pure, on synthetic bundles.

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf, shapeHash } = require("../../src/protocols/shapes");
const api = require("../../src/analyzers/api");
const authz = require("../../src/analyzers/authz");
const botwall = require("../../src/analyzers/botwall");

const KEY = "66".repeat(32);
const sh = (o) => ({ hash: shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
const req = (id, method, url, status, extra) => Object.assign({ requestId: id, method, url, status, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});
const LONG = "x".repeat(2000), SHORT = "x".repeat(40);

function decode(passes, facts) {
  const bundle = { scan: { target: "https://news.test/", config: {} }, passes };
  const f = Object.assign({}, facts || {});
  f.api = api.run({ bundle, facts: f }).facts.api;
  return authz.run({ bundle, facts: f }).facts.authz;
}
const pass = (label, state, kind, requests) => ({ label, evidence: { role: { state, kind }, requests } });

test("gates: G0 public, G1 personalized, G2 login, G4 redaction, G6 inconsistent; n/r and coverage", () => {
  const a = decode([
    pass("session", "session", "primary", [
      req("1", "GET", "https://news.test/api/tags", 200, { respShape: sh({ tags: ["a"] }) }),
      req("2", "GET", "https://news.test/api/user", 200, { respShape: sh({ user: { id: 1 } }), cookiesSent: ["sid"] }),
      req("3", "GET", "https://news.test/api/articles/1", 200, { respShape: sh({ id: 1, title: "t", body: LONG }) }),
      req("4", "GET", "https://news.test/api/profiles/1", 200, { respShape: sh({ name: "n", following: true }) }),
      req("5", "GET", "https://news.test/api/session-only", 200, { respShape: sh({ ok: true }) }),
    ]),
    pass("guest", "guest", "compare", [
      req("6", "GET", "https://news.test/api/tags", 200, { respShape: sh({ tags: ["a"] }) }),
      req("7", "GET", "https://news.test/api/user", 401, { respShape: sh({ errors: { body: ["x"] } }) }),
      req("8", "GET", "https://news.test/api/articles/1", 200, { respShape: sh({ id: 1, title: "t", body: SHORT }) }),
      req("9", "GET", "https://news.test/api/profiles/1", 200, { respShape: sh({ name: "n" }) }),
      req("10", "GET", "https://news.test/api/flaky", 200, { respShape: sh({ ok: true }) }),
      req("11", "GET", "https://news.test/api/flaky", 403, {}),
    ]),
  ]);
  const by = (t) => a.rows.find((r) => r.template === t);
  assert.deepStrictEqual(a.states, ["guest", "session"]);
  assert.strictEqual(by("/api/tags").gate, "G0");
  assert.strictEqual(by("/api/user").gate, "G2"); assert.strictEqual(by("/api/user").label, "CONFIRMED");
  assert.match(by("/api/user").keyedBy, /cookie\(s\) sid/);
  assert.strictEqual(by("/api/articles/{int}").gate, "G4"); assert.deepStrictEqual(by("/api/articles/{int}").fields, ["body"]);
  assert.strictEqual(by("/api/profiles/{int}").gate, "G1");
  assert.strictEqual(by("/api/flaky").gate, "G6");
  assert.strictEqual(by("/api/session-only").cells.guest, "n/r"); assert.strictEqual(by("/api/session-only").gate, null);
  assert.strictEqual(a.coverage.comparable, 4); assert.strictEqual(a.coverage.operations, 6);
  assert.ok(a.graph.attrs.some((x) => x.name === "gate" && x.value === "G2" && x.claim.w === 8));
});

test("gates: G3 tier-gated between two sessions; soft-deny; a WAF challenge is never authorization", () => {
  const a = decode([
    pass("session-pro", "session", "primary", [req("1", "GET", "https://news.test/api/downloads", 200, { respShape: sh({ files: [] }) }), req("2", "GET", "https://news.test/api/export", 200, { respShape: sh({ url: "u" }) })]),
    pass("session-free", "session", "compare", [req("3", "GET", "https://news.test/api/downloads", 403, {}), req("4", "GET", "https://news.test/api/export", 200, { respShape: sh({ error: "upgrade required" }) })]),
    pass("guest", "guest", "compare", [req("5", "GET", "https://news.test/api/downloads", 403, { respHeaderNames: ["cf-mitigated"] })]),
  ]);
  const d = a.rows.find((r) => r.template === "/api/downloads");
  assert.strictEqual(d.gate, "G3");
  assert.strictEqual(d.cells.guest, "challenge");
  assert.strictEqual(a.rows.find((r) => r.template === "/api/export").cells["session:free"], "soft-deny");
  assert.strictEqual(authz.cellOf([{ status: 302, location: "https://news.test/login?next=/x" }]), "login-redirect");
  assert.ok(authz.matchesTemplate("/api/articles/{int}", "/api/articles/{int}") && !authz.matchesTemplate("/a/{int}", "/a/b/c"));
});

test("bot posture: vendors need two signal classes for CONFIRMED; challenged pass is a coverage gap; rate limits", () => {
  const bundle = { scan: { target: "https://shop.test/" }, passes: [
    { label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, dom: { title: "Just a moment..." }, storage: { cookies: [{ name: "__cf_bm" }, { name: "_abck" }] }, requests: [
      req("1", "GET", "https://shop.test/", 403, { isDocument: true, resourceType: "document", respHeaderNames: ["cf-mitigated", "server"], respHeaders: { "cf-mitigated": "challenge" } }),
      req("2", "GET", "https://shop.test/cdn-cgi/challenge-platform/h/b/orchestrate/jsch/v1", 200, { resourceType: "script" }),
      req("3", "GET", "https://www.google.com/recaptcha/api.js", 200, { resourceType: "script" }),
      req("4", "GET", "https://www.google.com/search", 200, {}),
      req("5", "GET", "https://shop.test/api/items", 429, { respHeaderNames: ["ratelimit", "ratelimit-policy", "retry-after"] }),
    ] } },
  ] };
  const r = botwall.run({ bundle });
  const v = Object.fromEntries(r.facts.botwall.vendors.map((x) => [x.id, x.status]));
  assert.strictEqual(v["cloudflare-bot"], "CONFIRMED");
  assert.strictEqual(v["akamai-bot"], "INFERRED");
  assert.strictEqual(v.recaptcha, "INFERRED");
  assert.strictEqual(r.facts.botwall.challenged[0].pass, "guest-primary");
  assert.ok(r.findings.some((f) => f.rule === "coverage.challenged-pass" && f.confidence === "unknown"));
  assert.deepStrictEqual(r.facts.botwall.rateLimit.ietfDraft, ["ratelimit", "ratelimit-policy"]);
  assert.strictEqual(r.facts.botwall.rateLimit.throttledWithRetryAfter, 1);
  for (const f of r.findings.filter((x) => x.confidence !== "unknown")) assert.ok(f.evidence.length && !f.tags.includes("no-evidence-ref"), f.rule + " carries evidence");
  // A plain google.com request is not reCAPTCHA.
  const r2 = botwall.run({ bundle: { scan: {}, passes: [{ label: "g", evidence: { role: { state: "guest", kind: "primary" }, requests: [req("1", "GET", "https://www.google.com/search", 200, {})] } }] } });
  assert.deepStrictEqual(r2.facts.botwall.vendors, []);
});

test("bot posture regexes are linear on adversarial input", () => {
  const big = "a".repeat(1 << 20);
  const t0 = Date.now();
  botwall.run({ bundle: { scan: {}, passes: [{ label: "g", evidence: { role: { state: "guest", kind: "primary" }, storage: { cookies: [{ name: big }] }, requests: [req("1", "GET", "https://x.test/" + big, 200, { respHeaderNames: [big] })] } }] } });
  assert.ok(Date.now() - t0 < 500, "1 MB adversarial input took " + (Date.now() - t0) + " ms");
});
