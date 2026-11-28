"use strict";

const test = require("node:test");
const assert = require("node:assert");
const { redactUrl, safeKey, valueShape } = require("../../lib/redact");

const J = (...p) => p.join("");

test("OAuth code, tokens and signatures in query strings are redacted; names kept", () => {
  const code = J("4/0Ab", "CdEf1234567890xyz");
  const out = redactUrl("https://app.example.com/cb?code=" + encodeURIComponent(code) + "&state=abc123&page=2");
  assert.ok(!out.includes("0Ab"), out);
  assert.ok(out.includes("code=[REDACTED"), out);
  assert.ok(out.includes("state=[REDACTED"), out);
  assert.ok(out.includes("page=2"), "harmless short values stay: " + out);
});

test("magic-link token path segments are redacted, numeric ids and assets are kept", () => {
  const tok = J("aB3dE5", "fG7hJ9kL1mN2pQ4rS6tU");
  const out = redactUrl("https://example.com/login/magic/" + tok + "/confirm");
  assert.ok(!out.includes(tok), out);
  assert.strictEqual(redactUrl("https://example.com/articles/12345/comments"), "https://example.com/articles/12345/comments");
  assert.strictEqual(redactUrl("https://cdn.example.com/static/main.4e5f1a2b3c4d5e6f.js"), "https://cdn.example.com/static/main.4e5f1a2b3c4d5e6f.js");
});

test("credentials in URLs and token fragments are redacted", () => {
  const out = redactUrl("https://user:" + J("hunt", "er2") + "@example.com/path#access_token=" + J("xyz", "1234567890"));
  assert.ok(!out.includes("hunter2"));
  assert.ok(!out.includes("1234567890"));
  assert.ok(out.startsWith("https://[REDACTED-CREDENTIALS]@example.com/path#[REDACTED"));
});

test("bare origins keep their exact form; emails in query are redacted", () => {
  assert.strictEqual(redactUrl("https://news.example.com"), "https://news.example.com");
  assert.ok(!redactUrl("https://x.com/?e=" + encodeURIComponent("alice@example.org")).includes("alice"));
});

test("unparseable input never throws", () => {
  assert.doesNotThrow(() => redactUrl("not a url " + "Ab1".repeat(10)));
  assert.strictEqual(redactUrl(null), null);
});

test("safeKey masks token-shaped keys but keeps identifiers", () => {
  assert.strictEqual(safeKey("amount"), "amount");
  assert.strictEqual(safeKey("payment_method_types[]"), "payment_method_types[]");
  const jwtish = J("eyJhbGciOi", "JIUzI1NiJ9.eyJzdWIiOiIx.", "c2lnbmF0dXJl==");
  assert.ok(safeKey(jwtish).startsWith("[REDACTED"));
});

test("valueShape describes values without revealing them", () => {
  assert.strictEqual(valueShape("true"), "boolean");
  assert.strictEqual(valueShape("42"), "number");
  assert.strictEqual(valueShape('{"a":1}'), "json");
  assert.strictEqual(valueShape("123e4567-e89b-12d3-a456-426614174000"), "uuid");
  assert.strictEqual(valueShape(J("eyJhbGc", ".eyJzdWI", ".sig")), "jwt");
});
