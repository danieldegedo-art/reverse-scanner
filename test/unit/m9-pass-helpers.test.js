"use strict";

// v3 M9: the pure capture helpers split out of pass.js load and work without
// Electron.

const test = require("node:test");
const assert = require("node:assert");
const H = require("../../src/engine/pass-helpers");

test("pass helpers: secret-scan gating, URL signals, storage values, probes, JSON keys", async () => {
  assert.strictEqual(H.urlNeedsSecretScan("https://a.test/cb?access_token=abc"), true);
  assert.strictEqual(H.urlNeedsSecretScan("https://a.test/page"), false);
  const sig = H.urlSignals("https://idp.test/authorize?response_type=code&state=x&code_challenge=y&code_challenge_method=S256&redirect_uri=https://a.test/cb", {}, new URL("https://a.test/"));
  assert.ok(sig === null || typeof sig === "object");
  const rv = H.reduceValue({ kind: "localStorage", key: "k" }, "12345");
  assert.ok(rv && typeof rv === "object" && rv.length === 5 && !JSON.stringify(rv).includes("12345"));
  assert.match(H.libraryProbeSource(), /__rs_scanner__\/lib-probe\.js/);
  assert.deepStrictEqual(H.jsonKeys('{"a":1,"b":{"c":2}}').slice(0, 2), ["a", "b"]);
  assert.strictEqual(typeof H.safeKeyName("x"), "string");
  assert.strictEqual(typeof H.redactStatic({}), "object");
  assert.deepStrictEqual(await H.storageKeyOf({ send: async () => ({ storageKey: "https://a.test" }) }, "f", 100), { storageKey: "https://a.test" });
});
