"use strict";

// v3 M8: feature flags / experiments decoder and analyzer - value-free
// records, Statsig names mapped back from the site's code, per-state diffs.

const test = require("node:test");
const assert = require("node:assert");
const reg = require("../../src/protocols/registry");
const F = require("../../src/protocols/flags");
const exp = require("../../src/analyzers/experiments");

const decode = (url, obj) => reg.decodeBody({ text: typeof obj === "string" ? obj : JSON.stringify(obj), meta: { url, mime: "application/json", status: 200, dir: "response" } }, {}).records.filter((r) => r.kind === "flags");
const EMAIL = ["ann", "corp.test"].join("@");

test("decoders: LaunchDarkly, Statsig, GrowthBook, Optimizely, PostHog; values never kept", () => {
  const ld = decode("https://clientsdk.launchdarkly.com/sdk/evalx/abc/contexts/eyJ4Ijo", { "new-paywall": { value: true, variation: 1, version: 7, trackEvents: true }, "banner-copy": { value: "Hello " + EMAIL, variation: 0 }, "cfg": { value: { limit: 5 }, variation: 2 } });
  assert.deepStrictEqual(ld[0].flags.map((f) => [f.name, f.value, f.variation]), [["new-paywall", true, 1], ["banner-copy", "string", 0], ["cfg", "json", 2]]);
  const ss = decode("https://featuregates.org/v1/initialize", { feature_gates: { [F.djb2("premium_reader")]: { name: F.djb2("premium_reader"), value: true, rule_id: "default" } }, dynamic_configs: { [F.djb2("price_test")]: { name: "x", value: { price: 9 }, group: "Treatment", is_experiment_active: true, is_user_in_experiment: true } }, hash_used: "djb2", has_updates: true });
  assert.strictEqual(ss[0].gates[0].hash, F.hexHash(F.djb2("premium_reader")));
  assert.deepStrictEqual(ss[0].experiments[0].valueKeys, ["price"]);
  const gb = decode("https://cdn.growthbook.io/api/features/sdk-abc", { status: 200, features: { "dark-mode": { defaultValue: false, rules: [{ condition: { country: "US", plan: { $in: ["pro"] } }, force: true }] }, "checkout-v2": { defaultValue: "a", rules: [{ key: "checkout-v2", variations: ["a", "b"], weights: [0.5, 0.5], hashAttribute: "id", coverage: 1 }] } } });
  assert.deepStrictEqual(gb[0].attributes.sort(), ["country", "id", "plan"]);
  assert.deepStrictEqual(gb[0].experiments[0].weights, [0.5, 0.5]);
  const op = decode("https://cdn.optimizely.com/datafiles/KEY.json", { version: "4", projectId: "1", experiments: [{ key: "pricing_page", status: "Running", variations: [{ key: "control" }, { key: "annual_first" }], trafficAllocation: [{ endOfRange: 5000 }, { endOfRange: 10000 }], audienceIds: ["1"] }], attributes: [{ key: "plan" }], featureFlags: [] });
  assert.deepStrictEqual(op[0].experiments[0], { key: "pricing_page", status: "Running", variations: ["control", "annual_first"], split: [0.5, 0.5], audiences: 1 });
  const ph = decode("https://us.i.posthog.com/decide/?v=3", { featureFlags: { "beta-reader": true, "onboarding": "variant-b" }, featureFlagPayloads: { onboarding: "{\"x\":1}" } });
  assert.deepStrictEqual(ph[0].flags.map((f) => [f.name, f.value, f.variant]), [["beta-reader", true, null], ["onboarding", null, "variant-b"]]);
  const all = JSON.stringify([ld, ss, gb, op, ph]);
  for (const v of [EMAIL, "Hello", "\"US\"", "\"pro\"", "limit"]) assert.ok(!all.includes(v), v + " leaked");
});

test("analyzer: per-state values, diffs, Statsig names mapped back from code", () => {
  const recs = (state, val) => decode("https://featuregates.org/v1/initialize", { feature_gates: { [F.djb2("premium_reader")]: { value: val, rule_id: "default" }, [F.djb2("unknown_gate")]: { value: false } }, dynamic_configs: {}, hash_used: "djb2" });
  const pass = (label, state, val) => ({ label, evidence: { role: { state, kind: label === "guest" ? "compare" : "primary" }, requests: [{ requestId: label, url: "https://featuregates.org/v1/initialize", decoded: { records: recs(state, val) } }] } });
  const r = exp.run({ bundle: { scan: {}, passes: [pass("session", "session", true), pass("guest", "guest", false)] }, facts: { static: { flags: [{ name: "premium_reader" }] } } }).facts.experiments;
  const v = r.vendors[0];
  assert.strictEqual(v.vendor, "statsig"); assert.strictEqual(v.mappedNames, 2); assert.strictEqual(v.hashedNames, 4);
  const pr = v.flags.find((f) => f.name === "premium_reader");
  assert.deepStrictEqual(pr.byState, { session: true, guest: false }); assert.ok(pr.differsByState);
  assert.ok(v.flags.some((f) => !f.name && /^sh:/.test(f.hash)), "an unmapped gate keeps only its hash");
  assert.deepStrictEqual(r.differing.map((d) => d.name), ["premium_reader"]);
  assert.ok(r.graph.nodes.some((n) => n.type === "Flag" && n.key === "statsig:premium_reader"));
});
