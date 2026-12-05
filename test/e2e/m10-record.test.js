"use strict";

// M10 end-to-end: Record Flow in a visible window. Steps are cut on every
// navigation and on Mark / Snapshot (driven here by a test plan standing in
// for the operator's buttons); the charge guard cancels a PaymentIntent
// confirmation at the payment provider while tokenization passes, and the
// report lists the block. With the guard turned off the request goes out.

const test = require("node:test");
const assert = require("node:assert");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/recflow");
const { runScan, e2eAvailable } = require("./harness");
const { makeCert } = require("../fixtures/certs");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;
const PLAN = "mark:after-checkout@6000,snapshot@7500,stop@9000";

test("record flow: steps on navigation / mark / snapshot, charge guard blocks the confirmation", { skip, timeout: 200000 }, async () => {
  const tls = makeCert(["*.rsrec.test", "rsrec.test", "api.stripe.com"]);
  if (!tls) return; // openssl unavailable
  const server = createFixtureServer({ sites: [site], tls });
  await server.start();
  try {
    const res = await runScan({ url: server.url("shop.rsrec.test", "/pricing"), certSha256: tls.sha256, env: { RS_HOST_RULES: site.hostRules, RS_SMOKE_RECORD: "1", RS_RECORD_TEST_PLAN: PLAN } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1000));
    const b = res.bundle;
    assert.strictEqual(b.scan.mode, "record");
    assert.deepStrictEqual(b.passes.map((p) => p.label), ["guest-primary"], "one recorded state, no comparison passes");
    const ev = b.passes[0].evidence;
    const vias = ev.recordSteps.map((s) => s.via);
    assert.deepStrictEqual(vias.slice(0, 2), ["start", "navigation"], JSON.stringify(ev.recordSteps));
    assert.ok(vias.includes("mark") && vias.includes("snapshot"), JSON.stringify(ev.recordSteps));
    assert.strictEqual(ev.recordSteps.find((s) => s.via === "mark").label, "after-checkout");
    // Flow miner (M8 extension): a model of the recorded flow.
    assert.ok(b.facts.flows && b.facts.flows.mined && b.facts.flows.mined.automaton.states >= 2, JSON.stringify(b.facts.flows && b.facts.flows.mined));
    assert.match(res.report, /Flow model \(mined from 1 recording/);
    assert.ok(ev.loads.length >= 4, "every step analyzed: " + ev.loads.length);
    assert.ok(ev.chargeGuard.enabled);
    assert.deepStrictEqual(ev.chargeGuard.blocks.map((x) => x.rule), ["stripe.confirm"]);
    assert.strictEqual(server.log.filter((e) => e.host === "api.stripe.com" && /confirm/.test(e.path)).length, 0, "confirmation never reached the provider");
    assert.strictEqual(server.log.filter((e) => e.host === "api.stripe.com" && e.path === "/v1/tokens").length, 1, "tokenization passed");
    assert.match(res.report, /Mode: RECORD FLOW/);
    assert.match(res.report, /Recorded flow \(Record Flow mode, guest-primary\): \d+ step\(s\)/);
    assert.match(res.report, /BLOCKED POST https?:\/\/api\.stripe\.com:<?\d*>?[^\n]*\/v1\/payment_intents\/[^\n]*confirm[^\n]*\(rule stripe\.confirm\)/);
  } finally { await server.stop(); }
});

test("record flow with the charge guard turned off lets the request through (and says so)", { skip, timeout: 200000 }, async () => {
  const tls = makeCert(["*.rsrec.test", "rsrec.test", "api.stripe.com"]);
  if (!tls) return; // openssl unavailable
  const server = createFixtureServer({ sites: [site], tls });
  await server.start();
  try {
    const res = await runScan({ url: server.url("shop.rsrec.test", "/pricing"), certSha256: tls.sha256, env: { RS_HOST_RULES: site.hostRules, RS_SMOKE_RECORD: "1", RS_RECORD_TEST_PLAN: "stop@6000", RS_RECORD_CHARGE_GUARD: "0" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-2000));
    assert.strictEqual(res.bundle.passes[0].evidence.chargeGuard.enabled, false);
    assert.match(res.report, /Charge guard: OFF for this recording/);
    assert.strictEqual(server.log.filter((e) => e.host === "api.stripe.com" && /confirm/.test(e.path)).length, 1);
  } finally { await server.stop(); }
});
