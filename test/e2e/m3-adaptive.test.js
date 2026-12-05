"use strict";

// The automatic plan end to end (real Electron, local fixture): loads adapt to
// what the site shows and stay polite.
//  - a 429 with a short Retry-After: wait once, then continue
//  - a 503 with a long Retry-After: stop at once and say so
//  - a saved login that no longer works: the session stops after one load,
//    the scan reports it as expired and suggests logging in again
//  - a bot challenge: the scan stops (no further passes, no extra checks)
//    and reports risk control; nothing is solved or retried

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/adaptive");
const { runScan, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;
const AUTO = { RS_SMOKE_PROFILE: "auto", RS_SMOKE_SITE_CHECKS: "1", RS_CAPS_JSON: JSON.stringify({ minDwellMs: 800, settleMaxMs: 6000, settleIdleMs: 500 }) };
const adaptive = (b, label) => (b.passes.find((p) => p.label === label) || { evidence: { adaptive: [] } }).evidence.adaptive;

test("automatic plan: 429 -> wait once and continue; long 503 -> stop", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const busy = await runScan({ url: server.url("adapt.rsfix.test", "/busy"), timeoutMs: 200000, env: AUTO });
    assert.strictEqual(busy.code, 0, busy.stdout.slice(-2000) + busy.stderr.slice(-800));
    const a = adaptive(busy.bundle, "guest-primary");
    assert.ok(a.some((x) => x.reason === "backoff" && x.waitMs >= 2000), JSON.stringify(a));
    assert.strictEqual(a[a.length - 1].reason, "no-wall", "it went on after the wait: " + JSON.stringify(a));
    assert.ok(busy.bundle.scan.config.siteChecks, "the per-site authorization turned the extra checks on");
    assert.ok(busy.bundle.passes.some((p) => p.label === "leak-crawler-ua") && busy.bundle.passes.some((p) => p.label === "leak-nojs"), "authorized extra checks ran: " + busy.bundle.passes.map((p) => p.label).join(","));
    const down = await runScan({ url: server.url("adapt.rsfix.test", "/down"), timeoutMs: 200000, env: AUTO });
    assert.strictEqual(down.code, 0, down.stdout.slice(-2000));
    const d = adaptive(down.bundle, "guest-primary");
    assert.strictEqual(d.length, 1, "one load only: " + JSON.stringify(d));
    assert.strictEqual(d[0].reason, "site-busy");
    assert.match(d[0].plain, /asked us to wait 120 s/);
  } finally { await server.stop(); }
});

test("automatic plan: an expired login is detected and named; a bot challenge stops the scan", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-adapt-");
  fs.writeFileSync(path.join(dir, "s.json"), JSON.stringify(site.sessionState()));
  try {
    const ex = await runScan({ url: server.url("adapt.rsfix.test", "/expired"), seedStatePath: path.join(dir, "s.json"), timeoutMs: 200000, env: Object.assign({ RS_SEED_NAME: "adapt.rsfix.test" }, AUTO) });
    assert.strictEqual(ex.code, 0, ex.stdout.slice(-2000));
    const sa = adaptive(ex.bundle, "session");
    assert.strictEqual(sa.length, 1, JSON.stringify(sa));
    assert.strictEqual(sa[0].reason, "expired");
    assert.deepStrictEqual(ex.bundle.scan.expiredSessions.map((x) => x.name), ["adapt.rsfix.test"]);
    assert.strictEqual(ex.bundle.facts.gate.next.kind, "login-again");
    assert.match(ex.stdout, /looks logged out; it may have expired/);

    const ch = await runScan({ url: server.url("adapt.rsfix.test", "/challenge"), seedStatePath: path.join(dir, "s.json"), timeoutMs: 200000, env: Object.assign({ RS_SEED_NAME: "adapt.rsfix.test" }, AUTO) });
    assert.strictEqual(ch.code, 0, ch.stdout.slice(-2000));
    assert.strictEqual(ch.bundle.scan.stopped.reason, "bot-challenge");
    assert.deepStrictEqual(ch.bundle.passes.map((p) => p.label), ["session"], "no further passes and no extra checks after the challenge");
    assert.strictEqual(ch.bundle.facts.gate.gates[0].verdict.id, "risk-control");
    assert.ok(!server.log.some((r) => r.path.startsWith("/cdn-cgi/") && r.method !== "GET"), "the challenge was never answered");
  } finally { await server.stop(); }
});
