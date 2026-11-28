"use strict";

// Probe: what does a page observe about the scanner's (hidden) window?
// Paywall SDKs may only count or show walls when the page is visible, so the
// capture engine must not present itself as a hidden/throttled tab. This test
// records the observed values and asserts the page sees a visible, unthrottled
// document. (Result informs src/engine window creation; see docs.)

const test = require("node:test");
const assert = require("node:assert");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable } = require("./harness");

const avail = e2eAvailable();

test("scan window looks visible and unthrottled to the page", { skip: avail.ok ? false : avail.reason, timeout: 180000 }, async (t) => {
  const server = createFixtureServer({ sites: [require("../fixtures/sites/probe")] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("probe.rsfix.test", "/") });
    assert.strictEqual(res.code, 0, "electron exited cleanly\n" + res.stderr.slice(-1500));
    const results = server.probes.filter((p) => /visibility/.test(p.path));
    assert.ok(results.length >= 1, "probe reported back");
    const d = results[0].data;
    t.diagnostic("probe: " + JSON.stringify(d));
    assert.strictEqual(d.visibilityState, "visible", "page sees visibilityState=visible");
    assert.ok(d.rafFrames > 20, "requestAnimationFrame is not throttled (frames=" + d.rafFrames + ")");
    assert.ok(d.intervalTicks >= 6, "timers are not throttled (ticks=" + d.intervalTicks + ")");
  } finally {
    await server.stop();
  }
});
