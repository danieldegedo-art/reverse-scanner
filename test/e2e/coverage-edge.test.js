"use strict";

// Fixture coverage from the plan (section 2): a Piano-like meter whose modal
// appears on the 3rd view, delayed and rendered in a shadow root, with decoy
// class names; an entitlement API that answers 403 to guests and 200 to the
// session; and a redirect chain made of a meta refresh and a JS redirect.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/edge");
const { runScan, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("meter: delayed shadow-DOM modal on the 3rd view, decoys ignored, 403/200 entitlement", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-edge-");
  fs.writeFileSync(path.join(dir, "s.json"), JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("edge.rsfix.test", "/story"), seedStatePath: path.join(dir, "s.json"), timeoutMs: 280000, env: { RS_SMOKE_LOADS: "3", RS_SEED_NAME: "Sub" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1000));
    const pw = res.bundle.facts.paywall;
    const gw = pw.walls.find((w) => w.label === "guest").loads;
    assert.deepStrictEqual(gw.map((l) => l.shown), [false, false, true], JSON.stringify(gw.map((l) => l.signals)));
    assert.ok(gw[2].signals.some((s) => /covered by an overlay|wall mutation/.test(s)), JSON.stringify(gw[2]));
    assert.ok(gw[2].firstWall && /x-promo::shadow/.test(gw[2].firstWall.tag), "shadow-DOM modal seen by the observer: " + JSON.stringify(gw[2].firstWall));
    assert.ok(gw[2].firstWallMs >= 1000, "delayed modal timing recorded: " + gw[2].firstWallMs);
    assert.match(pw.claims.find((c) => c.id === "C3").value, /^metered \(wall from guest view 3\)/);
    assert.ok(pw.walls.find((w) => w.label === "session").loads.every((l) => !l.shown), "subscriber never walled");
    for (const p of res.bundle.passes) assert.deepStrictEqual(Object.keys((p.evidence.dom && p.evidence.dom.paywall && p.evidence.dom.paywall.indicatorHits) || {}), [], "decoy class names are not indicators (" + p.label + ")");
    assert.match(res.report, /Endpoint differences[\s\S]*GET edge\.rsfix\.test:<?\d*>?\/api\/entitlement\s+session=200\s+guest=403/);
  } finally { await server.stop(); }
});

test("redirect chain via meta refresh and JavaScript is reported", { skip, timeout: 120000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("edge.rsfix.test", "/r/meta") });
    assert.strictEqual(res.code, 0, res.stdout.slice(-2000));
    const cr = res.bundle.passes[0].evidence.clientRedirects;
    assert.deepStrictEqual(cr.map((r) => r.reason), ["metaTagRefresh", "scriptInitiated"], JSON.stringify(cr));
    assert.ok(/\/r\/js$/.test(cr[0].url) && /\/r\/final$/.test(cr[1].url));
    assert.ok(/\/r\/final$/.test(res.bundle.passes[0].evidence.finalUrl), res.bundle.passes[0].evidence.finalUrl);
    assert.match(res.report, /Client-side main-frame redirects \(guest-primary; meta refresh \/ JavaScript \/ Refresh header\):\n\s+\* load 1: metaTagRefresh -> [^\n]*\/r\/js[^\n]*\n\s+\* load 1: scriptInitiated -> [^\n]*\/r\/final/);
  } finally { await server.stop(); }
});
