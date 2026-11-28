"use strict";

// M2 end-to-end: bundle schema, replay determinism, zero leak-guard hits, no
// fixture secret anywhere on disk (journals, bundle, report, code store), no
// HTML/JSON bodies stored, and fault injection rendering as NOT CAPTURED.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable } = require("./harness");
const { validateBundle } = require("../../src/model/schema");
const { replay } = require("../../tools/replay");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

function allFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...allFiles(p)); else out.push(p);
  }
  return out;
}
const readAny = (f) => { const b = fs.readFileSync(f); return (/\.gz$/.test(f) ? zlib.gunzipSync(b) : b).toString("utf-8"); };

test("bundle, replay determinism and on-disk leak scan (flow fixture)", { skip, timeout: 240000 }, async () => {
  const site = require("../fixtures/sites/flow");
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("flow.rsfix.test", "/start") });
    assert.strictEqual(res.code, 0, res.stderr.slice(-1500));
    assert.ok(res.scanDir && res.bundle, "scan dir and bundle.json written");
    assert.deepStrictEqual(validateBundle(res.bundle), [], "bundle.json matches rs.bundle/1");
    assert.strictEqual(res.guardHits, 0, "redaction caught everything before the leak guard had to");
    assert.ok(res.bundle.findings.some((f) => f.rule === "secret.stripe_secret_key"), "secret findings in the bundle");
    assert.ok(res.bundle.findings.every((f) => f.confidence === "unknown" || f.evidence.length || f.tags.includes("no-evidence-ref")));

    // Replay from the journals alone reproduces the report exactly.
    const r = replay(res.scanDir);
    assert.strictEqual(r.report, res.report, "replayed report is identical");
    assert.strictEqual(JSON.stringify(r.bundle.findings), JSON.stringify(res.bundle.findings), "replayed findings are identical");

    // No fixture secret anywhere on disk under the app's state directory.
    const stateDir = path.join(res.userData, "reverse-scanner");
    const files = allFiles(stateDir);
    assert.ok(files.some((f) => /events\.ndjson\.gz$/.test(f)), "pass journal written");
    for (const f of files) {
      const text = readAny(f);
      for (const [name, value] of Object.entries(site.SECRETS)) assert.ok(!text.includes(value), name + " leaked into " + path.relative(stateDir, f));
    }
    // The code store holds JS/CSS/maps only - never HTML or JSON bodies.
    const blobs = files.filter((f) => f.includes(path.join("store", "blobs")));
    assert.ok(blobs.length >= 2, "code bodies stored");
    for (const b of blobs) assert.ok(!/<!doctype|<html/i.test(readAny(b)), "no HTML in the code store: " + b);
  } finally {
    await server.stop();
  }
});

test("injected capture failures render as NOT CAPTURED, never as 'none found'", { skip, timeout: 240000 }, async () => {
  const server = createFixtureServer({ sites: [require("../fixtures/sites/basic")] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("news.rsfix.test", "/article"), env: { RS_FAULT: "domscan,bodies" } });
    assert.strictEqual(res.code, 0, res.stderr.slice(-1500));
    const r = res.report;
    assert.match(r, /NOT CAPTURED \(DOM scan failed: injected fault\)/);
    assert.ok(!/No paywall-indicator keywords matched/.test(r));
    assert.match(r, /NOTE: response-body capture was 'partial'/);
    assert.ok(res.bundle.findings.some((f) => f.rule === "coverage.step.domscan" && f.confidence === "unknown"));
  } finally {
    await server.stop();
  }
});
