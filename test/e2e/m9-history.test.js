"use strict";

// M9 end-to-end: every output format is written (txt, html, md, sarif, HAR
// per state, bundle) and none contains a raw fixture secret; a second scan of
// the same target diffs against the first (diff.json + appendix), replay
// reproduces the report including the diff, and retention keeps the last N
// scans per target.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/flow");
const { runScan, e2eAvailable, tmpDir } = require("./harness");
const { replay } = require("../../tools/replay");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

function filesUnder(d) { let out = []; for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); out = out.concat(e.isDirectory() ? filesUnder(p) : [p]); } return out; }

test("outputs, history diff, replay with diff and retention", { skip, timeout: 420000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const userData = tmpDir("rs-m9-");
  try {
    const url = server.url("flow.rsfix.test", "/");
    const env = { RS_RETAIN_PER_TARGET: "2" };
    const r1 = await runScan({ url, userData, env });
    assert.strictEqual(r1.code, 0, r1.stdout.slice(-2000));
    for (const f of ["report.txt", "report.html", "report.md", "findings.sarif", "bundle.json", "har/guest-primary.har"]) assert.ok(fs.existsSync(path.join(r1.scanDir, f)), f);
    assert.ok(!fs.existsSync(path.join(r1.scanDir, "diff.json")), "first scan has no baseline");
    const sarif = JSON.parse(fs.readFileSync(path.join(r1.scanDir, "findings.sarif"), "utf-8"));
    assert.strictEqual(sarif.version, "2.1.0"); assert.strictEqual(sarif.runs[0].results.length, r1.bundle.findings.length);
    const har = JSON.parse(fs.readFileSync(path.join(r1.scanDir, "har/guest-primary.har"), "utf-8"));
    assert.strictEqual(har.log.version, "1.2");
    assert.strictEqual(har.log.entries.length, r1.bundle.passes[0].evidence.requests.filter((r) => /^https?:/.test(r.url)).length);
    assert.ok(har.log.entries.length >= 1);
    const html = fs.readFileSync(path.join(r1.scanDir, "report.html"), "utf-8");
    assert.match(html, /http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;/);
    assert.match(r1.report, /APPENDIX B - FINDINGS WITH EVIDENCE REFERENCES/);
    assert.match(r1.report, /APPENDIX C - EVIDENCE INDEX/);
    // No raw fixture secret in ANY written file (incl. gzip journals).
    for (const f of filesUnder(r1.scanDir)) {
      let b = fs.readFileSync(f); try { b = zlib.gunzipSync(b); } catch (e) {}
      const t = b.toString("utf-8");
      for (const [name, v] of Object.entries(site.SECRETS)) assert.ok(!t.includes(v), name + " leaked into " + path.relative(r1.scanDir, f));
    }
    const r2 = await runScan({ url, userData, env });
    assert.strictEqual(r2.code, 0, r2.stdout.slice(-2000));
    const diff = JSON.parse(fs.readFileSync(path.join(r2.scanDir, "diff.json"), "utf-8"));
    assert.strictEqual(diff.baseline.id, path.basename(r1.scanDir));
    assert.ok(diff.findings.persisting > 0);
    assert.match(r2.report, /APPENDIX A - CHANGES SINCE THE BASELINE SCAN \(previous scan of this target\)/);
    assert.strictEqual(replay(r2.scanDir).report, r2.report, "replay reproduces the report including the diff");
    const r3 = await runScan({ url, userData, env });
    assert.strictEqual(r3.code, 0);
    const scans = fs.readdirSync(path.join(userData, "reverse-scanner", "scans"));
    assert.strictEqual(scans.length, 2, "retention kept the last 2 scans: " + scans.join(", "));
    assert.ok(!scans.includes(path.basename(r1.scanDir)) && scans.includes(path.basename(r3.scanDir)));
  } finally { await server.stop(); }
});
