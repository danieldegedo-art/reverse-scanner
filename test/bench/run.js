#!/usr/bin/env node
"use strict";

// Decoder Bench runner (v3 M11). Scans every bench fixture
// (test/fixtures/sites/bench-*.js that exports TRUTH) with the real app,
// judges the decode against the truth, checks the CI ratchet
// (test/bench/thresholds.json) and writes the results (metrics + judged
// claim families) for tools/calibrate.js.
//
//   node test/bench/run.js [--only conduit] [--out test/bench/out/results.json] [--no-ratchet]
//
// Needs Electron (npm ci) and a display (xvfb-run on Linux). Exit code 1 if a
// metric is below its threshold or a scan failed.

const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable, tmpDir } = require("../e2e/harness");
const { checkThresholds, pool } = require("./judge");
const { score } = require("./adapters");

function arg(name, def) { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : def; }

async function main() {
  const avail = e2eAvailable();
  if (!avail.ok) { console.error("bench: cannot run: " + avail.reason); process.exit(2); }
  const only = arg("--only", null);
  const out = arg("--out", path.join(__dirname, "out", "results.json"));
  const ratchet = !process.argv.includes("--no-ratchet");
  const thresholds = JSON.parse(fs.readFileSync(path.join(__dirname, "thresholds.json"), "utf-8"));
  const dir = path.join(__dirname, "..", "fixtures", "sites");
  const benches = fs.readdirSync(dir).filter((f) => /^bench-.*\.js$/.test(f) && (!only || f.includes(only))).sort();
  const results = [];
  let failed = false;
  for (const f of benches) {
    const site = require(path.join(dir, f));
    if (!site.TRUTH) continue;
    const name = f.replace(/\.js$/, "");
    const spec = Object.assign({ host: (site.TRUTH && typeof site.TRUTH.host === "string" && site.TRUTH.host) || site.hosts[0], path: "/", env: {} }, site.BENCH || {});
    const server = createFixtureServer({ sites: [site], tls: spec.tls });
    await server.start();
    const t0 = Date.now();
    try {
      const opts = { url: server.url(spec.host, spec.path), timeoutMs: spec.timeoutMs || 280000, env: spec.env };
      if (typeof site.sessionState === "function") { const d = tmpDir("rs-bench-"); fs.writeFileSync(path.join(d, "s.json"), JSON.stringify(site.sessionState())); opts.seedStatePath = path.join(d, "s.json"); }
      const res = await runScan(opts);
      if (res.code !== 0 || !res.bundle) { failed = true; results.push({ bench: name, error: "scan failed (exit " + res.code + ")", tail: (res.stderr || "").slice(-600) }); continue; }
      let j;
      try { j = score(site, res.bundle, spec); } catch (e) { failed = true; results.push({ bench: name, error: "scoring failed: " + (e && e.message) }); console.log("bench " + name + ": SCORING FAILED " + (e && e.message)); continue; }
      const fails = ratchet ? checkThresholds(j.metrics, thresholds) : [];
      if (fails.length) failed = true;
      results.push({ bench: name, format: j.format, seconds: Math.round((Date.now() - t0) / 1000), metrics: j.metrics, families: j.families, calItems: j.calItems || [], ratchetFailures: fails });
      console.log("bench " + name + ": " + (fails.length ? "FAIL " + fails.join("; ") : "ok") + "  " + JSON.stringify(j.metrics));
    } finally { await server.stop(); }
  }
  const doc = { schema: "rs.bench-results/1", ranAt: new Date().toISOString(), results, families: pool(results) };
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(doc, null, 2));
  console.log("bench: " + results.length + " fixture(s); results in " + out);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
