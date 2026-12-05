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
const { score, gate: scoreGate, gateAggregate } = require("./adapters");

function arg(name, def) { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : def; }

async function main() {
  const avail = e2eAvailable();
  if (!avail.ok) { console.error("bench: cannot run: " + avail.reason); process.exit(2); }
  const only = arg("--only", null);
  const out = arg("--out", path.join(__dirname, "out", "results.json"));
  const ratchet = !process.argv.includes("--no-ratchet");
  const thresholds = JSON.parse(fs.readFileSync(path.join(__dirname, "thresholds.json"), "utf-8"));
  const dir = path.join(__dirname, "..", "fixtures", "sites");
  // --only matches a fixture file name or "<fixture>/<scenario>".
  const [onlyFile, onlyScenario] = only ? (only.includes("/") ? only.split("/") : [only, null]) : [null, null];
  const benches = fs.readdirSync(dir).filter((f) => /^bench-.*\.js$/.test(f) && (!onlyFile || f.includes(onlyFile))).sort();
  const results = [];
  let failed = false;
  const gateItems = [];
  for (const f of benches) {
    const site = require(path.join(dir, f));
    if (Array.isArray(site.SCENARIOS)) { if (await runScenarios(site, f.replace(/\.js$/, ""), { only: onlyScenario, results, gateItems, thresholds, ratchet })) failed = true; continue; }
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
      if (process.env.RS_BENCH_KEEP) { fs.mkdirSync(process.env.RS_BENCH_KEEP, { recursive: true }); fs.writeFileSync(path.join(process.env.RS_BENCH_KEEP, name + ".json"), JSON.stringify(res.bundle)); }
      let j;
      try { j = score(site, res.bundle, spec); } catch (e) { failed = true; results.push({ bench: name, error: "scoring failed: " + (e && e.message) }); console.log("bench " + name + ": SCORING FAILED " + (e && e.message)); continue; }
      const fails = ratchet ? checkThresholds(j.metrics, thresholds) : [];
      if (fails.length) failed = true;
      results.push({ bench: name, format: j.format, seconds: Math.round((Date.now() - t0) / 1000), metrics: j.metrics, families: j.families, calItems: j.calItems || [], ratchetFailures: fails });
      console.log("bench " + name + ": " + (fails.length ? "FAIL " + fails.join("; ") : "ok") + "  " + JSON.stringify(j.metrics));
    } finally { await server.stop(); }
  }
  // Gate mapping: accuracy per gate type across every scenario, ratcheted.
  let gateMetrics = null;
  if (gateItems.length) {
    gateMetrics = { gate: gateAggregate(gateItems) };
    const fails = ratchet ? checkThresholds(gateMetrics, Object.fromEntries(Object.entries(thresholds).filter(([k]) => k.startsWith("gate.")))) : [];
    if (fails.length) failed = true;
    console.log("bench gate (" + gateItems.length + " scenarios): " + (fails.length ? "FAIL " + fails.join("; ") : "ok") + "  " + JSON.stringify(Object.assign({}, gateMetrics.gate, { byType: Object.fromEntries(Object.entries(gateMetrics.gate.byType).map(([k, v]) => [k, v.verdictOk + "/" + v.n])) })));
    results.push({ bench: "gate (aggregate)", format: "gate-aggregate", metrics: gateMetrics, ratchetFailures: fails });
  }
  const doc = { schema: "rs.bench-results/1", ranAt: new Date().toISOString(), results, families: pool(results), gate: gateMetrics ? gateMetrics.gate : null };
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(doc, null, 2));
  console.log("bench: " + results.length + " fixture(s); results in " + out);
  process.exit(failed ? 1 : 0);
}

// Scenario fixtures (gate mapping): one fixture server, one scan per
// scenario with its own seeded sessions (named, so the truth can say which
// state is walled). Returns true when a scan or the per-scenario ratchet failed.
async function runScenarios(site, name, o) {
  // Hosts on Chromium's HTTPS-only list (a payment provider) are served over
  // TLS with a test certificate the app pins in test mode.
  const tls = Array.isArray(site.TLS_HOSTS) && site.TLS_HOSTS.length ? require("../fixtures/certs").makeCert(site.TLS_HOSTS) : null;
  const server = createFixtureServer({ sites: [site], tls: tls || undefined });
  await server.start();
  let failed = false;
  try {
    for (const sc of site.SCENARIOS) {
      if (o.only && sc.name !== o.only) continue;
      const t0 = Date.now();
      // The product's plan: adaptive loads and the authorized extra checks;
      // a shorter dwell keeps the bench fast (the policy still picks the loads).
      const env = Object.assign({ RS_SMOKE_PROFILE: "auto", RS_SMOKE_SITE_CHECKS: "1", RS_CAPS_JSON: JSON.stringify({ minDwellMs: 1200, settleMaxMs: 8000, settleIdleMs: 700 }) }, sc.loads ? { RS_SMOKE_LOADS: String(sc.loads) } : {}, sc.env || {});
      const opts = { url: server.url(sc.host || site.hosts[0], sc.path), timeoutMs: sc.timeoutMs || 240000, env };
      if (tls) opts.certSha256 = tls.sha256;
      if ((sc.sessions || []).length) {
        const d = tmpDir("rs-bench-gate-");
        const files = sc.sessions.map((s, i) => { const f = path.join(d, "s" + i + ".json"); fs.writeFileSync(f, JSON.stringify(site.sessionState(s.acct))); return f; });
        opts.seedStatePath = files.join(",");
        env.RS_SEED_NAME = sc.sessions.map((s) => s.name).join(",");
        env.RS_SEED_LABEL = sc.sessions.map(() => "custom").join(",");
      }
      const label = name + "/" + sc.name;
      if (Array.isArray(site.HITS)) site.HITS.length = 0;
      const res = await runScan(opts);
      if (res.code !== 0 || !res.bundle) { failed = true; o.results.push({ bench: label, error: "scan failed (exit " + res.code + ")", tail: (res.stderr || "").slice(-600) }); console.log("bench " + label + ": SCAN FAILED"); continue; }
      let j;
      try { j = scoreGate(res.bundle, sc.truth, { canaries: site.CANARIES, scanDir: res.scanDir, report: res.report, hits: Array.isArray(site.HITS) ? site.HITS.slice() : [] }); } catch (e) { failed = true; o.results.push({ bench: label, error: "scoring failed: " + (e && e.message) }); console.log("bench " + label + ": SCORING FAILED " + (e && e.stack)); continue; }
      o.gateItems.push(Object.assign({ bench: label }, j.item));
      if (process.env.RS_BENCH_KEEP) { fs.mkdirSync(process.env.RS_BENCH_KEEP, { recursive: true }); fs.writeFileSync(path.join(process.env.RS_BENCH_KEEP, label.replace(/\//g, "__") + ".json"), JSON.stringify(res.bundle)); }
      const fails = o.ratchet ? checkThresholds(j.metrics, { "gateScenario.wrongConfirmed": 0, "gateScenario.leaks": 0, "gateScenario.forbiddenHits": 0 }) : [];
      if (fails.length) failed = true;
      o.results.push({ bench: label, format: "gate", seconds: Math.round((Date.now() - t0) / 1000), metrics: j.metrics, families: j.families, item: j.item, ratchetFailures: fails });
      console.log("bench " + label + ": " + (fails.length ? "FAIL " + fails.join("; ") : "ok") + "  " + JSON.stringify(j.item));
    }
  } finally { await server.stop(); }
  return failed;
}

main().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
