#!/usr/bin/env node
"use strict";

// Docker bench runner (v3 M11 [Ext], decision D11): scans local copies of
// real applications (test/bench/docker/targets.js) through a tap proxy,
// with a test-only operator script standing in for the person recording,
// and scores the decode:
//   spec targets  endpoint precision / recall / F1 against the app's own
//                 OpenAPI, recall gated on what the tap saw (R_exercised)
//   all targets   tap coverage (exercised API calls covered by a decoded
//                 template), template precision (decoded templates that
//                 cover a real call), capture completeness (tapped API
//                 calls present in the capture), GraphQL operation recall
//
//   node test/bench/docker/run.js [--only petstore] [--out docker-bench.json]
//
// Report-only by default (exit 0 when every reachable target scanned);
// --ratchet applies test/bench/docker/thresholds.json. Targets that are not
// running are reported as unavailable (crAPI is optional).

const fs = require("fs");
const path = require("path");
const http = require("http");
const { runScan, e2eAvailable } = require("../../e2e/harness");
const { createTap } = require("./tap");
const S = require("../score");
const TARGETS = require("./targets");

function arg(name, def) { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : def; }
function get(url, ms) {
  return new Promise((resolve) => {
    const req = http.get(url, { timeout: ms || 5000 }, (res) => { const c = []; res.on("data", (d) => c.push(d)); res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(c).toString("utf-8") })); });
    req.on("error", () => resolve(null)); req.on("timeout", () => { req.destroy(); resolve(null); });
  });
}
async function waitReady(t, ms) {
  const until = Date.now() + ms;
  while (Date.now() < until) { const r = await get(t.base + t.ready, 4000); if (r && r.status < 500) return true; await new Promise((x) => setTimeout(x, 2000)); }
  return false;
}

const STATIC = /\.(js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|avif|mp4|webm|txt|html?)$/i;
const norm = (m, t) => S.normTemplate(m, t);
// A template covers a concrete path: same segments, a {param} matches anything.
function covers(tpl, method, p) {
  if (tpl.method !== method) return false;
  const a = tpl.template.split("/"), b = p.split("/");
  return a.length === b.length && a.every((x, i) => /^\{.*\}$/.test(x) || x === b[i]);
}

function specTemplates(doc, basePath) {
  const out = [];
  for (const [p, item] of Object.entries((doc && doc.paths) || {})) for (const m of Object.keys(item)) if (/^(get|post|put|patch|delete)$/.test(m)) out.push({ method: m.toUpperCase(), template: (basePath || "") + p });
  return out;
}

function score(t, bundle, tapLog, spec) {
  const ops = ((bundle.facts && bundle.facts.api && bundle.facts.api.operations) || []).filter((o) => o.firstParty && !o.codeOnly);
  // API calls: not static files, not document navigations (server-rendered pages).
  const api = tapLog.filter((e) => !STATIC.test(e.path) && e.status && e.status < 500 && !(e.dest === "document" || e.dest === "iframe" || /^text\/html/.test(e.accept || "")));
  const distinct = Array.from(new Map(api.map((e) => [e.method + " " + e.path, e])).values());
  const m = { tapped: distinct.length, decoded: ops.length };
  const covered = distinct.filter((e) => ops.some((o) => covers(o, e.method, e.path)));
  m.tapCoverage = distinct.length ? covered.length / distinct.length : null;
  const useful = ops.filter((o) => api.some((e) => covers(o, e.method, e.path)));
  m.templatePrecision = ops.length ? useful.length / ops.length : null;
  const captured = new Set(((bundle.passes || [])[0] ? bundle.passes[0].evidence.requests : []).map((r) => { try { return (r.method || "GET") + " " + new URL(r.url).pathname; } catch (e) { return null; } }));
  // Capture completeness: tapped calls the scanner saw (redacted URLs keep the
  // path shape, so ID-bearing paths are compared by template coverage too).
  m.captureCompleteness = distinct.length ? distinct.filter((e) => captured.has(e.method + " " + e.path) || ops.some((o) => covers(o, e.method, e.path))).length / distinct.length : null;
  if (spec && spec.templates.length) {
    const truth = spec.templates.map((x) => norm(x.method, x.template));
    const exercised = spec.templates.filter((x) => api.some((e) => covers(x, e.method, e.path))).map((x) => norm(x.method, x.template));
    const pred = ops.map((o) => norm(o.method, o.template));
    m.endpoints = S.scoreEndpoints(pred, truth, exercised);
    m.endpoints.exercised = exercised.length;
  }
  if (t.graphql) {
    const tapped = Array.from(new Set(api.map((e) => e.graphql).filter(Boolean)));
    const decoded = new Set((((bundle.facts || {}).protocols || {}).graphql || { operations: [] }).operations.map((o) => o.name));
    m.graphql = { tapped: tapped.length, recall: tapped.length ? tapped.filter((n) => decoded.has(n)).length / tapped.length : null };
  }
  return m;
}

async function main() {
  const avail = e2eAvailable();
  if (!avail.ok) { console.error("docker bench: cannot run: " + avail.reason); process.exit(2); }
  const only = arg("--only", null);
  const out = arg("--out", path.join(__dirname, "..", "out", "docker-bench.json"));
  const results = [];
  let failed = false;
  for (const t of TARGETS.filter((x) => !only || x.id === only)) {
    if (!(await waitReady(t, t.optional ? 5000 : 180000))) { results.push({ target: t.id, status: "unavailable" }); console.log("docker bench " + t.id + ": unavailable"); if (!t.optional) failed = true; continue; }
    let spec = null;
    // The spec document is itself an endpoint the page calls.
    if (t.spec) { const r = await get(t.base + t.spec.url, 10000); try { spec = { url: t.spec.url, templates: specTemplates(JSON.parse(r.body), t.spec.basePath).concat([{ method: "GET", template: t.spec.url }]) }; } catch (e) { spec = null; } }
    const tap = createTap(t.base);
    const port = await tap.start();
    const t0 = Date.now();
    try {
      const env = { RS_SMOKE_RECORD: "1", RS_RECORD_TEST_PLAN: "stop@" + t.recordMs, RS_HOST_RULES: "MAP *.test 127.0.0.1" };
      if (t.driver) env.RS_TEST_DRIVER_JS = path.join(__dirname, "drivers", t.driver);
      const res = await runScan({ url: "http://" + t.id + ".dockerbench.test:" + port + t.start, timeoutMs: t.recordMs + 180000, env });
      if (res.code !== 0 || !res.bundle) { failed = true; results.push({ target: t.id, status: "scan failed", exit: res.code, tail: (res.stderr || "").slice(-600) }); console.log("docker bench " + t.id + ": scan failed"); continue; }
      const metrics = score(t, res.bundle, tap.log, spec);
      results.push({ target: t.id, image: t.image || null, status: "ok", seconds: Math.round((Date.now() - t0) / 1000), metrics });
      console.log("docker bench " + t.id + ": " + JSON.stringify(metrics));
    } finally { await tap.stop(); }
  }
  let fails = [];
  if (process.argv.includes("--ratchet")) {
    const th = JSON.parse(fs.readFileSync(path.join(__dirname, "thresholds.json"), "utf-8"));
    for (const r of results.filter((x) => x.status === "ok")) for (const [k, min] of Object.entries(th[r.target] || {})) { const v = k.split(".").reduce((x, p) => (x == null ? x : x[p]), r.metrics); if (v != null && v < min) fails.push(r.target + " " + k + " = " + v + " < " + min); }
    if (fails.length) { failed = true; console.log("docker bench ratchet: " + fails.join("; ")); }
  }
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify({ schema: "rs.docker-bench/1", ranAt: new Date().toISOString(), results, ratchetFailures: fails }, null, 2));
  console.log("docker bench: " + results.length + " target(s); results in " + out);
  process.exit(failed ? 1 : 0);
}

if (require.main === module) main().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
module.exports = { score, covers, specTemplates };
