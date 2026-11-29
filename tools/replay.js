#!/usr/bin/env node
"use strict";

// Offline replay: rebuild the bundle and the text report of a finished scan
// from its journals alone - without touching the site again.
//
//   node tools/replay.js <scanDir> [--out report.txt] [--bundle bundle.json]
//
// Re-runs every collector (pure reducers over the redacted journal events)
// and every analyzer, then renders the report. A replay of an unmodified scan
// directory must produce the same report as the live scan.

const fs = require("fs");
const path = require("path");
const { readJournal } = require("../src/store/journal");
const { reduceEvents } = require("../src/collectors");
const { passEvidence, reduceScanEvents } = require("../src/model/evidence");
const { finishBundle, renderReport } = require("../src/model/pipeline");
const { renderBundleJson } = require("../src/report/json");

function findJournal(dir, base) {
  for (const n of [base + ".gz", base]) { const p = path.join(dir, n); if (fs.existsSync(p)) return p; }
  return null;
}

function replay(scanDir) {
  const scanFile = findJournal(scanDir, "scan.ndjson");
  if (!scanFile) throw new Error("no scan journal in " + scanDir);
  const scan = reduceScanEvents(readJournal(scanFile));
  const passes = scan.passes.map((p) => {
    const file = findJournal(path.join(scanDir, "passes", p.label), "events.ndjson");
    if (!file) throw new Error("missing journal for pass " + p.label);
    const out = reduceEvents(readJournal(file), { headerValueAllowlist: new Set(["content-type", "sourcemap", "x-sourcemap"]) });
    return passEvidence(p.label, out, p.journal);
  });
  let guard = { hits: 0, byPattern: {} };
  try { guard = JSON.parse(fs.readFileSync(path.join(scanDir, "bundle.json"), "utf-8")).guard || guard; } catch (e) {}
  const bundle = finishBundle(scan, passes, { guard });
  let diff = null;
  try { diff = JSON.parse(fs.readFileSync(path.join(scanDir, "diff.json"), "utf-8")); } catch (e) {}
  return { bundle, report: renderReport(bundle, { diff }) };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const dir = args[0];
  if (!dir) { console.error("usage: node tools/replay.js <scanDir> [--out report.txt] [--bundle bundle.json]"); process.exit(2); }
  const r = replay(dir);
  const outAt = args.indexOf("--out"), bAt = args.indexOf("--bundle");
  if (bAt !== -1) fs.writeFileSync(args[bAt + 1], renderBundleJson(r.bundle));
  if (outAt !== -1) fs.writeFileSync(args[outAt + 1], r.report); else process.stdout.write(r.report);
}

module.exports = { replay };
