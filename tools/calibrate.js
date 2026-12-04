#!/usr/bin/env node
"use strict";

// Calibration (v3 M11): pools the judged claim families of one or more
// Decoder Bench result files (test/bench/run.js) into
// vendor/calibration/decoder-bench-v1.json and updates its sha256 in
// vendor/VENDOR.json. A family may be labelled CONFIRMED only when its
// pooled precision has a Wilson-95% lower bound >= 0.95 over >= 73 judged
// claims; every other family is capped at INFERRED by the graph fusion.
//
//   node tools/calibrate.js test/bench/out/results.json [more.json ...] [--dry-run]

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { pool } = require("../test/bench/judge");

const ROOT = path.join(__dirname, "..");
const CAL = path.join(ROOT, "vendor", "calibration", "decoder-bench-v1.json");
const MANIFEST = path.join(ROOT, "vendor", "VENDOR.json");
// Families the graph gates; listed even when not benchmarked yet.
const KNOWN = ["template-merge", "auth-enforcement", "schema-field", "pagination", "api-style", "code-endpoint", "entity", "relation", "service", "technology", "protocol"];

function main() {
  const files = process.argv.slice(2).filter((a) => !a.startsWith("--"));
  const dry = process.argv.includes("--dry-run");
  if (!files.length) { console.error("usage: node tools/calibrate.js <results.json> [...] [--dry-run]"); process.exit(2); }
  const results = [];
  for (const f of files) { const d = JSON.parse(fs.readFileSync(f, "utf-8")); for (const r of d.results || []) if (!r.error) results.push(r); }
  const pooled = pool(results);
  // Expected calibration error of the fused beliefs, per family (reported;
  // the fusion is deliberately conservative, so under-confidence shows here).
  const S = require("../test/bench/score");
  const items = {};
  for (const r of results) for (const c of r.calItems || []) (items[c.family] || (items[c.family] = [])).push(c);
  const families = {};
  for (const name of Array.from(new Set(KNOWN.concat(Object.keys(pooled))))) {
    const x = pooled[name];
    families[name] = x ? { tp: x.tp, fp: x.fp, benches: x.benches.sort(), wilsonLower: x.wilsonLower, allowConfirmed: x.allowConfirmed, note: x.note } : { tp: 0, fp: 0, benches: [], allowConfirmed: false, note: "not yet benchmarked" };
    const it = items[name];
    if (it && it.length) families[name].calibration = { n: it.length, ece: Math.round(S.expectedCalibrationError(it) * 1000) / 1000, meanBelief: Math.round(it.reduce((a, c) => a + c.p, 0) / it.length * 1000) / 1000, accuracy: Math.round(it.filter((c) => c.correct).length / it.length * 1000) / 1000 };
  }
  const prev = JSON.parse(fs.readFileSync(CAL, "utf-8"));
  // Keep per-family policy (corroboration) across regenerations.
  for (const [name, f] of Object.entries(families)) {
    const old = prev.families && prev.families[name];
    if (old && old.corroboration) { f.corroboration = old.corroboration; if (!f.allowConfirmed) f.note += "; CONFIRMED only by corroboration (" + old.corroboration + " independent signal classes, one direct)"; }
  }
  const doc = Object.assign({}, prev, { generated: new Date().toISOString().slice(0, 10), families });
  const text = JSON.stringify(doc, null, 2) + "\n";
  for (const [k, v] of Object.entries(families)) console.log(k.padEnd(18) + " tp=" + v.tp + " fp=" + v.fp + (v.wilsonLower != null ? " wilsonLB=" + v.wilsonLower : "") + " -> " + (v.allowConfirmed ? "CONFIRMED allowed" : "capped at INFERRED") + " (" + v.note + ")");
  if (dry) return;
  fs.writeFileSync(CAL, text);
  const m = JSON.parse(fs.readFileSync(MANIFEST, "utf-8"));
  const key = Object.keys(m).find((k) => m[k].file === "vendor/calibration/decoder-bench-v1.json");
  m[key].sha256 = crypto.createHash("sha256").update(text).digest("hex");
  m[key].fetched = doc.generated;
  fs.writeFileSync(MANIFEST, JSON.stringify(m, null, 2) + "\n");
  console.log("calibrate: wrote " + path.relative(ROOT, CAL) + " and updated its sha256 in vendor/VENDOR.json");
}

main();
