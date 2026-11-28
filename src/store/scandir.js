"use strict";

// Per-scan directory layout under <userData>/reverse-scanner/:
//
//   store/blobs/ab/<sha256>.gz          shared, scrubbed code bodies
//   scans/<stamp>_<host>_<rnd>/
//     bundle.json                       versioned evidence + findings bundle
//     report.txt                        the text report
//     scan.ndjson.gz                    scan-level journal (source maps, ...)
//     passes/<pass>/events.ndjson.gz    per-pass journal

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { guardValue } = require("../redact/guard");

function createScanDir(root, host, startedAt) {
  const stamp = (startedAt || new Date()).toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const id = stamp + "_" + String(host || "target").replace(/[^a-z0-9.-]/gi, "_") + "_" + crypto.randomBytes(3).toString("hex");
  const dir = path.join(root, "scans", id);
  fs.mkdirSync(path.join(dir, "passes"), { recursive: true });
  return {
    id,
    dir,
    storeRoot: path.join(root, "store"),
    passDir(label) { const d = path.join(dir, "passes", label); fs.mkdirSync(d, { recursive: true }); return d; },
    // Every file written here passes through the leak guard.
    writeText(name, text) { const p = path.join(dir, name); fs.writeFileSync(p, guardValue(text), "utf-8"); return p; },
    writeJson(name, obj) { return this.writeText(name, JSON.stringify(obj, null, 1)); },
  };
}

module.exports = { createScanDir };
