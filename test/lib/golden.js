"use strict";

// Golden-file helpers. Reports are normalized (timestamps, ports, durations,
// temp paths) before comparison. Set RS_UPDATE=1 to (re)write golden files;
// every golden update must be reviewed in the diff of the commit that makes it.

const fs = require("fs");
const path = require("path");

const GOLDEN_DIR = path.resolve(__dirname, "..", "golden");

function normalizeReport(text) {
  return String(text)
    .replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z/g, "<TS>")
    .replace(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC/g, "<TS>")
    .replace(/(you confirmed you may test \S+ \()\d{4}-\d{2}-\d{2}\)/g, "$1<DATE>)")
    .replace(/(\.test):\d{2,5}\b/g, "$1:<PORT>")
    .replace(/127\.0\.0\.1:\d{2,5}\b/g, "127.0.0.1:<PORT>")
    .replace(/(Duration:\s+)\d+(?:\.\d+)?s/g, "$1<DUR>")
    .replace(/waitedMs=\d+/g, "waitedMs=<MS>")
    .replace(/((?:DOMContentLoaded|load|networkAlmostIdle|networkIdle|firstContentfulPaint|firstMeaningfulPaint)=)\d+/g, "$1<MS>")
    .replace(/(Screenshots \(320 px wide JPEG[^:]*: ).*/g, "$1<SHOTS>")
    .replace(/netLog:(\s+)ok \(requests=\d+, hosts=\d+\)/g, "netLog:$1ok (requests=<N>, hosts=<N>)")
    .replace(/(Chromium net log \([^)]*\): )\d+ URL request\(s\), \d+ host\(s\), \d+ HTTP\/2 and \d+ QUIC/g, "$1<N> URL request(s), <N> host(s), <N> HTTP/2 and <N> QUIC")
    .replace(/\(\+\d+ ms\)/g, "(+<MS> ms)")
    // Engine versions change with every Electron update; goldens pin behaviour.
    .replace(/Chrome\/\d+\.\d+\.\d+\.\d+/g, "Chrome/<VER>")
    .replace(/(Capture engine: Electron )\S+ \/ Chromium \S+;/g, "$1<VER> / Chromium <VER>;")
    .replace(/\/tmp\/[A-Za-z0-9._\/-]+/g, "<TMP>");
}

function goldenPath(name) { return path.join(GOLDEN_DIR, name); }

// Returns { ok, expected, actual, updated }.
function compareGolden(name, actual) {
  const p = goldenPath(name);
  const norm = normalizeReport(actual);
  // In CI a missing golden is a failure (a deleted golden or a new artifact
  // whose golden was never committed must not pass). Locally it is written.
  if (!fs.existsSync(p) && process.env.CI && process.env.RS_UPDATE !== "1") {
    return { ok: false, updated: false, expected: "(missing golden " + name + "; run RS_UPDATE=1 locally and commit it)", actual: norm };
  }
  if (process.env.RS_UPDATE === "1" || !fs.existsSync(p)) {
    fs.mkdirSync(GOLDEN_DIR, { recursive: true });
    fs.writeFileSync(p, norm);
    return { ok: true, updated: true, expected: norm, actual: norm };
  }
  const expected = fs.readFileSync(p, "utf-8");
  return { ok: expected === norm, updated: false, expected, actual: norm };
}

// First differing line, for readable assertion messages.
function firstDiff(a, b) {
  const al = a.split("\n"), bl = b.split("\n");
  for (let i = 0; i < Math.max(al.length, bl.length); i++) {
    if (al[i] !== bl[i]) return "line " + (i + 1) + "\n  expected: " + JSON.stringify(al[i]) + "\n  actual:   " + JSON.stringify(bl[i]);
  }
  return "(no difference)";
}

module.exports = { normalizeReport, compareGolden, firstDiff, goldenPath };
