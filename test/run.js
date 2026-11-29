"use strict";

// Zero-dependency test runner (node:test).
//
//   node test/run.js          unit + e2e (e2e is skipped when Electron or a
//                             display/xvfb is unavailable, unless
//                             RS_REQUIRE_E2E=1, which turns a skip into a failure)
//   node test/run.js unit     pure-logic tests only
//   node test/run.js e2e      end-to-end tests only (real Electron)
//
// Unit files run together in one `node --test` invocation. E2E files run one
// at a time: each launches Electron (and possibly xvfb), and running them
// concurrently would only fight over CPU and display numbers.

const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const TEST_DIR = __dirname;

function listTests(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...listTests(p));
    else if (e.name.endsWith(".test.js")) out.push(p);
  }
  return out.sort();
}

// Unit runs load test/lib/no-electron.js first: any require("electron")
// throws. RS_COVERAGE=1 adds Node's built-in coverage with the thresholds in
// test/coverage.json (Node >= 22.8).
function run(files, opts) {
  if (!files.length) return 0;
  const o = opts || {};
  const args = [];
  if (o.unit) args.push("--require", path.join(TEST_DIR, "lib", "no-electron.js"));
  if (o.unit && process.env.RS_COVERAGE === "1") {
    const cov = JSON.parse(fs.readFileSync(path.join(TEST_DIR, "coverage.json"), "utf-8"));
    args.push("--experimental-test-coverage");
    for (const g of cov.include) args.push("--test-coverage-include=" + g);
    for (const g of cov.exclude || []) args.push("--test-coverage-exclude=" + g);
    args.push("--test-coverage-lines=" + cov.lines, "--test-coverage-branches=" + cov.branches, "--test-coverage-functions=" + cov.functions);
  }
  const r = spawnSync(process.execPath, args.concat(["--test"], files), { stdio: "inherit" });
  return r.status == null ? 1 : r.status;
}

const which = process.argv[2] || "all";
const unit = [path.join(TEST_DIR, "logic.test.js")].concat(listTests(path.join(TEST_DIR, "unit")));
const e2e = listTests(path.join(TEST_DIR, "e2e"));

let status = 0;
if (which === "all" || which === "unit") status = run(unit, { unit: true }) || status;
if (which === "all" || which === "e2e") for (const f of e2e) status = run([f]) || status;
process.exit(status);
