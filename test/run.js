"use strict";

// Zero-dependency test runner (node:test).
//
//   node test/run.js          unit + e2e (e2e is skipped automatically when
//                             Electron or a display/xvfb is unavailable)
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

function run(files) {
  if (!files.length) return 0;
  const r = spawnSync(process.execPath, ["--test"].concat(files), { stdio: "inherit" });
  return r.status == null ? 1 : r.status;
}

const which = process.argv[2] || "all";
const unit = [path.join(TEST_DIR, "logic.test.js")].concat(listTests(path.join(TEST_DIR, "unit")));
const e2e = listTests(path.join(TEST_DIR, "e2e"));

let status = 0;
if (which === "all" || which === "unit") status = run(unit) || status;
if (which === "all" || which === "e2e") for (const f of e2e) status = run([f]) || status;
process.exit(status);
