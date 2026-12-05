"use strict";

// D11 lint rule: application code never imports test code. The test-only
// click driver (test/bench/docker/drivers) and every other test helper stay
// confined to test/; the app may only read a driver script as text in test
// mode (RS_TEST_DRIVER_JS).

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");

const SRC = path.join(__dirname, "..", "..", "src");
const TEST = path.join(__dirname, "..");
function files(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...files(p)); else if (/\.(js|cjs|mjs|html)$/.test(e.name)) out.push(p);
  }
  return out;
}

test("src/ never requires or imports anything under test/", () => {
  const bad = [];
  const re = /(?:require\s*\(\s*|import\s+(?:[^'"]*from\s*)?|import\s*\(\s*)["'`]([^"'`]+)["'`]/g;
  for (const f of files(SRC)) {
    const text = fs.readFileSync(f, "utf-8");
    let m;
    while ((m = re.exec(text))) {
      const spec = m[1];
      if (!/^\.{1,2}\//.test(spec)) continue;
      const abs = path.resolve(path.dirname(f), spec);
      // vendor/ and package.json outside src/ are part of the app; test/ is not.
      if (abs === TEST || abs.startsWith(TEST + path.sep)) bad.push(path.relative(SRC, f) + " -> " + spec);
    }
  }
  assert.deepStrictEqual(bad, []);
});
