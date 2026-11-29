"use strict";

// Every module that is meant to be pure must load without Electron. Unit
// runs go through test/lib/no-electron.js, so a require("electron") anywhere
// in the import graph of these modules throws here.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");

const SRC = path.resolve(__dirname, "..", "..", "src");
const PURE_DIRS = ["analyzers", "model", "redact", "report", "shared", "store", "collectors", "workers", "sessions"];
const PURE_ENGINE = ["robots.js", "metadata-parse.js", "settle.js", "profiles.js", "content-overlap.js", "toolfetch.js", "crawl.js", "metadata.js", "lazychunks.js", "sourcemaps.js", "chargeguard.js"];
// Modules that legitimately need Electron at load time (app shell, capture).
const ELECTRON_BOUND = new Set([]);

function walk(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p)); else if (e.name.endsWith(".js")) out.push(p);
  }
  return out;
}

test("pure modules load without Electron", () => {
  const files = PURE_DIRS.flatMap((d) => walk(path.join(SRC, d))).concat(PURE_ENGINE.map((f) => path.join(SRC, "engine", f)));
  const failures = [];
  let loaded = 0;
  for (const f of files) {
    const rel = path.relative(SRC, f).split(path.sep).join("/");
    if (ELECTRON_BOUND.has(rel)) continue;
    if (/workers\/body-worker\.js$/.test(rel)) continue; // worker entry point (runs a thread loop)
    try { require(f); loaded++; } catch (e) { failures.push(rel + ": " + String(e.message).split("\n")[0]); }
  }
  assert.deepStrictEqual(failures, [], failures.join("\n"));
  assert.ok(loaded > 60, "loaded " + loaded + " modules");
});

test("the no-electron guard is active in unit runs", () => {
  assert.throws(() => require("electron"), /unit tests must not load electron/);
});
