"use strict";

// v3 extension end-to-end: a WebAssembly module the page loads is captured,
// parsed in the body worker and reported (toolchain, languages, embedded
// libraries, interface), listed in the CycloneDX BOM with its hash, and its
// data segment never leaves the worker.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable } = require("./harness");
const site = require("../fixtures/sites/wasm");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("WASM: module captured, fingerprinted, in the report and the BOM; data never read", { skip, timeout: 200000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url(site.TRUTH.host, "/"), timeoutMs: 180000 });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const w = res.bundle.facts.wasm;
    assert.ok(w && w.modules.length === 1, "facts.wasm: " + JSON.stringify(w && w.modules.map((m) => m.url)));
    const m = w.modules[0];
    const T = site.TRUTH;
    assert.ok(m.url.endsWith(T.host + ":" + server.ports.http + T.path) || m.url.endsWith(T.path), m.url);
    assert.ok(/^[0-9a-f]{64}$/.test(m.sha256 || ""), "unkeyed code hash: " + m.sha256);
    for (const t of T.toolchains) assert.ok(m.toolchains.includes(t), t + " in " + m.toolchains);
    assert.deepStrictEqual(m.languages, T.languages);
    assert.deepStrictEqual(m.libraries.map((l) => l.name), T.libraries);
    assert.deepStrictEqual(m.features, T.features);
    for (const [k, n] of Object.entries(T.counts)) assert.strictEqual(m.counts[k], n, k);
    assert.match(res.report, /WEBASSEMBLY MODULES: 1/);
    assert.match(res.report, /built with: wasm-bindgen/);
    const bom = JSON.parse(fs.readFileSync(path.join(res.scanDir, "bom.cdx.json"), "utf-8"));
    assert.ok(bom.components.some((c) => c.type === "file" && c.hashes && c.hashes[0].content === m.sha256), "wasm module in the BOM");
    assert.ok((res.bundle.graph.nodes || []).some((n) => n.type === "Technology" && n.key === "wasm-bindgen" && n.label === "CONFIRMED"), "wasm-bindgen CONFIRMED in the graph");
    const all = [JSON.stringify(res.bundle), res.report].concat(fs.readdirSync(res.scanDir).filter((f) => /\.(json|md|html|txt|proto|graphql)$/.test(f)).map((f) => fs.readFileSync(path.join(res.scanDir, f), "utf-8")));
    assert.ok(!all.some((t) => t.includes(site.DATA_SECRET)), "the data segment never leaves the worker");
  } finally { await server.stop(); }
});
