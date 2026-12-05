"use strict";

// v3 extension: WebAssembly module analysis - section parse, JS <-> WASM
// interface, toolchain / language / library fingerprints, value-free.
// Modules are hand-assembled.

const test = require("node:test");
const assert = require("node:assert");
const W = require("../../src/analyzers/wasm-parse");
const wasmAnalyzer = require("../../src/analyzers/wasm");
const { buildCycloneDx } = require("../../src/exports/cyclonedx");
const { render } = require("../../src/report/wasm-section");

const { uleb, vec, section, HEADER, func, exp, rustModule } = require("../lib/wasm-build");

test("parse: sections, imports / exports, memory, producers, features; data never read", () => {
  const buf = rustModule();
  const m = W.parse(buf);
  assert.ok(m.ok && m.kind === "module" && m.version === 1 && !m.truncated);
  assert.deepStrictEqual(m.counts, { types: 1, imports: 3, functions: 3, exports: 4, functionBodies: 3, dataSegments: 1, namedFunctions: 3 });
  assert.deepStrictEqual(m.memory, { imported: true, pages: 17, maxPages: 256, shared: undefined, mem64: undefined });
  assert.deepStrictEqual(m.exports.map((e) => e.name + ":" + e.kind), ["__wbindgen_malloc:func", "sqlite3_open:func", "sqlite3_exec:func", "memory:memory"]);
  assert.deepStrictEqual(m.customSections, ["name", "producers", "target_features"]);
  assert.deepStrictEqual(m.features, ["simd128", "bulk-memory"]);
  assert.ok(m.toolchains.includes("wasm-bindgen"));
  assert.deepStrictEqual(m.languages, ["Rust"]);
  assert.deepStrictEqual(m.libraries, [{ name: "SQLite", names: 2 }]);
  assert.deepStrictEqual(m.producers["processed-by"].map((p) => p.name + " " + p.version), ["rustc 1.80.0 (abc 2024-07-21)", "wasm-bindgen 0.2.93"]);
  assert.ok(!JSON.stringify(m).includes("dz9-embedded"), "data segment content is never read");
  // Truncated body: parsed as far as it goes.
  const t = W.parse(buf.subarray(0, 60));
  assert.ok(t.ok && t.truncated && t.counts.imports === 3, JSON.stringify(t.counts));
  assert.strictEqual(W.parse(Buffer.from("not wasm at all")).ok, false);
});

test("fingerprints: Go, Emscripten + WASI, AssemblyScript, component model", () => {
  const mod = (imports, exports) => W.parse(Buffer.concat([HEADER, section(1, vec([Buffer.from([0x60, 0x00, 0x00])])), section(2, vec(imports)), section(7, vec(exports || []))]));
  const go = mod([func("go", "runtime.wasmExit"), func("go", "syscall/js.valueGet")], [exp("run", 0, 0), exp("resume", 0, 0)]);
  assert.deepStrictEqual([go.toolchains, go.languages], [["Go (gc, syscall/js)"], ["Go"]]);
  const em = mod([func("env", "emscripten_memcpy_big"), func("env", "__syscall_openat"), func("wasi_snapshot_preview1", "fd_write")]);
  assert.deepStrictEqual(em.toolchains, ["Emscripten", "WASI"]);
  const as = mod([func("env", "abort")], [exp("__new", 0, 0), exp("__pin", 0, 0), exp("__rtti_base", 3, 0)]);
  assert.deepStrictEqual([as.toolchains, as.languages], [["AssemblyScript"], ["AssemblyScript"]]);
  const comp = W.parse(Buffer.concat([Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]), section(1, Buffer.from([0x00]))]));
  assert.strictEqual(comp.kind, "component");
  // Names that are not publishable identifiers are reduced.
  const odd = mod([func("env", "x@example.com")]);
  assert.ok(/^\[ident:len=/.test(odd.imports[0].name));
});

test("analyzer + SBOM + report: modules by hash, Technology claims, file component", () => {
  const w = W.parse(rustModule());
  const req = (id) => ({ requestId: id, url: "https://app.test/pkg/app_bg.wasm", method: "GET", status: 200, mimeType: "application/wasm", resourceType: "fetch", bodySha256: "ab".repeat(32), wasm: w });
  const bundle = { scan: { target: "https://app.test/" }, passes: [{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, requests: [req("1"), req("2")] } }] };
  const f = wasmAnalyzer.run({ bundle, facts: {} }).facts.wasm;
  assert.strictEqual(f.modules.length, 1);
  assert.strictEqual(f.modules[0].loads, 2);
  assert.strictEqual(f.modules[0].url, "https://app.test/pkg/app_bg.wasm");
  assert.ok(f.graph.nodes.some((n) => n.type === "Technology" && n.key === "wasm-bindgen" && n.claims[0].direct));
  assert.ok(f.graph.nodes.some((n) => n.key === "Rust (WebAssembly)" && n.claims[0].signal === "wasm-producers-section"));
  const bom = buildCycloneDx({ scan: { target: "https://app.test/" }, facts: { wasm: f }, graph: { nodes: [] } });
  const c = bom.components.find((x) => x["bom-ref"] === "wasm:" + "ab".repeat(32));
  assert.ok(c && c.type === "file" && c.hashes[0].content === "ab".repeat(32) && c.properties.some((p) => p.name === "rs:embedded-library" && p.value === "SQLite"));
  const lines = []; render((l) => lines.push(l), f);
  const text = lines.join("\n");
  assert.match(text, /WEBASSEMBLY MODULES: 1/);
  assert.match(text, /built with: wasm-bindgen; language Rust/);
  assert.match(text, /embedded libraries .*SQLite \(2 names\)/);
  assert.match(text, /target features: simd128, bulk-memory/);
  assert.ok(!text.includes("dz9"));
});
