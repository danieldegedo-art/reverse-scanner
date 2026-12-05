"use strict";

// WebAssembly bench site (v3 extension): the page fetches and compiles a
// wasm-bindgen / Rust module (test/lib/wasm-build.js) served as
// application/wasm. The module's data segment holds a planted value that
// must never reach the bundle, the report or an export.

const { html, send } = require("../server");
const { rustModule, DATA_SECRET } = require("../../lib/wasm-build");

const MOD = rustModule();
const TRUTH = {
  host: "wasm.bench.test", path: "/pkg/app_bg.wasm",
  toolchains: ["wasm-bindgen"], languages: ["Rust"], libraries: ["SQLite"], features: ["simd128", "bulk-memory"],
  counts: { imports: 3, exports: 4, functions: 3 },
};

const page = `<!doctype html><html><head><title>WASM bench</title></head><body><h1>WASM bench</h1>
<script>
(async () => {
  const buf = await (await fetch("/pkg/app_bg.wasm")).arrayBuffer();
  try { await WebAssembly.compile(buf); document.title = "WASM compiled"; } catch (e) { document.title = "WASM compile failed"; }
})();
</script></body></html>`;

module.exports = {
  hosts: [TRUTH.host], TRUTH, DATA_SECRET,
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") return html(res, page);
    if (p === TRUTH.path) return send(res, 200, "application/wasm", MOD, { "cache-control": "public, max-age=600" });
    return send(res, 404, "text/plain", "nf");
  },
};
