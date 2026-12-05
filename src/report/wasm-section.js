"use strict";

// Report block: WebAssembly modules the page loaded (facts.wasm, built by
// src/analyzers/wasm.js from the body worker's parse). Value-free: module
// structure, interface names, sizes, toolchain fingerprints with evidence.

const list = (a, n) => { const x = (a || []).slice(0, n); return x.join(", ") + ((a || []).length > n ? ", +" + ((a || []).length - n) : ""); };
const kb = (n) => (n >= 1024 * 1024 ? (n / 1024 / 1024).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");

function render(push, w) {
  if (!w || !(w.modules || []).length) return;
  push("");
  push("  WEBASSEMBLY MODULES: " + w.modules.length + " (" + kb(w.totals.bytes) + ")" + (w.totals.toolchains.length ? "  toolchains: " + list(w.totals.toolchains, 6) : "") + (w.totals.libraries.length ? "  embedded libraries: " + list(w.totals.libraries, 8) : ""));
  for (const m of w.modules.slice(0, 15)) {
    const c = m.counts || {};
    push("    * " + (m.url || m.key) + "  " + kb(m.size) + (m.truncated ? " (truncated: parsed as far as captured)" : "") + "  " + (m.kind === "component" ? "component" : "module v" + m.version) + (m.sha256 ? "  sha256:" + m.sha256.slice(0, 16) : ""));
    if (m.kind !== "component") push("        " + [c.functions != null ? c.functions + " function(s)" : null, c.imports != null ? c.imports + " import(s)" : null, c.exports != null ? c.exports + " export(s)" : null, c.dataSegments != null ? c.dataSegments + " data segment(s) (" + kb(m.dataBytes) + ", not read)" : null, m.memory ? "memory " + m.memory.pages + (m.memory.maxPages != null ? "-" + m.memory.maxPages : "+") + " page(s)" + (m.memory.shared ? " shared (threads)" : "") + (m.memory.mem64 ? " memory64" : "") + (m.memory.imported ? " imported" : "") : null, m.start ? "start function" : null].filter(Boolean).join(", "));
    if (m.toolchains.length || m.languages.length) push("        built with: " + list(m.toolchains, 4) + (m.languages.length ? (m.toolchains.length ? "; " : "") + "language " + list(m.languages, 4) : "") + "  (" + list(m.evidence, 2) + ")");
    if (m.producers && (m.producers["processed-by"] || []).length) push("        producers: " + list(m.producers["processed-by"].map((p) => p.name + (p.version && p.version !== "[value]" ? " " + p.version : "")), 5));
    if (m.libraries.length) push("        embedded libraries (export / import name prefixes): " + list(m.libraries.map((l) => l.name + " (" + l.names + " names)"), 6));
    if (m.importModules.length) push("        JS -> WASM imports: " + list(m.importModules.map((x) => x.module + " x" + x.count), 6));
    const fx = m.exports.filter((e) => e.kind === "func").map((e) => e.name);
    if (fx.length) push("        exported functions: " + list(fx, 12));
    if (m.features.length) push("        target features: " + list(m.features, 10));
    if (m.sourceMap || m.dwarf) push("        debug info shipped: " + [m.sourceMap ? "sourceMappingURL" : null, m.dwarf ? "DWARF sections" : null].filter(Boolean).join(", "));
  }
}

module.exports = { render };
