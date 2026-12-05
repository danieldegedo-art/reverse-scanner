"use strict";

// WebAssembly modules the page loaded (v3 extension). Aggregates the
// per-body parse (src/analyzers/wasm-parse.js, run in the body worker) by
// module hash: where it came from (templated URL), size, structure, the
// JS <-> WASM interface (import modules / names, exports), memory, and the
// toolchain, languages and libraries it was built with - each with the
// evidence that matched. Graph: Technology nodes (layer "wasm"); a toolchain
// matched by import / export names or a producers section is a direct
// observation of the binary.
// Value-free: names that pass publish.mayPublishIdentifier, sizes, counts,
// code hashes (unkeyed: modules are public code, like scripts). Pure.

const { isLeakPass } = require("../model/evidence");
const { templatePath } = require("../model/ids");

function run(view) {
  const bundle = view.bundle;
  const mods = new Map();
  for (const p of bundle.passes || []) {
    if (isLeakPass(p, bundle)) continue;
    for (const r of p.evidence.requests || []) {
      const w = r.wasm;
      if (!w || !w.ok) continue;
      let u = null; try { u = new URL(r.url); } catch (e) {}
      const key = r.bodySha256 || (u ? u.host + templatePath(u.pathname) : r.requestId);
      let m = mods.get(key);
      if (!m) {
        m = { key, sha256: r.bodySha256 || null, url: u ? u.protocol + "//" + u.host + templatePath(u.pathname) : null, size: w.size, truncated: !!(w.truncated || w.bodyTruncated), kind: w.kind, version: w.version,
          counts: w.counts || {}, memory: w.memory || null, start: !!w.start, sections: (w.sections || []).map((s) => s.name || s.id).slice(0, 30), customSections: (w.customSections || []).slice(0, 20),
          codeBytes: w.codeBytes || 0, dataBytes: w.dataBytes || 0, features: w.features || [], producers: w.producers || null, sourceMap: !!w.sourceMap, dwarf: !!w.dwarf,
          importModules: w.importModules || [], imports: (w.imports || []).slice(0, 200), exports: (w.exports || []).slice(0, 200),
          toolchains: w.toolchains || [], languages: w.languages || [], libraries: w.libraries || [], evidence: w.fingerprintEvidence || [],
          loads: 0, passes: new Set(), refs: [] };
        if (mods.size >= 50) continue;
        mods.set(key, m);
      }
      m.loads++; m.passes.add(p.label);
      if (m.refs.length < 4) m.refs.push({ t: "req", pass: p.label, id: r.requestId });
    }
  }
  if (!mods.size) return { findings: [], facts: { wasm: null } };
  const modules = Array.from(mods.values()).map((m) => Object.assign(m, { passes: Array.from(m.passes).sort() })).sort((a, b) => b.size - a.size);
  const graph = { nodes: [], edges: [], attrs: [] };
  for (const m of modules) {
    for (const t of m.toolchains) graph.nodes.push({ type: "Technology", key: t, attrs: { layer: "wasm" }, claims: [{ signal: "wasm-module-interface", w: 8, direct: true, ev: m.refs.slice(0, 2) }] });
    for (const l of m.languages) graph.nodes.push({ type: "Technology", key: l + " (WebAssembly)", attrs: { layer: "wasm" }, claims: [{ signal: m.producers && (m.producers.language || []).some((x) => x.name === l) ? "wasm-producers-section" : "wasm-names", w: m.producers ? 8 : 3, direct: !!m.producers, ev: m.refs.slice(0, 2) }] });
    for (const lib of m.libraries) graph.nodes.push({ type: "Technology", key: lib.name, attrs: { layer: "wasm-library" }, claims: [{ signal: "wasm-export-prefix", w: lib.names >= 5 ? 8 : 3, direct: lib.names >= 5, ev: m.refs.slice(0, 2) }] });
  }
  const totals = { modules: modules.length, bytes: modules.reduce((n, m) => n + (m.size || 0), 0), toolchains: Array.from(new Set(modules.flatMap((m) => m.toolchains))), languages: Array.from(new Set(modules.flatMap((m) => m.languages))), libraries: Array.from(new Set(modules.flatMap((m) => m.libraries.map((l) => l.name)))) };
  return { findings: [], facts: { wasm: { modules, totals, graph } } };
}

module.exports = { run };
