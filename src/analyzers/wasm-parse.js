"use strict";

// WebAssembly module parser (v3 extension). Reads the binary's structure -
// section ids and sizes, import / export names and kinds, memory limits,
// counts of types / functions / data segments, custom-section names, the
// "producers" section (language, processed-by tools and their versions) and
// "target_features" - and fingerprints the toolchain and well-known
// libraries from them. VALUE-FREE: data segments and code bodies are never
// read (sizes only); names are code identifiers that pass
// publish.mayPublishIdentifier. A truncated body is parsed as far as it goes.
// Pure; bounded (500 imports / exports / function names kept).

const { mayPublishIdentifier } = require("../redact/publish");

const SECTION = ["custom", "type", "import", "function", "table", "memory", "global", "export", "start", "element", "code", "data", "datacount", "tag"];
const KIND = ["func", "table", "memory", "global", "tag"];
const MAX_NAMES = 500;

class Trunc extends Error {}
function reader(buf, start, end) {
  let pos = start;
  const r = {
    get pos() { return pos; }, set pos(v) { pos = v; },
    end,
    left: () => end - pos,
    byte() { if (pos >= end) throw new Trunc(); return buf[pos++]; },
    u32() { let x = 0, shift = 0, b; do { b = r.byte(); x += (b & 0x7f) * 2 ** shift; shift += 7; if (shift > 35) throw new Error("bad leb128"); } while (b & 0x80); return x; },
    u64skip() { let b, n = 0; do { b = r.byte(); if (++n > 10) throw new Error("bad leb128"); } while (b & 0x80); },
    bytes(n) { if (pos + n > end) throw new Trunc(); const s = buf.subarray(pos, pos + n); pos += n; return s; },
    name() { const n = r.u32(); return r.bytes(n).toString("utf-8"); },
  };
  return r;
}
const pub = (s) => (mayPublishIdentifier(s) ? s : "[ident:len=" + String(s).length + "]");

function limits(r) {
  const flags = r.byte();
  const min = r.u32();
  const max = flags & 1 ? r.u32() : null;
  return { min, max, shared: !!(flags & 2), mem64: !!(flags & 4) };
}

function parseImportDesc(r, kind) {
  if (kind === 0) { r.u32(); return {}; }
  if (kind === 1) { r.byte(); return { limits: limits(r) }; }
  if (kind === 2) { const l = limits(r); return { pages: l.min, maxPages: l.max, shared: l.shared || undefined, mem64: l.mem64 || undefined }; }
  if (kind === 3) { r.byte(); r.byte(); return {}; }
  if (kind === 4) { r.byte(); r.u32(); return {}; }
  throw new Error("unknown import kind " + kind);
}

function parseProducers(r) {
  const out = {};
  const n = r.u32();
  for (let i = 0; i < n && i < 20; i++) {
    const field = r.name();
    const m = r.u32();
    const vals = [];
    for (let j = 0; j < m && j < 20; j++) {
      const name = r.name(), version = r.name();
      vals.push({ name: pub(name), version: /^[\w.+\-() ]{0,60}$/.test(version) ? version : "[value]" });
    }
    if (/^(language|processed-by|sdk)$/.test(field)) out[field] = vals;
  }
  return out;
}

function parseNameSection(r) {
  const out = { functions: 0, sample: [] };
  while (r.left() > 0) {
    const id = r.byte(), size = r.u32(), end = r.pos + size;
    if (id === 1) {
      const n = r.u32();
      out.functions = n;
      for (let i = 0; i < n && r.pos < end; i++) { r.u32(); const nm = r.name(); if (out.sample.length < 2000) out.sample.push(nm); }
    }
    r.pos = Math.min(end, r.end);
  }
  return out;
}

function parse(buf) {
  const res = { ok: false, size: buf.length, sections: [], imports: [], exports: [], customSections: [], counts: {}, memory: null, start: false, truncated: false };
  if (buf.length < 8 || buf.readUInt32LE(0) !== 0x6d736100) { res.error = "not a WebAssembly binary"; return res; }
  const version = buf.readUInt16LE(4), layer = buf.readUInt16LE(6);
  if (layer === 1) { res.kind = "component"; res.version = version; } else { res.kind = "module"; res.version = buf.readUInt32LE(4); }
  res.ok = true;
  if (res.kind === "component") {
    // Component model: list the top-level section ids only.
    const r = reader(buf, 8, buf.length);
    try { while (r.left() > 0) { const id = r.byte(), size = r.u32(); res.sections.push({ id, size }); if (r.pos + size > buf.length) { res.truncated = true; break; } r.pos += size; } } catch (e) { res.truncated = true; }
    return res;
  }
  const r = reader(buf, 8, buf.length);
  let fnNames = [];
  try {
    while (r.left() > 0) {
      const id = r.byte(), size = r.u32(), start = r.pos, end = start + size;
      const known = SECTION[id] || "unknown-" + id;
      res.sections.push({ name: known, size });
      if (end > buf.length) { res.truncated = true; }
      const s = reader(buf, start, Math.min(end, buf.length));
      try {
        if (id === 0) {
          const nm = s.name();
          res.customSections.push(pub(nm));
          if (nm === "producers") res.producers = parseProducers(s);
          else if (nm === "target_features") { const n = s.u32(); const f = []; for (let i = 0; i < n && i < 60; i++) { const pfx = String.fromCharCode(s.byte()); const name = s.name(); if (pfx === "+" && /^[\w-]{1,40}$/.test(name)) f.push(name); } res.features = f; }
          else if (nm === "name") { const n = parseNameSection(s); res.counts.namedFunctions = n.functions; fnNames = n.sample; }
          else if (nm === "sourceMappingURL") res.sourceMap = true;
          else if (/^\.debug_/.test(nm)) res.dwarf = true;
        } else if (id === 1) res.counts.types = s.u32();
        else if (id === 2) {
          const n = s.u32(); res.counts.imports = n;
          for (let i = 0; i < n; i++) {
            const mod = s.name(), field = s.name(), kind = s.byte();
            const desc = parseImportDesc(s, kind);
            if (kind === 2) res.memory = Object.assign({ imported: true }, desc);
            if (res.imports.length < MAX_NAMES) res.imports.push({ module: pub(mod), name: pub(field), kind: KIND[kind] || "?" });
          }
        } else if (id === 3) res.counts.functions = s.u32();
        else if (id === 5) { const n = s.u32(); if (n) { const l = limits(s); res.memory = { pages: l.min, maxPages: l.max, shared: l.shared || undefined, mem64: l.mem64 || undefined }; } }
        else if (id === 6) res.counts.globals = s.u32();
        else if (id === 7) {
          const n = s.u32(); res.counts.exports = n;
          for (let i = 0; i < n; i++) { const nm = s.name(), kind = s.byte(); s.u32(); if (res.exports.length < MAX_NAMES) res.exports.push({ name: pub(nm), kind: KIND[kind] || "?" }); }
        } else if (id === 8) res.start = true;
        else if (id === 10) res.counts.functionBodies = s.u32();
        else if (id === 11) res.counts.dataSegments = s.u32();
        else if (id === 13) res.counts.tags = s.u32();
      } catch (e) { if (e instanceof Trunc) res.truncated = true; else res.sectionErrors = (res.sectionErrors || 0) + 1; }
      if (end > buf.length) break;
      r.pos = end;
    }
  } catch (e) { if (e instanceof Trunc) res.truncated = true; else res.error = String(e.message).slice(0, 80); }
  res.codeBytes = (res.sections.find((x) => x.name === "code") || {}).size || 0;
  res.dataBytes = (res.sections.find((x) => x.name === "data") || {}).size || 0;
  const fp = fingerprint(res, fnNames);
  Object.assign(res, fp);
  return res;
}

// --- toolchain / language / library fingerprints ---------------------------
// Each rule: a test over the parsed module; evidence strings name what matched.
const LIBS = [
  ["SQLite", /^sqlite3_/], ["ONNX Runtime", /^Ort[A-Z]/], ["PDFium", /^FPDF/], ["MuPDF", /^fz_/], ["HarfBuzz", /^hb_/], ["FreeType", /^FT_/],
  ["zstd", /^ZSTD_/], ["Brotli", /^Brotli/], ["libpng", /^png_/], ["libwebp", /^WebP[A-Z]/], ["libjxl", /^JxlDecoder/], ["FFmpeg", /^(avcodec_|avformat_|av_frame_)/],
  ["Opus", /^opus_/], ["libsodium", /^sodium_/], ["Argon2", /^argon2/], ["BLAKE3", /^blake3_/], ["DuckDB", /^duckdb_/], ["Tesseract", /^TessBaseAPI/],
  ["CPython (Pyodide)", /^(Py_Initialize|PyInit_|PyRun_)/], [".NET (Mono)", /^mono_(wasm_)?/], ["Box2D", /^b2[A-Z]/], ["OpenCV", /^_?cv[A-Z]\w*Mat/], ["Lua", /^lua_/], ["QuickJS", /^JS_(NewRuntime|Eval)/],
];

function fingerprint(m, fnNames) {
  const tool = [], lang = new Set(), libs = new Map(), ev = [];
  const imp = m.imports, exp = m.exports;
  const impMods = new Set(imp.map((i) => i.module));
  const impNames = imp.map((i) => i.name), expNames = exp.map((e) => e.name);
  const anyImp = (re) => impNames.some((n) => re.test(n)), anyExp = (re) => expNames.some((n) => re.test(n));
  const add = (t, why) => { if (!tool.includes(t)) tool.push(t); ev.push(t + ": " + why); };
  const prod = m.producers || {};
  const prodNames = [].concat(prod["processed-by"] || [], prod.sdk || []).map((p) => p.name);
  for (const l of prod.language || []) lang.add(l.name);
  if (Array.from(impMods).some((x) => /(^|\/)[\w-]*_bg(\.js)?$|^__wbindgen_placeholder__$|^wbg$/.test(x)) || anyImp(/^__wbg_|^__wbindgen_/) || anyExp(/^__wbindgen_/) || prodNames.includes("wasm-bindgen")) { add("wasm-bindgen", "import / export names (__wbg_ / __wbindgen_)"); lang.add("Rust"); }
  if (anyImp(/^(emscripten_|_emscripten_|__syscall_|invoke_[a-z]+$|_embind_)/) || anyExp(/^(_emscripten_|emscripten_stack_)/) || prodNames.includes("Emscripten")) add("Emscripten", "env.emscripten_* / __syscall_* / invoke_* imports");
  if (impMods.has("go") || anyImp(/^runtime\.wasmExit$/)) { add("Go (gc, syscall/js)", "imports from module \"go\" (runtime.wasmExit, syscall/js.*)"); lang.add("Go"); }
  else if (impMods.has("gojs") || (anyImp(/^syscall\/js\./) && !impMods.has("go"))) { add(prodNames.includes("TinyGo") ? "TinyGo" : "Go (syscall/js)", "syscall/js.* imports"); lang.add("Go"); }
  if (prodNames.includes("TinyGo") && !tool.includes("TinyGo")) { add("TinyGo", "producers section"); lang.add("Go"); }
  if (anyExp(/^__(new|pin|unpin|collect|rtti_base)$/) && (anyImp(/^abort$/) || anyExp(/^__rtti_base$/))) { add("AssemblyScript", "runtime exports __new / __pin / __rtti_base"); lang.add("AssemblyScript"); }
  if (Array.from(impMods).some((x) => /^wasi_(snapshot_preview1|unstable)$|^wasi:/.test(x))) add("WASI", "imports from " + Array.from(impMods).filter((x) => /wasi/.test(x)).slice(0, 2).join(", "));
  if (anyExp(/^mono_wasm_|^mono_/) || anyImp(/^mono_wasm_/)) { add(".NET WebAssembly (Mono)", "mono_wasm_* names"); lang.add("C#"); }
  if (Array.from(impMods).some((x) => /^js_code$|^wasm:js-string$/.test(x))) { add("Kotlin/Wasm or WasmGC toolchain", "js_code / wasm:js-string imports"); }
  if (prodNames.includes("clang") && !tool.length) add("clang / wasm-ld", "producers section");
  if (prodNames.includes("rustc")) lang.add("Rust");
  // Function names (name section): language hints only.
  if (fnNames.length) {
    const sample = fnNames.slice(0, 2000);
    const n = (re) => sample.filter((x) => re.test(x)).length;
    if (n(/^_ZN.*17h[0-9a-f]{16}E$|^_R[NC]/) >= 3 || n(/^(core|alloc|std)::/) >= 3) lang.add("Rust");
    else if (n(/^_Z/) >= 3) lang.add("C++");
    if (n(/^runtime\./) >= 3) lang.add("Go");
    if (n(/^~lib\//) >= 3) lang.add("AssemblyScript");
  }
  for (const [lib, re] of LIBS) {
    const hits = expNames.filter((x) => re.test(x)).concat(impNames.filter((x) => re.test(x)));
    if (hits.length >= 2) libs.set(lib, hits.length);
  }
  return {
    toolchains: tool, languages: Array.from(lang).filter((x) => mayPublishIdentifier(x)).slice(0, 6),
    libraries: Array.from(libs, ([name, n]) => ({ name, names: n })), fingerprintEvidence: ev.slice(0, 10),
    importModules: Array.from(impMods).slice(0, 30).map((mod) => ({ module: mod, count: imp.filter((i) => i.module === mod).length })),
  };
}

module.exports = { parse, fingerprint, SECTION };
