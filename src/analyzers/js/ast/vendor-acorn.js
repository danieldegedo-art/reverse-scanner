"use strict";

// Verified loading of the vendored parser: acorn 8.19.0 + acorn-walk 8.3.5
// (MIT, vendor/acorn/, decision D2). The bytes are read once through
// src/shared/vendor-data.js, which checks them against vendor/VENDOR.json;
// the SAME verified text is checked again here and compiled (no second read
// of the file, so nothing can be swapped between check and load). On a
// missing file or a checksum mismatch the parser is unavailable: the AST
// stage reports NOT DETERMINED and the tokenizer path still runs.

const path = require("path");
const crypto = require("crypto");
const Module = require("module");
const vd = require("../../../shared/vendor-data");

const FILES = { acorn: "acorn/acorn.js", walk: "acorn/walk.js" };
let cached = null;

function sha256(text) { return crypto.createHash("sha256").update(Buffer.from(String(text), "utf-8")).digest("hex"); }

// Compile verified source text as a CommonJS module (no require() of the
// path; the vendored UMD builds have no dependencies).
function compile(text, filename) {
  const m = new Module(filename, null);
  m.filename = filename;
  m.paths = [];
  m._compile(String(text), filename);
  return m.exports;
}

// opts.readText(rel) / opts.expected(key) are test seams (tampering tests).
function verifyAndCompile(key, opts) {
  const o = opts || {};
  const rel = FILES[key];
  const text = (o.readText || vd.loadText)(rel);
  if (text == null) return { ok: false, reason: rel + ": missing or failed the VENDOR.json checksum" };
  const info = o.expected ? o.expected(key) : vd.vendorInfo(key === "walk" ? "acorn-walk" : "acorn");
  if (!info || !info.sha256) return { ok: false, reason: rel + ": no pinned checksum in VENDOR.json" };
  const got = sha256(text);
  if (got !== info.sha256) return { ok: false, reason: rel + ": sha256 mismatch (expected " + info.sha256.slice(0, 12) + ", got " + got.slice(0, 12) + ")" };
  try { return { ok: true, exports: compile(text, path.join(vd.VENDOR_DIR, rel)), version: info.version || null }; }
  catch (e) { return { ok: false, reason: rel + ": failed to load (" + String(e && e.message || e).slice(0, 80) + ")" }; }
}

// -> { ok, acorn, walk, version, reason }
function loadParser(opts) {
  if (cached && !opts) return cached;
  const a = verifyAndCompile("acorn", opts);
  const w = a.ok ? verifyAndCompile("walk", opts) : { ok: false, reason: "acorn unavailable" };
  let r;
  if (!a.ok || !w.ok) r = { ok: false, acorn: null, walk: null, version: null, reason: (a.ok ? w : a).reason };
  else if (typeof a.exports.parse !== "function" || typeof w.exports.fullAncestor !== "function") r = { ok: false, acorn: null, walk: null, version: null, reason: "vendored parser has an unexpected shape" };
  else r = { ok: true, acorn: a.exports, walk: w.exports, version: "acorn " + (a.exports.version || a.version) + " + acorn-walk " + (w.version || "?"), reason: null };
  if (!opts) cached = r;
  return r;
}

module.exports = { loadParser, verifyAndCompile, sha256 };
