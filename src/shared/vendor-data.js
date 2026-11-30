"use strict";

// The one place that reads vendored data files from vendor/. Every file
// listed in vendor/VENDOR.json is verified against its pinned sha256 when it
// is loaded (not only in tests): a mismatching file is NOT used, and the
// failure is reported (integrity()) so dependent results say NOT DETERMINED.
// Pure modules call these loaders instead of touching the filesystem.

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const VENDOR_DIR = path.resolve(__dirname, "..", "..", "vendor");
const cache = new Map();
const failures = new Map(); // rel -> reason

function manifest() {
  if (cache.has("__manifest")) return cache.get("__manifest");
  let m = null;
  try { m = JSON.parse(fs.readFileSync(path.join(VENDOR_DIR, "VENDOR.json"), "utf-8")); } catch (e) { m = null; }
  cache.set("__manifest", m);
  return m;
}

function entryFor(rel) {
  const m = manifest() || {};
  for (const v of Object.values(m)) if (v && v.file === "vendor/" + rel) return v;
  return null;
}

// Raw bytes of a vendored file, verified against VENDOR.json (null on a
// missing file or a checksum mismatch).
function readVerified(rel) {
  const key = "raw:" + rel;
  if (cache.has(key)) return cache.get(key);
  let buf = null;
  try { buf = fs.readFileSync(path.join(VENDOR_DIR, rel)); } catch (e) { failures.set(rel, "missing (" + e.code + ")"); }
  if (buf) {
    const e = entryFor(rel);
    if (e && e.sha256) {
      const got = crypto.createHash("sha256").update(buf).digest("hex");
      if (got !== e.sha256) { failures.set(rel, "sha256 mismatch (expected " + e.sha256.slice(0, 12) + ", got " + got.slice(0, 12) + ")"); buf = null; }
    }
  }
  cache.set(key, buf);
  return buf;
}

function loadJson(rel) {
  if (rel === "VENDOR.json") return manifest();
  if (cache.has(rel)) return cache.get(rel);
  let v = null;
  const buf = readVerified(rel);
  if (buf) { try { v = JSON.parse(buf.toString("utf-8")); } catch (e) { failures.set(rel, "invalid JSON"); } }
  cache.set(rel, v);
  return v;
}

function loadText(rel) { const b = readVerified(rel); return b ? b.toString("utf-8") : null; }

function vendorInfo(key) { const v = manifest(); return v && v[key] ? v[key] : null; }

// { ok, failures: [{ file, reason }] } for the coverage section.
function integrity() { return { ok: failures.size === 0, failures: Array.from(failures.entries()).map(([file, reason]) => ({ file, reason })) }; }

module.exports = { loadJson, loadText, vendorInfo, integrity, VENDOR_DIR };
