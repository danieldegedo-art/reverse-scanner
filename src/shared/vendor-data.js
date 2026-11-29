"use strict";

// The one place (besides the PSL loader) that reads vendored data files from
// vendor/ - checksummed in vendor/VENDOR.json. Pure modules call these
// loaders instead of touching the filesystem themselves.

const fs = require("fs");
const path = require("path");

const VENDOR_DIR = path.resolve(__dirname, "..", "..", "vendor");
const cache = new Map();

function loadJson(rel) {
  if (cache.has(rel)) return cache.get(rel);
  let v = null;
  try { v = JSON.parse(fs.readFileSync(path.join(VENDOR_DIR, rel), "utf-8")); } catch (e) { v = null; }
  cache.set(rel, v);
  return v;
}

function vendorInfo(key) { const v = loadJson("VENDOR.json"); return v && v[key] ? v[key] : null; }

module.exports = { loadJson, vendorInfo, VENDOR_DIR };
