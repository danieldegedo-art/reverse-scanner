"use strict";

// Content-addressed store for SCRUBBED code bodies (JS, CSS, source maps).
//
// Files are keyed by the sha256 of the RAW bytes (so script inventories, diffs
// and SRI comparisons stay exact) but only the scrubbed text - secret spans
// replaced by [[RS:R:<fingerprint>]] - is written, gzipped. HTML, JSON and
// plain-text bodies are never stored (they can hold article text or personal
// data); only their hashes and derived metadata are kept.

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { guardValue } = require("../redact/guard");

const STORABLE_MIME = /(javascript|ecmascript|css|source-?map|x-sourcemap)/i;

function storable(mime, kind) {
  if (kind === "sourcemap") return true;
  return STORABLE_MIME.test(mime || "");
}

class BlobStore {
  constructor(root) {
    this.root = root;
    fs.mkdirSync(path.join(root, "blobs"), { recursive: true });
  }

  pathFor(sha256) { return path.join(this.root, "blobs", sha256.slice(0, 2), sha256 + ".gz"); }

  has(sha256) { return fs.existsSync(this.pathFor(sha256)); }

  // Store scrubbed text under the raw hash. Returns true when written now.
  put(sha256, scrubbedText) {
    const p = this.pathFor(sha256);
    if (fs.existsSync(p)) return false;
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, zlib.gzipSync(Buffer.from(guardValue(scrubbedText), "utf-8")));
    return true;
  }

  get(sha256) {
    const p = this.pathFor(sha256);
    if (!fs.existsSync(p)) return null;
    return zlib.gunzipSync(fs.readFileSync(p)).toString("utf-8");
  }
}

module.exports = { BlobStore, storable };
