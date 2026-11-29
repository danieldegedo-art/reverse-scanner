"use strict";

// Heavy, raw-value work: hashing, secret scanning, scrubbing, source-map
// parsing and storing scrubbed code. Runs inside the body worker (or inline
// as a fallback). Only masked findings and derived metadata are returned;
// spans and raw text never leave this module.

const crypto = require("crypto");
const secrets = require("../analyzers/secrets/patterns");
const { BlobStore, storable } = require("../store/blobstore");
const { topLevelKeys, findSourceMapRef, decodeDataUri } = require("../shared/capture-helpers");
const { redactUrl } = require("../redact/mask");
const content = require("../analyzers/content/text");
const { VENDORS } = require("../analyzers/paywall-vendors");
const HTML_MARKERS = VENDORS.filter((v) => v.html).map((v) => ({ id: v.id, re: v.html.source, flags: v.html.flags }));

const stores = new Map();
function storeFor(root) {
  if (!root) return null;
  if (!stores.has(root)) stores.set(root, new BlobStore(root));
  return stores.get(root);
}

function hashes(text) {
  const buf = Buffer.from(text, "utf-8");
  return {
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    sri384: "sha384-" + crypto.createHash("sha384").update(buf).digest("base64"),
    size: buf.length,
  };
}

function stripSpans(hits) { return hits.map((h) => { const c = Object.assign({}, h); delete c.span; return c; }); }

// Replace every secret span by a fingerprint marker.
function scrub(text, hits) {
  const spans = hits.filter((h) => h.span).map((h) => ({ s: h.span[0], e: h.span[1], fp: h.fp })).sort((a, b) => a.s - b.s);
  let out = "", pos = 0;
  for (const sp of spans) {
    if (sp.s < pos) continue; // overlapping match already scrubbed
    out += text.slice(pos, sp.s) + "[[RS:R:" + sp.fp + "]]";
    pos = sp.e;
  }
  return out + text.slice(pos);
}

function analyzeMap(mapText, label) {
  const out = { sourceCount: 0, sampleSources: [], sourcePaths: [], hits: [], error: null };
  let map;
  try { map = JSON.parse(mapText); } catch (e) { out.error = "invalid JSON: " + e.message; return out; }
  const sections = Array.isArray(map.sections) ? map.sections.map((s) => s.map).filter(Boolean) : [map];
  let sources = [], contents = [];
  for (const m of sections) { sources = sources.concat(m.sources || []); contents = contents.concat(m.sourcesContent || []); }
  out.sourceCount = sources.length;
  out.sampleSources = sources.slice(0, 8).map((s) => String(s).split("/").slice(-1)[0]);
  out.sourcePaths = sources.slice(0, 400).map((s) => String(s).slice(0, 300));
  contents.forEach((src, i) => {
    if (!src) return;
    out.hits.push(...secrets.scanText(String(src), label + " -> " + String(sources[i] || "source#" + i).slice(0, 200)));
  });
  return out;
}

// task: { op, text, label, mime, kind, storeRoot, url }
let currentSalt = null;
function runTask(t) {
  if (t.salt && t.salt !== currentSalt) { secrets.setFingerprintSalt(Buffer.from(t.salt, "hex")); currentSalt = t.salt; }
  const text = t.text == null ? "" : String(t.text);
  if (t.op === "text") {
    return { hits: secrets.scanText(text, t.label) };
  }
  if (t.op === "blocks") {
    // In-page text blocks: counts + in-memory shingles (text is dropped here).
    const r = content.analyzeBlocks(t.blocks, { key: t.contentKey });
    return { content: r.out, mem: r.mem };
  }
  if (t.op === "sourcemap") {
    const h = hashes(text);
    const r = analyzeMap(text, t.label);
    let stored = false;
    const store = storeFor(t.storeRoot);
    if (store) { try { stored = store.put(h.sha256, scrub(text, secrets.scanText(text, t.label, { spans: true }))); } catch (e) {} }
    return Object.assign({}, h, r, { stored });
  }
  // op === "body"
  const h = hashes(text);
  const isJs = /javascript|ecmascript/i.test(t.mime || "") || /\.m?js(\?|$)/i.test(t.url || "");
  const isCss = /css/i.test(t.mime || "");
  const isJson = /json/i.test(t.mime || "");
  const isHtml = /html/i.test(t.mime || "");
  const isFeed = !isHtml && /(rss|atom|xml)/i.test(t.mime || "");
  const raw = secrets.scanText(text, t.label, { spans: true });
  const out = Object.assign({}, h, { hits: stripSpans(raw), stored: false, topKeys: [], sourceMapRef: null, inlineMap: null });
  if (isJson) out.topKeys = topLevelKeys(text);
  if (isJs || isCss) {
    const ref = findSourceMapRef(text, isCss ? "css" : "js");
    if (ref && ref.startsWith("data:")) {
      out.sourceMapRef = "data:[inline]";
      const d = decodeDataUri(ref, 15 * 1024 * 1024);
      if (d.ok) {
        const m = analyzeMap(d.text, "sourcemap:inline(" + t.label.slice(0, 120) + ")");
        out.inlineMap = { bytes: d.bytes, sourceCount: m.sourceCount, sampleSources: m.sampleSources, sourcePaths: m.sourcePaths, secretsFound: m.hits.length, error: m.error };
        out.hits.push(...m.hits);
      } else out.inlineMap = { error: d.error, bytes: 0, sourceCount: null, sampleSources: [], secretsFound: 0 };
    } else if (ref) {
      out.sourceMapRef = ref; // relative or absolute; resolved and redacted by the caller
    }
  }
  // Paywall content accounting (counts + in-memory shingles only).
  if (t.contentKey && (isHtml || isJson || isFeed)) {
    try {
      const r = isHtml ? content.analyzeHtml(text, { key: t.contentKey, htmlMarkers: HTML_MARKERS })
        : isFeed ? Object.assign(content.analyzeHtml(content.feedToHtml(text), { key: t.contentKey }), {}) : content.analyzeJson(text, { key: t.contentKey });
      if (isFeed) r.out.kind = "feed";
      out.content = r.out; out.mem = r.mem;
    } catch (e) { out.content = { error: String(e && e.message || e).slice(0, 160) }; }
  }
  const store = storeFor(t.storeRoot);
  if (store && storable(t.mime, t.kind)) {
    try { out.stored = store.put(h.sha256, scrub(text, raw)); } catch (e) { out.storeError = e.message; }
  }
  if (out.sourceMapRef && out.sourceMapRef !== "data:[inline]" && /^https?:/i.test(out.sourceMapRef)) out.sourceMapRefRedacted = redactUrl(out.sourceMapRef);
  return out;
}

module.exports = { runTask, scrub, analyzeMap, hashes };
