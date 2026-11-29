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
const PII = require("../analyzers/content/pii");
const { VENDORS } = require("../analyzers/paywall-vendors");
const { tokenize } = require("../analyzers/js/tokenizer");
const { extract } = require("../analyzers/js/extractors");
const retire = require("../analyzers/js/retire");
const { inventory } = require("../analyzers/js/sourcemap-inventory");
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

// Static analysis of one JS text: one tokenizer pass feeds the secret
// decoders and every extractor. Returns { hits (with spans), stats, static, libs }.
function analyzeJs(text, label, url, withSpans) {
  const tok = tokenize(text);
  const stats = {};
  const hits = secrets.scanText(text, label, { spans: withSpans, kind: "js", tokens: tok, stats });
  let stat = null;
  try { stat = extract(text, tok, {}); } catch (e) { stat = { error: String(e && e.message || e).slice(0, 160) }; }
  let libs = [];
  try { libs = retire.detect({ url, content: text }).map((l) => Object.assign(l, { vulns: retire.vulnsFor(l.name, l.version) })); } catch (e) {}
  if (stat && !stat.error) { stat.retire = libs; stat.obfuscator = !!stats.obfuscator; }
  return { hits, stats, static: stat };
}

function analyzeMap(mapText, label) {
  const out = { sourceCount: 0, sampleSources: [], sourcePaths: [], hits: [], error: null, inventory: null, static: null, stats: {} };
  let map;
  try { map = JSON.parse(mapText); } catch (e) {
    // Oversized / broken map: recover the `sources` list from the first 1 MB.
    out.error = "invalid JSON: " + e.message;
    const m = /"sources"\s*:\s*\[([\s\S]{0,1000000}?)\]/.exec(mapText.slice(0, 1024 * 1024));
    if (m) { const srcs = (m[1].match(/"((?:[^"\\]|\\.){1,400})"/g) || []).map((x) => x.slice(1, -1)); out.sourceCount = srcs.length; out.inventory = inventory(srcs, null); out.partial = "sources recovered from the first 1 MB"; }
    return out;
  }
  const sections = Array.isArray(map.sections) ? map.sections.map((s) => s.map).filter(Boolean) : [map];
  let sources = [], contents = [];
  for (const m of sections) { const n = (m.sources || []).length; sources = sources.concat(m.sources || []); contents = contents.concat((m.sourcesContent || []).concat(new Array(Math.max(0, n - (m.sourcesContent || []).length)).fill(null))); }
  out.sourceCount = sources.length;
  out.sampleSources = sources.slice(0, 8).map((s) => String(s).split("/").slice(-1)[0]);
  out.sourcePaths = sources.slice(0, 400).map((s) => String(s).slice(0, 300));
  out.withContent = contents.filter(Boolean).length;
  out.inventory = inventory(sources, contents);
  // Secrets in every original source; static analysis over first-party sources.
  let fp = "", fpBytes = 0;
  contents.forEach((src, i) => {
    if (!src) return;
    const name = String(sources[i] || "source#" + i);
    out.hits.push(...secrets.scanText(String(src), label + " -> " + name.slice(0, 200), { kind: /\.(m?[jt]sx?|vue|svelte)$/i.test(name) ? "js" : "none", stats: out.stats }));
    if (!/node_modules\//.test(name) && fpBytes < 5 * 1024 * 1024) { fp += "\n" + String(src); fpBytes += String(src).length; }
  });
  if (fp) { try { const tok = tokenize(fp); out.static = extract(fp, tok, {}); } catch (e) { out.static = { error: String(e && e.message || e).slice(0, 160) }; } }
  return out;
}

// task: { op, text, label, mime, kind, storeRoot, url }
let currentSalt = null;
function runTask(t) {
  if (t.salt && t.salt !== currentSalt) { secrets.setFingerprintSalt(Buffer.from(t.salt, "hex")); currentSalt = t.salt; }
  const text = t.text == null ? "" : String(t.text);
  if (t.op === "text") {
    // t.kind: js (inline <script>) | url | storage | cookie | text
    if (t.kind === "js") { const r = analyzeJs(text, t.label, t.url || "", false); return { hits: r.hits, stats: r.stats, static: r.static }; }
    const stats = {};
    return { hits: secrets.scanText(text, t.label, { kind: t.kind || "none", stats }), stats };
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
    if (store) { try { stored = store.put(h.sha256, scrub(text, secrets.scanText(text, t.label, { spans: true, kind: "json" }))); } catch (e) {} }
    return Object.assign({}, h, r, { stored });
  }
  // op === "body"
  const h = hashes(text);
  const isJs = /javascript|ecmascript/i.test(t.mime || "") || /\.m?js(\?|$)/i.test(t.url || "");
  const isCss = /css/i.test(t.mime || "");
  const isJson = /json/i.test(t.mime || "");
  const isHtml = /html/i.test(t.mime || "");
  const isFeed = !isHtml && /(rss|atom|xml)/i.test(t.mime || "");
  let raw, js = null, scanStats = {};
  if (isJs) { js = analyzeJs(text, t.label, t.url || "", true); raw = js.hits; scanStats = js.stats; }
  else raw = secrets.scanText(text, t.label, { spans: true, kind: isHtml ? "html" : isJson ? "json" : "none", stats: scanStats });
  const out = Object.assign({}, h, { hits: stripSpans(raw), stored: false, topKeys: [], sourceMapRef: null, inlineMap: null, secretStats: scanStats });
  if (js && js.static) {
    out.static = js.static;
    // Raw chunk paths stay in memory (lazy-chunk fetching is opt-in); the
    // journaled copy is redacted by the caller.
    if (js.static.manifest) out.memChunks = { publicPath: js.static.manifest.publicPath, chunks: js.static.manifest.chunks.slice(), manifests: js.static.manifest.manifests.slice() };
  }
  if (isJson) out.topKeys = topLevelKeys(text);
  if (isJs || isCss) {
    const ref = findSourceMapRef(text, isCss ? "css" : "js");
    if (ref && ref.startsWith("data:")) {
      out.sourceMapRef = "data:[inline]";
      const d = decodeDataUri(ref, 15 * 1024 * 1024);
      if (d.ok) {
        const m = analyzeMap(d.text, "sourcemap:inline(" + t.label.slice(0, 120) + ")");
        out.inlineMap = { bytes: d.bytes, sourceCount: m.sourceCount, sampleSources: m.sampleSources, sourcePaths: m.sourcePaths, secretsFound: m.hits.length, error: m.error, inventory: m.inventory, static: m.static };
        out.hits.push(...m.hits);
      } else out.inlineMap = { error: d.error, bytes: 0, sourceCount: null, sampleSources: [], secretsFound: 0 };
    } else if (ref) {
      out.sourceMapRef = ref; // relative or absolute; resolved and redacted by the caller
    }
  }
  // PII counts, error disclosure, JSONP (counts / kinds only).
  try {
    const pk = isJson ? "json" : isJs ? "js" : isHtml ? "html" : "text";
    const pii = PII.countPii(text, pk); if (Object.keys(pii).length) out.pii = pii;
    if (!isJs && !isCss) { const errs = PII.errorDisclosure(text); if (errs.length) out.errors = errs; }
    if (isJs && PII.isJsonp(text, t.url)) out.jsonp = true;
  } catch (e) {}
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

module.exports = { runTask, scrub, analyzeMap, analyzeJs, hashes };
