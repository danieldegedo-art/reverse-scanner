"use strict";

// Content accounting for paywall analysis (runs inside the body worker).
//
// Input: raw response text (HTML document or JSON) or the in-page text blocks.
// Output: COUNTS and value-free structure only (words, blocks, hydration-blob
// key paths with boolean/number values, encrypted-delivery heuristics, meta
// signals) - plus `mem`, which holds keyed shingle hashes and the page's
// advertised alternate URLs. `mem` lives in process memory only: the pass
// keeps it for the cross-state overlap computation and drops it at the end of
// the scan. It is never journaled, stored or reported.
//
// Shingles: 8-word windows of normalized words inside one text block (a block
// shorter than 8 words but with >= 3 words is one shingle), hashed with
// HMAC-SHA256 under a random PER-RUN key and truncated to 48 bits. Without the
// key the hashes cannot be linked to text, and the key is never persisted.

const crypto = require("crypto");

const SHINGLE = 8;
const MAX_SHINGLES = 20000;
const PROSE_MIN_WORDS = 8;
const WORD_RE = /[\p{L}\p{N}][\p{L}\p{N}'’-]*/gu;
// Keys whose boolean/number values decide or describe access.
const ENTITLE_RE = /(logged.?in|is.?(sub|premium|paid|member|registered|anon|locked|free)|subscri|entitle|premium|paywall|meter|views?.?(left|remaining|count|read)|articles?.?(left|remaining|read|count)|quota|remaining|free.?(views|articles|reads)|regwall|access.?(level|type|granted|allowed)|has.?access|can.?(read|view|access)|content.?(tier|access|gate)|locked|tier|plan|role|is.?(walled|gated))/i;
const SECRETISH_KEY = /(token|secret|password|passwd|api.?key|private|signature|session.?id|csrf)/i;
const ENUM_VALUE = /^(free|metered|locked|premium|subscriber|registered|anonymous|guest|paid|basic|plus|pro|standard|hard|soft|none|true|false|open|closed|gated|ungated|public|private|trial|trialing|expired|active|inactive|past_due|canceled|cancelled|unpaid|paused|lapsed|viewer|editor|admin|owner|member|team|business|enterprise|starter|growth|unlimited)$/i;
// Gate vocabulary (credits, seats, roles, trials, models, quotas): names are
// classified; values leave the worker only as the closed classes above.
const GV = require("../gate-vocab");
const gateKey = (k, parent) => GV.fieldClasses(k).length > 0 || (parent != null && GV.fieldClasses(parent).some((c) => c !== "attribute"));

function normWords(s) { return (String(s || "").normalize("NFKC").toLowerCase().match(WORD_RE) || []); }

function makeHasher(keyHex) {
  const key = keyHex ? Buffer.from(keyHex, "hex") : crypto.randomBytes(32);
  return (s) => crypto.createHmac("sha256", key).update(s).digest("hex").slice(0, 12);
}

// Adds the shingles of one block to `set`. Returns the block's word count.
function addShingles(set, text, hash) {
  const w = normWords(text);
  if (w.length < 3) return w.length;
  if (w.length < SHINGLE) { if (set.size < MAX_SHINGLES) set.add(hash(w.join(" "))); return w.length; }
  for (let i = 0; i + SHINGLE <= w.length && set.size < MAX_SHINGLES; i++) set.add(hash(w.slice(i, i + SHINGLE).join(" ")));
  return w.length;
}

const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", rsquo: "’", lsquo: "‘", ldquo: "“", rdquo: "”", mdash: "—", ndash: "–", hellip: "…" };
function decodeEntities(s) {
  return String(s).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === "#") { const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); try { return String.fromCodePoint(n); } catch (x) { return " "; } }
    return ENT[e.toLowerCase()] != null ? ENT[e.toLowerCase()] : m;
  });
}
const stripTags = (s) => decodeEntities(String(s).replace(/<[^>]*>/g, " "));

// Text blocks of raw (server) HTML, as a browser with scripting disabled
// would parse it: script/style/template removed; <noscript> counted apart.
function htmlBlocks(html) {
  let h = String(html || "");
  h = h.replace(/<!--[\s\S]*?-->/g, " ");
  const noscript = [];
  h = h.replace(/<(script|style|template|svg|math)\b[\s\S]*?<\/\1\s*>/gi, " ");
  h = h.replace(/<noscript\b[^>]*>([\s\S]*?)<\/noscript\s*>/gi, (m, inner) => { noscript.push(stripTags(inner)); return " "; });
  const blocks = [];
  const re = /<(p|li|h[2-6]|blockquote|pre)\b[^>]*>([\s\S]*?)(?=<\/\1\s*>|<(?:p|li|h[1-6]|blockquote|pre|div|section|article|ul|ol|table|footer|aside)\b)/gi;
  let m;
  while ((m = re.exec(h)) && blocks.length < 3000) {
    const text = stripTags(m[2]).replace(/\s+/g, " ").trim();
    if (text) blocks.push({ tag: m[1].toLowerCase(), text });
  }
  const bodyM = /<body\b[^>]*>([\s\S]*)<\/body>/i.exec(h);
  const allText = stripTags(bodyM ? bodyM[1] : h);
  return { blocks, noscript, allWords: normWords(allText).length };
}

function attr(tag, name) {
  const m = new RegExp("\\s" + name + "\\s*=\\s*(\"([^\"]*)\"|'([^']*)'|([^\\s>]+))", "i").exec(tag);
  return m ? decodeEntities(m[2] != null ? m[2] : m[3] != null ? m[3] : m[4]) : null;
}
const hasAttr = (tag, name) => new RegExp("\\s" + name + "(\\s|=|>|$)", "i").test(tag);

// Walk a parsed JSON value: prose strings (shingled) and access key paths.
function walkJson(root, out, hash, setForProse) {
  let nodes = 0;
  const visit = (v, pathArr, depth) => {
    if (++nodes > 200000 || depth > 40) return;
    if (typeof v === "string") {
      if (v.length < 40) return;
      const text = /<[a-z][^>]*>/i.test(v) ? stripTags(v) : v;
      const n = normWords(text).length;
      if (n >= PROSE_MIN_WORDS) { out.proseStrings++; out.proseWords += n; addShingles(setForProse, text, hash); }
      return;
    }
    if (Array.isArray(v)) { for (let i = 0; i < v.length && i < 5000; i++) visit(v[i], pathArr.concat("[]"), depth + 1); return; }
    if (v && typeof v === "object") {
      for (const k of Object.keys(v)) {
        const val = v[k];
        // The key itself, or its parent (meter.count, paywall.remaining), names access.
        const parentKey = pathArr.length ? String(pathArr[pathArr.length - 1]) : null;
        // Error envelopes: the code / message becomes one class (credit,
        // quota, seat, role, trial, model, plan, rate, auth, meter); the
        // string itself is never kept.
        if (out.gateErrors && typeof val === "string" && (GV.isErrorKey(k) && (pathArr.length <= 2 || /^(error|errors|err)$/i.test(parentKey || "")))) {
          const cls = GV.errorClass(val);
          if (cls && out.gateErrors.length < 12 && !out.gateErrors.some((e) => e.path === pathArr.concat(k).join(".") && e.class === cls)) out.gateErrors.push({ path: pathArr.concat(k).slice(-4).join(".").slice(0, 120), class: cls });
        }
        if ((ENTITLE_RE.test(k) || (parentKey != null && ENTITLE_RE.test(parentKey)) || gateKey(k, parentKey)) && !SECRETISH_KEY.test(k) && out.keys.length < 60) {
          const p = pathArr.concat(k).slice(-6).join(".").slice(0, 160);
          if (typeof val === "boolean") out.keys.push({ path: p, type: "boolean", value: val });
          else if (typeof val === "number" && Number.isFinite(val) && Math.abs(val) <= 1e6) out.keys.push({ path: p, type: "number", value: val });
          else if (typeof val === "string" && ENUM_VALUE.test(val.trim())) out.keys.push({ path: p, type: "enum", value: val.trim().toLowerCase() });
          else if (val === null) out.keys.push({ path: p, type: "null", value: null });
        }
        visit(val, pathArr.concat(k), depth + 1);
      }
    }
  };
  visit(root, [], 0);
}

// Non-JSON script: scan JS string literals and literal `key: bool/num` pairs.
function scanJsLiterals(src, out, hash, set) {
  const strRe = /"((?:[^"\\\n]|\\.){40,})"|'((?:[^'\\\n]|\\.){40,})'/g;
  let m, n = 0;
  while ((m = strRe.exec(src)) && n++ < 20000) {
    let s = m[1] != null ? m[1] : m[2];
    try { s = JSON.parse('"' + s.replace(/\\'/g, "'").replace(/"/g, '\\"').replace(/\\\\"/g, '\\"') + '"'); } catch (e) { s = s.replace(/\\[nrt]/g, " "); }
    const text = /<[a-z][^>]*>/i.test(s) ? stripTags(s) : s;
    const w = normWords(text).length;
    if (w >= PROSE_MIN_WORDS) { out.proseStrings++; out.proseWords += w; addShingles(set, text, hash); }
  }
  const kvRe = /["']?([A-Za-z_$][\w$]{1,60})["']?\s*:\s*(true|false|-?\d{1,7}(?:\.\d+)?|null)\b/g;
  n = 0;
  while ((m = kvRe.exec(src)) && n++ < 50000 && out.keys.length < 60) {
    if (!ENTITLE_RE.test(m[1]) || SECRETISH_KEY.test(m[1])) continue;
    const v = m[2];
    out.keys.push({ path: m[1], type: v === "true" || v === "false" ? "boolean" : v === "null" ? "null" : "number", value: v === "true" ? true : v === "false" ? false : v === "null" ? null : Number(v) });
  }
}

const HYDRATION = [
  { name: "__NEXT_DATA__", test: (tag) => /id\s*=\s*["']?__NEXT_DATA__/i.test(tag), json: true },
  { name: "__NUXT_DATA__", test: (tag) => /id\s*=\s*["']?__NUXT_DATA__/i.test(tag), json: true },
  { name: "sveltekit fetched data", test: (tag) => /data-sveltekit-fetched/i.test(tag), json: true },
  { name: "self.__next_f (RSC)", test: (tag, body) => /self\.__next_f\.push\(/.test(body) },
  { name: "__NUXT__", test: (tag, body) => /window\.__NUXT__\s*=/.test(body) },
  { name: "__APOLLO_STATE__", test: (tag, body) => /__APOLLO_STATE__\s*=/.test(body) },
  { name: "__PRELOADED_STATE__", test: (tag, body) => /__PRELOADED_STATE__\s*=/.test(body) },
  { name: "__INITIAL_STATE__", test: (tag, body) => /__INITIAL_STATE__\s*=/.test(body) },
  { name: "Fusion.globalContent (Arc XP)", test: (tag, body) => /Fusion\.globalContent\s*=/.test(body) },
  { name: "_preloads (Substack)", test: (tag, body) => /window\._preloads\s*=/.test(body) },
  { name: "__remixContext", test: (tag, body) => /__remixContext\s*=/.test(body) },
  { name: "__APP_STATE__/__STATE__", test: (tag, body) => /window\.__(APP_)?STATE__\s*=/.test(body) },
  { name: "application/json script", test: (tag) => /type\s*=\s*["']?application\/json/i.test(tag) && !/cryptokeys/i.test(tag), json: true },
];

function tryParseAssigned(body) {
  // window.X = {...};   X = JSON.parse("...")
  const jp = /JSON\.parse\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*\)/.exec(body);
  if (jp) { try { const inner = jp[1][0] === "'" ? JSON.parse('"' + jp[1].slice(1, -1).replace(/"/g, '\\"') + '"') : JSON.parse(jp[1]); return JSON.parse(inner); } catch (e) {} }
  const eq = /=\s*([{[][\s\S]*[}\]])\s*;?\s*$/.exec(body.trim());
  if (eq) { try { return JSON.parse(eq[1]); } catch (e) {} }
  return undefined;
}

// Main entry for HTML documents.
function analyzeHtml(html, opts) {
  const o = opts || {};
  const hash = makeHasher(o.key);
  const doc = String(html || "");
  const mem = { shingles: new Set(), hydrationShingles: new Set(), jsonldShingles: new Set(), noscriptShingles: new Set(), alternates: [] };
  const out = { kind: "html", text: { words: 0, blocks: 0, allWords: 0, noscriptWords: 0 }, hydration: [], encrypted: { base64Runs: 0, maxRun: 0, ampCryptokeys: false, ampEncryptedSections: 0, encryptedMarkers: 0 }, meta: {}, jsonld: [], vendorMarkers: [], alternates: [] };

  const hb = htmlBlocks(doc);
  for (const b of hb.blocks) { out.text.words += addShingles(mem.shingles, b.text, hash); out.text.blocks++; }
  out.text.allWords = hb.allWords;
  for (const t of hb.noscript) out.text.noscriptWords += addShingles(mem.noscriptShingles, t, hash);

  // Scripts: hydration blobs and JSON-LD.
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let m, scripts = 0;
  while ((m = scriptRe.exec(doc)) && scripts++ < 400) {
    const tag = m[1] || "", body = m[2] || "";
    if (/type\s*=\s*["']?application\/ld\+json/i.test(tag)) {
      let d; try { d = JSON.parse(body); } catch (e) { out.jsonld.push({ parsed: false }); continue; }
      const nodes = [].concat(d && d["@graph"] ? d["@graph"] : d).filter((n) => n && typeof n === "object").slice(0, 20);
      for (const n of nodes) {
        const parts = n.hasPart ? [].concat(n.hasPart).filter(Boolean) : [];
        const e = { parsed: true, type: Array.isArray(n["@type"]) ? n["@type"].join(",") : n["@type"] || null };
        if ("isAccessibleForFree" in n) e.isAccessibleForFree = n.isAccessibleForFree;
        if (parts.length) e.hasPart = parts.slice(0, 10).map((p) => ({ isAccessibleForFree: p.isAccessibleForFree, cssSelector: p.cssSelector ? String(p.cssSelector).slice(0, 200) : null }));
        if (typeof n.articleBody === "string") e.articleBodyWords = addShingles(mem.jsonldShingles, n.articleBody, hash);
        if (e.type || "isAccessibleForFree" in e || e.hasPart) out.jsonld.push(e);
      }
      continue;
    }
    if (/cryptokeys/i.test(tag)) { out.encrypted.ampCryptokeys = true; continue; }
    if (/amp-(subscriptions|access)/i.test(tag) || /id\s*=\s*["']?amp-(subscriptions|access)/i.test(tag)) out.meta.ampAccessConfig = true;
    const kind = HYDRATION.find((k) => k.test(tag, body));
    if (!kind) continue;
    if (out.hydration.length >= 30) continue;
    const e = { name: kind.name, bytes: body.length, parsed: false, proseStrings: 0, proseWords: 0, keys: [] };
    let parsed;
    if (kind.json) { try { parsed = JSON.parse(body); } catch (x) {} }
    else if (kind.name.startsWith("self.__next_f")) {
      // Concatenate every pushed RSC string chunk and treat it as literal text.
      let payload = "";
      const pushRe = /self\.__next_f\.push\(\[\s*\d+\s*,\s*("(?:[^"\\]|\\.)*")\s*\]\)/g; let pm;
      while ((pm = pushRe.exec(body))) { try { payload += JSON.parse(pm[1]); } catch (x) {} }
      scanJsLiterals(payload, e, hash, mem.hydrationShingles);
      e.parsed = payload.length > 0;
    } else parsed = tryParseAssigned(body);
    if (parsed !== undefined) { e.parsed = true; walkJson(parsed, e, hash, mem.hydrationShingles); }
    else if (!e.parsed) scanJsLiterals(body, e, hash, mem.hydrationShingles);
    out.hydration.push(e);
  }

  // Encrypted / obfuscated delivery heuristics.
  const noData = doc.replace(/data:[^,"'\s)]{0,100};base64,[A-Za-z0-9+/=]+/g, " ").replace(/\ssrc(set)?\s*=\s*("[^"]*"|'[^']*')/gi, " ");
  const b64 = /[A-Za-z0-9+/]{2048,}={0,2}/g; let bm;
  while ((bm = b64.exec(noData)) && out.encrypted.base64Runs < 1000) { out.encrypted.base64Runs++; out.encrypted.maxRun = Math.max(out.encrypted.maxRun, bm[0].length); }
  out.encrypted.ampEncryptedSections = (doc.match(/<section\b[^>]*\bencrypted\b[^>]*>/gi) || []).length;
  out.encrypted.encryptedMarkers = (doc.match(/\b(encryptedContent|data-encrypted|encrypted-content|ciphertext)\b/gi) || []).length;

  // Meta and link signals.
  const tagRe = /<(meta|link)\b[^>]*>/gi; let tm;
  while ((tm = tagRe.exec(doc))) {
    const t = tm[0];
    if (tm[1].toLowerCase() === "meta") {
      const name = (attr(t, "name") || attr(t, "property") || "").toLowerCase();
      const content = attr(t, "content");
      if (name === "robots" || name === "googlebot" || name === "bingbot") out.meta[name] = String(content || "").slice(0, 200);
      else if (name === "article:content_tier" || name === "content_tier") out.meta.contentTier = String(content || "").slice(0, 40);
      else if (name === "article:opinion" || name === "parsely-type") {}
    } else {
      const rel = (attr(t, "rel") || "").toLowerCase(), href = attr(t, "href"), type = (attr(t, "type") || "").toLowerCase(), media = (attr(t, "media") || "").toLowerCase();
      if (!href) continue;
      let kind = null;
      if (rel === "amphtml") kind = "amp";
      else if (rel === "alternate" && /rss|atom/.test(type)) kind = "feed";
      else if (rel === "alternate" && /print/.test(media)) kind = "print";
      else if (rel === "canonical") { out.meta.canonical = true; continue; }
      if (kind && mem.alternates.length < 10) mem.alternates.push({ kind, href });
    }
  }
  out.alternates = mem.alternates.map((a) => ({ kind: a.kind }));

  // Vendor raw-HTML markers.
  for (const v of o.htmlMarkers || []) { try { if (new RegExp(v.re, v.flags || "").test(doc)) out.vendorMarkers.push(v.id); } catch (e) {} }

  out.shingles = { text: mem.shingles.size, hydration: mem.hydrationShingles.size, jsonld: mem.jsonldShingles.size, noscript: mem.noscriptShingles.size };
  return { out, mem };
}

// RSS/Atom feeds: item description/content bodies as HTML blocks.
function feedToHtml(xml) {
  const parts = [];
  const re = /<(description|content:encoded|content|summary)\b[^>]*>([\s\S]*?)<\/\1>/gi; let m;
  while ((m = re.exec(String(xml || ""))) && parts.length < 500) {
    let inner = m[2].replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/, "$1");
    if (/&lt;\s*[a-z]/i.test(inner)) inner = decodeEntities(inner);
    parts.push(/<p\b/i.test(inner) ? inner : "<p>" + inner + "</p>");
  }
  return "<body>" + parts.join("\n") + "</body>";
}

// JSON API responses: prose (shingled) and access/meter key paths.
function analyzeJson(text, opts) {
  const hash = makeHasher((opts || {}).key);
  const mem = { shingles: new Set() };
  const out = { kind: "json", parsed: false, proseStrings: 0, proseWords: 0, keys: [], gateErrors: [] };
  let v; try { v = JSON.parse(text); out.parsed = true; } catch (e) { return { out, mem }; }
  walkJson(v, out, hash, mem.shingles);
  if (!out.gateErrors.length) delete out.gateErrors;
  out.shingles = { text: mem.shingles.size };
  return { out, mem };
}

// In-page blocks (from TEXTBLOCKS_SOURCE): counts per visibility class and
// reason; shingles per class kept in memory.
function analyzeBlocks(res, opts) {
  const hash = makeHasher((opts || {}).key);
  const mem = { visible: new Set(), all: new Set() };
  const out = { ok: !!(res && res.ok), container: res && res.container ? res.container : null, blocks: 0, words: { all: 0 }, reasons: {}, visibleBeforeFirstGated: null, firstGatedIndex: null, cssSelectorMatches: (res && res.cssSelectorMatches) || [], errors: (res && res.errors) || [] };
  if (!res || !res.ok) return { out, mem };
  let visibleSoFar = 0;
  (res.blocks || []).forEach((b, i) => {
    const w = addShingles(mem.all, b.text, hash);
    if (b.cls === "VISIBLE") { addShingles(mem.visible, b.text, hash); visibleSoFar += w; }
    else if (out.firstGatedIndex == null) { out.firstGatedIndex = i; out.visibleBeforeFirstGated = visibleSoFar; }
    out.blocks++;
    out.words.all += w;
    out.words[b.cls] = (out.words[b.cls] || 0) + w;
    if (b.reason) out.reasons[b.cls + ":" + b.reason] = (out.reasons[b.cls + ":" + b.reason] || 0) + w;
  });
  out.shingles = { visible: mem.visible.size, all: mem.all.size };
  return { out, mem };
}

function overlap(a, b) {
  if (!a || !b || !a.size || !b.size) return 0;
  let n = 0; const [s, l] = a.size <= b.size ? [a, b] : [b, a];
  for (const x of s) if (l.has(x)) n++;
  return n;
}

module.exports = { feedToHtml, analyzeHtml, analyzeJson, analyzeBlocks, htmlBlocks, normWords, overlap, ENTITLE_RE, makeHasher, addShingles };
