"use strict";

// Shape digest (v3 M2.4): the value-free description of a JSON value that
// every decoder shares (API schemas, data model, protocols, authorization).
// Runs where the raw value is (the body worker); only the shape leaves it.
//
//   parseJson(text)            JSON.parse that keeps integers > 2^53 exact as
//                              { __bigint: digits } markers (never rounded)
//   shapeOf(value, opts)       -> shape tree (no values)
//   mergeShapes(a, b)          -> union with presence counts
//   shapeHash(shape)           -> structure hash (keys + types; no formats)
//   flattenShape(shape)        -> [{ path, type, format, optional, nullable }]
//
// Shape node:
//   { t: "object", k: { key: node }, n }        n = times seen (merge count)
//   { t: "map", keyKind, of: node, n }          ID-keyed object collapsed
//   { t: "array", of: node | null, len: bucket, n }
//   { t: "string", f: format, len: bucket, n, fps? }
//   { t: "number", int, mag, big?, n }          mag = log10 bucket
//   { t: "bool", n } | { t: "null", n } | { t: "union", of: [node], n }
//   presence: object members carry `p` = times present (vs parent n)
// fps: up to 12 per-run keyed fingerprints of short code-like strings, of
// ID-like strings and of ID-named integers (id, *_id, *Id) (for enum
// cardinality and value-provenance joins). They are keyed with a per-run key.
// v3 M6 adds value-free ID / serialization annotations (src/datamodel/
// id-shape.js): leaf.id (decoded ID kind, embedded type names, bottom-64 ID
// fingerprints, creation MONTH buckets, generator-node counts, solver and
// opt-in volume results), string leaf tg / sc / cur / db / ec facts and
// object tn (type-name discriminators). mergeShapes sums / unions them.

const crypto = require("crypto");
const IDS = require("../datamodel/id-shape");

const MAX_NODES = 2000;
const MAX_DEPTH = 32;
const MAX_FPS = 12;

// Keep integers beyond 2^53 exact (IDs): the reviver sees the source text.
// The marker keeps the digits as a NON-enumerable property (in memory only,
// for ID decoding inside the worker; never serialized).
function bigMarker(src) { const m = { __bigint: src.replace(/^-/, "").length }; Object.defineProperty(m, "digits", { value: src.replace(/^-/, ""), enumerable: false }); return m; }
function parseJson(text) {
  let supportsSource = true;
  const out = JSON.parse(String(text), function (k, v, ctx) {
    if (typeof v === "number" && !Number.isSafeInteger(v) && Number.isInteger(v)) {
      if (ctx && typeof ctx.source === "string" && /^-?\d+$/.test(ctx.source)) return bigMarker(ctx.source);
      supportsSource = false;
      return { __bigint: String(Math.trunc(Math.abs(v))).length };
    }
    return v;
  });
  return { value: out, exactBigInts: supportsSource };
}

const lenBucket = (n) => (n === 0 ? 0 : n <= 8 ? 8 : n <= 16 ? 16 : n <= 32 ? 32 : n <= 64 ? 64 : n <= 256 ? 256 : n <= 1024 ? 1024 : 4096);
const magBucket = (x) => { const a = Math.abs(x); return a < 1 ? 0 : Math.min(19, Math.floor(Math.log10(a)) + 1); };

// Format class of a string (value-free).
function stringFormat(s) {
  const v = String(s);
  if (!v) return "empty";
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:?\d{2})?$/.test(v)) return "date-time";
  if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return "date";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) return "uuid";
  if (/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(v)) return "ulid";
  if (/^[0-9a-f]{24}$/i.test(v)) return "objectid";
  if (/^[^\s@]{1,64}@[^\s@]{1,253}\.[a-z]{2,24}$/i.test(v)) return "email";
  if (/^(https?:)?\/\//i.test(v)) return "uri";
  if (/^\/[\w\-./%~]*$/.test(v) && v.length > 1) return "uri-reference";
  if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(v)) return "jwt";
  // A bare digit run is an integer string (IDs, snowflakes), not a phone.
  if (/^\+?\d[\d\s().-]{6,18}\d$/.test(v) && v.replace(/\D/g, "").length >= 8 && /\D/.test(v)) return "phone";
  if (/^-?\d+$/.test(v)) return v.length >= 13 ? "int-string-long" : "int-string";
  if (/^-?\d+\.\d+$/.test(v)) return "decimal-string";
  if (/^[A-Z]{3}$/.test(v)) return "code3";
  if (/^[A-Z]{2}$/.test(v)) return "code2";
  if (/^[a-z]{2}(-[A-Z]{2})?$/.test(v)) return "locale";
  if (/^#[0-9a-f]{3,8}$/i.test(v)) return "color";
  if (/^[a-z]{2,8}_[A-Za-z0-9]{6,40}$/.test(v)) return "prefixed-id";
  if (/^[0-9a-f]{16,}$/i.test(v)) return "hex";
  if (/^[A-Za-z0-9+/_-]{20,}={0,2}$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v)) return "token";
  if (/^\s*</.test(v) && /<\/?[a-z][\s\S]*>/i.test(v)) return "html";
  if (/^[a-z][a-z0-9_]{0,30}$|^[A-Z][A-Z0-9_]{0,39}$|^[a-z][a-zA-Z0-9]{0,30}$/.test(v)) return "code";
  return /\s/.test(v) ? "text" : "word";
}

// Strings a client is likely to send back (value provenance, v3 M8): fields
// named like slugs / handles / tokens / cursors, and words carrying digits.
const CONSUMABLE_NAME = /(^|_|-)(id|uuid|slug|handle|username|login|token|cursor|next|after|before|continuation|ref|key|code|uid|sku)$|Id$|Slug$|Token$|Cursor$|Handle$/;
function consumable(name, v, f) {
  if (v.length < 6) return false;
  if (CONSUMABLE_NAME.test(String(name || ""))) return true;
  return f === "word" && /\d/.test(v) && /[a-z]/i.test(v);
}

const ID_FORMATS = new Set(["uuid", "ulid", "objectid", "int-string", "int-string-long", "prefixed-id", "hex", "token"]);

// shapeOf(value, { key: hex per-run key for fingerprints, now?: ms (ID
//   plausibility window), idVolume?: bool (opt-in volume estimates) })
function shapeOf(value, opts) {
  const o = opts || {};
  const key = o.key ? Buffer.from(String(o.key), "hex") : null;
  const fp = (s) => (key ? crypto.createHmac("sha256", key).update(String(s)).digest("hex").slice(0, 12) : null);
  const budget = { nodes: 0, truncated: false };
  // Raw IDs stay in this collector (memory) until finalize() turns them into
  // value-free summaries on the finished shape.
  const col = IDS.createCollector({ key: o.key || null, now: o.now, idVolume: !!o.idVolume });
  const steps = [];
  const pathOf = () => steps.join("\u0000");
  const walk = (v, depth, name) => {
    if (++budget.nodes > MAX_NODES || depth > MAX_DEPTH) { budget.truncated = true; return { t: "truncated", n: 1 }; }
    if (v === null || v === undefined) return { t: "null", n: 1 };
    if (typeof v === "boolean") return { t: "bool", n: 1 };
    if (typeof v === "number") {
      const node = Number.isInteger(v) && !Number.isSafeInteger(v) ? { t: "number", int: true, big: true, mag: magBucket(v), n: 1 } : { t: "number", int: Number.isInteger(v), mag: magBucket(v), n: 1 };
      if (Number.isSafeInteger(v) && col.see(pathOf(), steps, name, v) && key) node.fps = [fp(String(v))];
      const nf = IDS.numberFacts(name, v); if (nf) Object.assign(node, nf);
      return node;
    }
    if (typeof v === "string") {
      const f = stringFormat(v);
      const node = { t: "string", f, len: lenBucket(v.length), n: 1 };
      if (key && v.length <= 64 && (f === "code" || ID_FORMATS.has(f) || consumable(name, v, f))) node.fps = [fp(v)];
      col.see(pathOf(), steps, name, v);
      const sf = IDS.stringFacts(name, v); if (sf) Object.assign(node, sf);
      return node;
    }
    if (typeof v === "object" && v.__bigint) {
      const node = { t: "number", int: true, big: true, mag: Math.min(40, v.__bigint), n: 1 };
      if (v.digits && col.see(pathOf(), steps, name, v) && key) node.fps = [fp(v.digits)];
      return node;
    }
    if (Array.isArray(v)) {
      let of = null;
      steps.push("[]");
      for (let i = 0; i < v.length && i < 50; i++) { const s = walk(v[i], depth + 1, name); of = of ? mergeShapes(of, s) : s; }
      steps.pop();
      return { t: "array", of, len: lenBucket(v.length), n: 1 };
    }
    if (typeof v === "object") {
      const keys = Object.keys(v);
      const mk = mapKind(keys);
      if (mk) {
        let of = null;
        steps.push("{}");
        for (const k of keys.slice(0, 50)) { const s = walk(v[k], depth + 1, null); of = of ? mergeShapes(of, s) : s; }
        steps.pop();
        return { t: "map", keyKind: mk, size: lenBucket(keys.length), of, n: 1 };
      }
      const k = {};
      for (const name of keys.slice(0, 200)) { steps.push(safeName(name)); const s = walk(v[name], depth + 1, name); steps.pop(); s.p = 1; k[safeName(name)] = s; }
      const node = { t: "object", k, n: 1 };
      const tn = IDS.typeNames(v);
      if (tn.length) { node.tn = {}; for (const x of tn) node.tn[x] = (node.tn[x] || 0) + 1; }
      const ip = IDS.identityPair(v);
      if (ip) { steps.push(safeName(ip.idKey)); const idv = v[ip.idKey]; col.pair(pathOf(), steps, idv, v[ip.createdKey], typeof idv === "string" ? "string" : "number"); steps.pop(); }
      return node;
    }
    return { t: typeof v, n: 1 };
  };
  const shape = walk(value, 0, null);
  col.finalize(shape);
  if (budget.truncated) shape.truncated = true;
  return shape;
}

// Object keys that are data (IDs, e-mails, dates) rather than field names.
function mapKind(keys) {
  if (keys.length < 5) return null;
  const idLike = keys.filter((k) => /^(\d{3,}|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}|[A-Za-z0-9_-]{20,}|[^@\s]+@[^@\s]+\.[a-z]{2,}|\d{4}-\d{2}-\d{2}.*)$/i.test(k)).length;
  if (idLike / keys.length < 0.7) return null;
  return keys.every((k) => /^\d+$/.test(k)) ? "int" : keys.some((k) => /@/.test(k)) ? "email" : keys.some((k) => /^\d{4}-\d{2}-\d{2}/.test(k)) ? "date" : "id";
}

// Field names are schema identifiers; anything token-shaped is masked.
function safeName(k) {
  const s = String(k);
  if (/^[A-Za-z_$@][\w$.:@-]{0,79}$/.test(s) && !/@.+\./.test(s) && !(s.length >= 20 && /\d/.test(s) && /[a-z]/i.test(s))) return s;
  return "[key:len=" + s.length + "]";
}

function mergeShapes(a, b) {
  if (!a) return b; if (!b) return a;
  if (a.t === "union" || b.t === "union" || a.t !== b.t) {
    const members = [].concat(a.t === "union" ? a.of : [a], b.t === "union" ? b.of : [b]);
    const byT = new Map();
    for (const m of members) byT.set(m.t, byT.has(m.t) ? mergeShapes(byT.get(m.t), m) : m);
    const of = Array.from(byT.values());
    return of.length === 1 ? of[0] : { t: "union", of, n: (a.n || 1) + (b.n || 1) };
  }
  const n = (a.n || 1) + (b.n || 1);
  switch (a.t) {
    case "object": {
      const k = {};
      for (const name of new Set(Object.keys(a.k).concat(Object.keys(b.k)))) {
        const x = a.k[name], y = b.k[name];
        const m = x && y ? mergeShapes(x, y) : Object.assign({}, x || y);
        m.p = (x ? x.p || 1 : 0) + (y ? y.p || 1 : 0);
        k[name] = m;
      }
      return IDS.mergeAnnotations({ t: "object", k, n }, a, b);
    }
    case "map": return { t: "map", keyKind: a.keyKind === b.keyKind ? a.keyKind : "mixed", size: Math.max(a.size, b.size), of: mergeShapes(a.of, b.of), n };
    case "array": return { t: "array", of: mergeShapes(a.of, b.of), len: Math.max(a.len, b.len), n };
    case "string": {
      const out = { t: "string", f: a.f === b.f ? a.f : "mixed:" + Array.from(new Set(String(a.f).replace(/^mixed:/, "").split("|").concat(String(b.f).replace(/^mixed:/, "").split("|")))).sort().join("|"), len: Math.max(a.len, b.len), n };
      if (a.fps || b.fps) out.fps = Array.from(new Set((a.fps || []).concat(b.fps || []))).slice(0, MAX_FPS + 1);
      return IDS.mergeAnnotations(out, a, b);
    }
    case "number": {
      const out = { t: "number", int: a.int && b.int, mag: Math.max(a.mag, b.mag), big: a.big || b.big || undefined, n };
      if (a.fps || b.fps) out.fps = Array.from(new Set((a.fps || []).concat(b.fps || []))).slice(0, MAX_FPS + 1);
      return IDS.mergeAnnotations(out, a, b);
    }
    default: return { t: a.t, n };
  }
}

// Structure only: keys, types, nesting (formats / lengths / counts excluded),
// so two responses with the same schema hash identically.
function structure(s) {
  if (!s) return null;
  switch (s.t) {
    case "object": return { o: Object.keys(s.k).sort().map((k) => [k, structure(s.k[k])]) };
    case "map": return { m: structure(s.of) };
    case "array": return { a: structure(s.of) };
    case "union": return { u: s.of.map(structure).sort((x, y) => JSON.stringify(x).localeCompare(JSON.stringify(y))) };
    default: return s.t;
  }
}
function shapeHash(shape) { return "sh:" + crypto.createHash("sha1").update(JSON.stringify(structure(shape))).digest("hex").slice(0, 12); }

// Flat field list: [{ path: "$.items[].id", type, format, optional, nullable, enumCardinality }]
function flattenShape(shape, opts) {
  const out = [];
  const max = (opts && opts.max) || 2000;
  const visit = (s, path, parentN) => {
    if (!s || out.length >= max) return;
    const optional = s.p != null && parentN != null ? s.p < parentN : false;
    if (s.t === "object") { if (path !== "$") out.push({ path, type: "object", optional }); for (const [k, v] of Object.entries(s.k)) visit(v, path + "." + k, s.n); return; }
    if (s.t === "map") { out.push({ path, type: "map", keyKind: s.keyKind, optional }); visit(s.of, path + "{}", null); return; }
    if (s.t === "array") { out.push({ path, type: "array", optional }); if (s.of) visit(s.of, path + "[]", null); return; }
    if (s.t === "union") {
      const types = s.of.map((x) => x.t);
      const nonNull = s.of.filter((x) => x.t !== "null");
      if (nonNull.length === 1 && types.includes("null")) { const inner = Object.assign({}, nonNull[0], { p: s.p }); visit(inner, path, parentN); const last = out[out.length - 1]; if (last && last.path === path) last.nullable = true; return; }
      out.push({ path, type: types.join("|"), optional }); return;
    }
    out.push({ path, type: s.t === "number" ? (s.int ? "integer" : "number") : s.t === "bool" ? "boolean" : s.t, format: s.f || (s.big ? "int64" : undefined), optional, enumCardinality: s.fps && s.f === "code" ? s.fps.length : undefined, idKind: s.id ? s.id.kind : undefined });
  };
  visit(shape, "$", null);
  return out;
}

module.exports = { parseJson, shapeOf, mergeShapes, shapeHash, flattenShape, stringFormat, mapKind, safeName, MAX_NODES };
