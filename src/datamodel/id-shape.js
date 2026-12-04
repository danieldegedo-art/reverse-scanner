"use strict";

// ID and serialization annotations of the shape digest (v3 M6). Runs inside
// the body worker while src/protocols/shapes.js walks a raw JSON value. Raw
// IDs, decoded times and generator nodes live only in the collector (memory,
// one body); finalize() attaches VALUE-FREE summaries to the shape:
//
//   leaf.id = {
//     n      occurrences of ID values at this path in the body
//     d      distinct values in the body (exact; merged: max)
//     kind   field-level kind (decodeId kinds; "snowflake-<layout>",
//            "prefixed:<p>", "spanner-bitrev", "mixed", "unknown")
//     k      { kind: count } per value
//     ty     { TypeName: count } types embedded in the IDs (Relay, GID,
//            TypeID prefix, vendor catalog) - schema identifiers
//     vnd    { vendor: count } external system of record (prefix catalog)
//     fp     bottom-64 per-run keyed fingerprints (HMAC, 48 bits, sorted)
//     m      { "YYYY-MM": count } creation months; only when the body holds
//            >= 3 distinct time-bearing IDs at this path (never one record)
//     wk     distinct generator nodes (snowflake worker, ObjectId process,
//            UUIDv1 MAC) - a lower bound, merged: max
//     amb    [layouts] when a snowflake layout is ambiguous
//     sv     epoch/shift solver result from (id, created_at) pairs
//     vol    opt-in volume estimate (src/datamodel/estimate.js)
//   }
//   string leaves may also carry: tg (timestamp grammar counts), tz0, sc
//   (decimal scales), cur / ck (cursor kind and key names), db / cn / tbl
//   (database error grammar, constraint and table names), ec (error codes).
//   object nodes may carry tn ({ TypeName: count } from __typename, JSON:API
//   type, @type, Stripe-style object, ...).

const crypto = require("crypto");
const D = require("./id-decode");
const { tankEstimate } = require("./estimate");
const { mayPublishIdentifier, looksPersonalOrSecret } = require("../redact/publish");

const SKETCH = 64;
const MAX_VALS = 400;
const MAX_SLOTS = 300;

const ID_NAME_EXACT = /^(id|_id|uuid|guid|uid|pk|@id|nodeId|node_id|objectId|object_id|id_str|ID|Id)$/;
const ID_NAME_SUFFIX = /(_id|_ids|_uuid|_uuids|_pk|_id_str)$|[a-z0-9](Id|Ids|ID|IDs|Uuid|UUID)$/;
function isIdName(name) { const s = String(name || ""); return s.length <= 64 && (ID_NAME_EXACT.test(s) || ID_NAME_SUFFIX.test(s)); }
const IDENT_KEYS = ["id", "_id", "uuid", "pk", "@id", "nodeId", "guid", "ID", "Id"];
const CREATED_KEY = /^(created_?at|createdAt|inserted_?at|insertedAt|created|date_?created|dateCreated|creation_?time|creationTime|created_?on|createdOn|created_?time|createdTime)$/;
const TIME_NAME = /(_at|At|_on|_time|Time|_date|Date|^created|^updated|^timestamp|^ts)$/;

const monthOf = (ms) => { const d = new Date(ms); return d.getUTCFullYear() + "-" + String(d.getUTCMonth() + 1).padStart(2, "0"); };
const safeIdent = (s) => typeof s === "string" && /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/.test(s) && mayPublishIdentifier(s) && !looksPersonalOrSecret(s);
function bump(map, k, n) { if (k == null) return; if (!(k in map) && Object.keys(map).length >= 40) return; map[k] = (map[k] || 0) + (n || 1); }

function rawDigits(v) {
  if (v && typeof v === "object" && v.digits) return v.digits;
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return String(v);
  if (typeof v === "string" && /^\d{1,20}$/.test(v)) return v;
  return null;
}
function normalize(raw, d) {
  if (d.inner) return /^\d{1,20}$/.test(d.inner) ? String(BigInt(d.inner)) : d.inner;
  if (d.digits) return String(BigInt(d.digits));
  const s = String(raw);
  return /^[0-9a-f-]+$/i.test(s) ? s.toLowerCase() : s;
}
function parseCreated(v) {
  if (typeof v === "number" && Number.isFinite(v)) return v > 1e12 ? v : v > 1e9 ? v * 1000 : null;
  if (typeof v !== "string" || v.length > 40) return null;
  const m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?(?:[.,]\d{1,9})?)(Z|[+-]\d{2}:?\d{2}| ?UTC)?$/.exec(v);
  if (!m) return null;
  const zone = !m[3] ? "Z" : /UTC/.test(m[3]) ? "Z" : m[3].length === 5 ? m[3].slice(0, 3) + ":" + m[3].slice(3) : m[3];
  const t = Date.parse(m[1] + "T" + m[2].replace(",", ".").replace(/(\.\d{3})\d+/, "$1") + zone);
  return Number.isFinite(t) ? t : null;
}

// ---------------------------------------------------------------- collector
function createCollector(opts) {
  const o = opts || {};
  const key = o.key ? Buffer.from(String(o.key), "hex") : null;
  const now = o.now || Date.now();
  const acc = new Map();
  let dropped = 0;
  const slot = (path, steps, t) => {
    const k = t + "@" + path;
    let a = acc.get(k);
    if (!a) { if (acc.size >= MAX_SLOTS) { dropped++; return null; } a = { path, steps: steps.slice(), t, vals: [], pairs: [] }; acc.set(k, a); }
    return a;
  };
  const fp = (norm) => crypto.createHmac("sha256", key).update("rs.id/1|" + norm).digest("hex").slice(0, 12);

  return {
    // One leaf value. Returns true when it was collected as an identifier.
    see(path, steps, name, v) {
      const isNum = typeof v === "number" || (v && typeof v === "object" && v.digits);
      if (isNum) {
        if (!isIdName(name)) return false;
        const dg = rawDigits(v); if (dg == null) return false;
        const a = slot(path, steps, "number"); if (!a || a.vals.length >= MAX_VALS) return true;
        const d = D.decodeId({ digits: dg }, { now });
        a.vals.push({ norm: normalize(dg, d), d });
        return true;
      }
      if (typeof v !== "string" || v.length < 1 || v.length > 256) return false;
      const named = isIdName(name);
      if (/^\d{1,20}$/.test(v) && !named) return false;
      const d = D.decodeId(v, { now });
      if (!named && d.kind === "unknown" && !d.prefixCand) return false;
      const a = slot(path, steps, "string"); if (!a || a.vals.length >= MAX_VALS) return true;
      a.vals.push({ norm: normalize(v, d), d });
      return true;
    },
    // (ID, created_at) pair of one record, for the epoch / shift solver.
    pair(path, steps, idValue, created, t) {
      const dg = rawDigits(idValue); if (dg == null || dg.length < 10) return;
      const ms = parseCreated(created); if (ms == null) return;
      const a = slot(path, steps, t); if (!a || a.pairs.length >= MAX_VALS) return;
      a.pairs.push([dg, ms]);
    },
    finalize(shape) {
      for (const a of acc.values()) {
        const node = nodeAt(shape, a.steps, a.t);
        if (!node || !a.vals.length) continue;
        node.id = summarize(a, { key, fp, now, idVolume: !!o.idVolume });
      }
      acc.clear();
      return { dropped };
    },
  };
}

// The shape node at a path ("." member / "[]" array element / "{}" map value).
function pick(n, t) { return !n ? null : n.t === t ? n : n.t === "union" ? (n.of || []).find((x) => x.t === t) || null : null; }
function nodeAt(shape, steps, leafType) {
  let n = shape;
  for (const st of steps) {
    if (st === "[]") { n = pick(n, "array"); n = n && n.of; }
    else if (st === "{}") { n = pick(n, "map"); n = n && n.of; }
    else { n = pick(n, "object"); n = n && n.k ? n.k[st] : null; }
    if (!n) return null;
  }
  return pick(n, leafType);
}

function summarize(a, ctx) {
  const vals = a.vals;
  const distinct = new Map();
  for (const v of vals) if (!distinct.has(v.norm)) distinct.set(v.norm, v.d);
  const out = { n: vals.length, d: distinct.size, k: {} };
  // Snowflake layout: decided for the FIELD (all values plausible), by the
  // solver when (id, created_at) pairs exist.
  const snow = Array.from(distinct.values()).filter((d) => d.kind === "snowflake");
  let layout = null, sv = null;
  if (snow.length) {
    const counts = {};
    for (const d of snow) for (const L of d.layouts) counts[L.id] = (counts[L.id] || 0) + 1;
    const cands = Object.keys(counts).filter((id) => counts[id] >= Math.max(1, 0.95 * snow.length));
    if (a.pairs.length >= 8) sv = D.solveEpoch(a.pairs, { now: ctx.now });
    if (sv && sv.layout !== "custom" && cands.includes(sv.layout)) layout = sv.layout;
    else if (sv && sv.layout === "custom") layout = "custom";
    else if (cands.length === 1 && snow.length >= 3) layout = cands[0];
    else out.amb = cands.slice(0, 7);
  }
  // Spanner bit-reversed positive sequences.
  const bigDigits = Array.from(distinct.values()).filter((d) => d.digits && d.digits.length >= 13).map((d) => d.digits);
  const spanner = bigDigits.length >= 5 && bigDigits.length === distinct.size && D.isBitReversedSequence(bigDigits);
  // Unknown vendor prefixes: promoted only when the field agrees.
  const pc = {};
  for (const d of distinct.values()) if (d.prefixCand) pc[d.prefixCand] = (pc[d.prefixCand] || 0) + 1;
  const topPc = Object.entries(pc).sort((x, y) => y[1] - x[1])[0];
  const promoted = topPc && topPc[1] >= 3 && topPc[1] >= 0.8 * distinct.size && topPc[0].length <= 16 && safeIdent(topPc[0]) ? topPc[0] : null;

  const ty = {}, vnd = {}, nodes = new Set(), times = [];
  const kindOf = (d) => {
    if (spanner && d.digits) return "spanner-bitrev";
    if (d.kind === "snowflake") return layout ? "snowflake-" + layout : "snowflake";
    if (d.kind === "unknown" && d.prefixCand && d.prefixCand === promoted) return "prefixed:" + promoted;
    if (d.kind === "prefixed") return "prefixed";
    return d.kind;
  };
  for (const v of vals) bump(out.k, kindOf(v.d));
  for (const d of distinct.values()) {
    const kd = kindOf(d);
    if (d.type && safeIdent(d.type)) bump(ty, d.type);
    if (d.vendor) bump(vnd, d.vendor);
    let t = null;
    if (/^snowflake-/.test(kd)) {
      if (layout === "custom" && sv) { const n = BigInt(d.digits); t = Number(n >> BigInt(sv.shift)) * sv.unit + sv.epoch; }
      else { const L = d.layouts.find((x) => x.id === layout); if (L) { t = L.time; if (L.node != null) nodes.add(L.node); } }
    } else if (kd === "prefixed:" + promoted && d.innerTime != null) t = d.innerTime;
    else if (d.time != null && !/^(unknown|mixed)$/.test(kd)) t = d.time;
    if (t != null) times.push(t);
    if (d.node != null && !/^snowflake/.test(kd) && !(d.randomNode)) nodes.add(d.node);
  }
  const top = Object.entries(out.k).sort((x, y) => y[1] - x[1])[0];
  out.kind = top && top[1] >= 0.8 * vals.length ? top[0] : "mixed";
  if (Object.keys(ty).length) out.ty = ty;
  if (Object.keys(vnd).length) out.vnd = vnd;
  if (promoted) out.px = promoted;
  if (nodes.size) out.wk = nodes.size;
  if (times.length >= 3) { out.m = {}; for (const t of times) bump(out.m, monthOf(t)); }
  if (sv) out.sv = { shift: sv.shift, unit: sv.unit, layout: sv.layout, epochMonth: sv.epochMonth || undefined, madMs: sv.madMs, n: sv.n };
  if (ctx.key) out.fp = Array.from(new Set(Array.from(distinct.keys()).map(ctx.fp))).sort().slice(0, SKETCH);
  if (ctx.idVolume && out.kind === "int") {
    const ints = Array.from(distinct.values()).map((d) => Number(d.digits)).filter((x) => Number.isSafeInteger(x));
    out.vol = tankEstimate(ints);
  }
  return out;
}

// ---------------------------------------------------------------- objects
// Type-name discriminators of one raw object (identifier-checked values).
function typeNames(obj) {
  const out = [];
  const add = (v) => { if (safeIdent(v) && out.length < 4) out.push(v); };
  const has = (k) => Object.prototype.hasOwnProperty.call(obj, k);
  if (typeof obj.__typename === "string") add(obj.__typename);
  if (typeof obj["@type"] === "string") add(obj["@type"].replace(/^.*[/#]/, ""));
  else if (Array.isArray(obj["@type"])) for (const x of obj["@type"].slice(0, 2)) if (typeof x === "string") add(x.replace(/^.*[/#]/, ""));
  const hasId = has("id") || has("_id");
  if (hasId && typeof obj.object === "string") add(obj.object);
  if (has("id") && typeof obj.type === "string" && (has("attributes") || has("relationships") || Object.keys(obj).length === 2)) add(obj.type);
  if (typeof obj.kind === "string" && /^[a-z]{2,30}#[a-zA-Z]{2,40}$/.test(obj.kind)) add(obj.kind.split("#")[1]);
  if (has("_id") && typeof obj._type === "string") add(obj._type);
  if (has("id") && typeof obj.resourceType === "string") add(obj.resourceType);
  if (typeof obj["@odata.type"] === "string") add(obj["@odata.type"].replace(/^.*[.#]/, ""));
  if (has("pk") && has("fields") && typeof obj.model === "string" && /^[a-z_]+\.[a-z_]+$/.test(obj.model)) add(obj.model.split(".")[1]);
  return out;
}
// Identity key of a raw object and its created-at sibling (solver pairs).
function identityPair(obj) {
  let idKey = null;
  for (const k of IDENT_KEYS) if (Object.prototype.hasOwnProperty.call(obj, k) && obj[k] != null && typeof obj[k] !== "boolean") { idKey = k; break; }
  if (!idKey) return null;
  for (const k of Object.keys(obj).slice(0, 200)) if (CREATED_KEY.test(k)) return { idKey, createdKey: k };
  return null;
}

// ---------------------------------------------------------------- string facts
const TS = /^\d{4}-\d{2}-\d{2}([T ])\d{2}:\d{2}(:\d{2})?(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2}| ?UTC)?$/;
const CURSOR_KEY = /^(cursor|next_?cursor|nextCursor|prev_?cursor|prevCursor|end_?cursor|endCursor|start_?cursor|startCursor|after|before|next_?page_?token|nextPageToken|page_?token|pageToken|continuation(_?token)?|continuationToken|scroll_?id|_scroll_id|next|previous|prev|next_?link|nextLink|next_?marker|nextMarker|marker)$/;
const ERR_KEY = /^(message|detail|details|error|hint|error_?message|errorMessage|msg|description|reason|title)$/i;
const PG_CODES = new Set(["23505", "23503", "23502", "23514", "23P01", "42P01", "42703", "42883", "22P02", "40001", "40P01", "42501", "57014"]);
const DB_PATTERNS = [
  // [engine, regex, groups: { cn: index, tbl: index }]
  ["postgresql", /violates (?:foreign key|unique|check|not-null|exclusion) constraint "([A-Za-z_][A-Za-z0-9_$]{0,62})"(?: on table "([A-Za-z_][A-Za-z0-9_$]{0,62})")?/, { cn: 1, tbl: 2 }],
  ["postgresql", /(?:insert or update on|update or delete on) table "([A-Za-z_][A-Za-z0-9_$]{0,62})"/, { tbl: 1 }],
  ["postgresql", /\b(?:duplicate key value violates|relation "[A-Za-z0-9_.]{1,63}" does not exist|syntax error at or near|PG::[A-Z][A-Za-z]{1,40}|ERROR: {1,2}column "[A-Za-z0-9_]{1,63}" does not exist)/, {}],
  ["mysql", /a foreign key constraint fails \(`[A-Za-z0-9_$]{1,64}`\.`([A-Za-z0-9_$]{1,64})`, CONSTRAINT `([A-Za-z0-9_$]{1,64})` FOREIGN KEY \(`[A-Za-z0-9_$]{1,64}`\) REFERENCES `([A-Za-z0-9_$]{1,64})`/, { tbl: 1, cn: 2, ref: 3 }],
  ["mysql", /\bDuplicate entry '[^']{0,256}' for key '([A-Za-z0-9_.$]{1,128})'/, { cn: 1 }],
  ["mysql", /\b(?:You have an error in your SQL syntax|ER_[A-Z_]{3,40}\b)/, {}],
  ["sqlite", /\b(?:UNIQUE|FOREIGN KEY|NOT NULL|CHECK) constraint failed(?:: ([A-Za-z0-9_]{1,64})\.[A-Za-z0-9_]{1,64})?/, { tbl: 1 }],
  ["sqlserver", /\b(?:Violation of (?:PRIMARY|UNIQUE) KEY constraint '([A-Za-z0-9_]{1,128})'|statement conflicted with the (?:FOREIGN KEY|REFERENCE) constraint "([A-Za-z0-9_]{1,128})")/, { cn: 1, cn2: 2 }],
  ["prisma", /\bUnique constraint failed on the (?:fields|constraint): \(?`([A-Za-z0-9_]{1,64})`|\bForeign key constraint (?:failed|violated) on the field: `([A-Za-z0-9_]{1,64})`/, { cn: 1, cn2: 2 }],
  ["mongodb", /\bE11000 duplicate key error(?: collection: [A-Za-z0-9_-]{1,60}\.([A-Za-z0-9_-]{1,60}))?(?: index: ([A-Za-z0-9_.$-]{1,120}))?/, { tbl: 1, cn: 2 }],
];

function b64text(s) {
  if (!/^[A-Za-z0-9+/_-]{4,600}={0,2}$/.test(s)) return null;
  let t; try { t = Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf-8"); } catch (e) { return null; }
  return /^[\x20-\x7e]{2,}$/.test(t) ? t : null;
}
function jsonKeys(t) {
  try { const j = JSON.parse(t); if (j && typeof j === "object" && !Array.isArray(j)) return { obj: true, keys: Object.keys(j).filter((k) => mayPublishIdentifier(k) && k.length <= 40).slice(0, 8) }; if (Array.isArray(j)) return { arr: true, keys: [] }; } catch (e) {}
  return null;
}
function cursorKind(v) {
  if (/^(https?:\/\/|\/|\?)/.test(v)) {
    let names = [];
    try { const u = new URL(v, "https://x.invalid"); names = Array.from(new Set(Array.from(u.searchParams.keys()))).filter((k) => mayPublishIdentifier(k) && k.length <= 40).slice(0, 8); } catch (e) {}
    return { kind: "url", keys: names };
  }
  if (/^\d{1,12}$/.test(v)) return { kind: "offset-int", keys: [] };
  if (/^\s*[{[]/.test(v)) { const j = jsonKeys(v); if (j) return { kind: j.obj ? "json" : "json-array", keys: j.keys }; }
  const t = b64text(v);
  if (t) {
    if (/^arrayconnection:\d{1,12}$/.test(t)) return { kind: "relay-offset", keys: [] };
    const j = jsonKeys(t);
    if (j && j.obj) return { kind: j.keys.includes("_pointsToNextItems") ? "laravel-cursor" : "base64-json", keys: j.keys };
    if (j && j.arr) return { kind: "base64-json-array", keys: [] };
    const es = D.decodeEsScroll(v); if (es) return { kind: "es-scroll", keys: [] };
    return { kind: "base64-text", keys: [] };
  }
  return { kind: "opaque", keys: [] };
}

// Annotations of one string leaf (value-free). name = the member key.
function stringFacts(name, v) {
  const out = {};
  const s = String(v);
  if (s.length <= 40) {
    const m = TS.exec(s);
    if (m) {
      const z = m[4] == null ? "" : /UTC/.test(m[4]) ? "UTC" : m[4] === "Z" ? "Z" : /^[+-]00:?00$/.test(m[4]) ? (m[4].includes(":") ? "+00:00" : "+0000") : (m[4].includes(":") ? "+hh:mm" : "+hhmm");
      out.tg = { [(m[1] === "T" ? "T" : "S") + (m[3] ? m[3].length : 0) + z + (m[2] ? "" : "-nosec")]: 1 };
      if (m[3] && /0$/.test(m[3])) out.tz0 = 1;
    }
    const dm = /^-?\d{1,20}\.(\d{1,12})$/.exec(s);
    if (dm) out.sc = { [String(dm[1].length)]: 1 };
  }
  if (CURSOR_KEY.test(String(name || "")) && s.length >= 1 && s.length <= 4096) {
    const c = cursorKind(s);
    out.cur = { [c.kind]: 1 };
    if (c.keys.length) out.ck = c.keys;
  }
  if (ERR_KEY.test(String(name || "")) && s.length <= 4096 && s.length >= 8) {
    const db = {}, cn = [], tbl = [];
    for (const [engine, re, g] of DB_PATTERNS) {
      const m = re.exec(s);
      if (!m) continue;
      db[engine] = 1;
      for (const gi of [g.cn, g.cn2]) if (gi && m[gi] && mayPublishIdentifier(m[gi]) && !cn.includes(m[gi])) cn.push(m[gi]);
      for (const gi of [g.tbl, g.ref]) if (gi && m[gi] && mayPublishIdentifier(m[gi]) && !tbl.includes(m[gi])) tbl.push(m[gi]);
    }
    if (Object.keys(db).length) { out.db = db; if (cn.length) out.cn = cn.slice(0, 8); if (tbl.length) out.tbl = tbl.slice(0, 8); }
  }
  if (/^(code|sql_?state|sqlState|error_?code|errorCode)$/i.test(String(name || "")) && s.length <= 12) {
    if (/^PGRST\d{3}$/.test(s)) out.ec = { [s]: 1 };
    else if (/^P[1-3]\d{3}$/.test(s)) out.ec = { ["prisma:" + s]: 1 };
    else if (PG_CODES.has(s)) out.ec = { ["sqlstate:" + s]: 1 };
  }
  return Object.keys(out).length ? out : null;
}
// Annotations of one number leaf: epoch timestamps under time-named keys.
function numberFacts(name, v) {
  if (typeof v !== "number" || !Number.isInteger(v) || !TIME_NAME.test(String(name || ""))) return null;
  if (v >= 1e12 && v < 1e13) return { tg: { "epoch-ms": 1 } };
  if (v >= 1e9 && v < 1e10) return { tg: { "epoch-s": 1 } };
  return null;
}

// ---------------------------------------------------------------- merge
function sumMaps(a, b) { if (!a) return b ? Object.assign({}, b) : undefined; if (!b) return Object.assign({}, a); const o = Object.assign({}, a); for (const [k, v] of Object.entries(b)) bump(o, k, v); return o; }
function unionList(a, b, cap) { if (!a && !b) return undefined; return Array.from(new Set((a || []).concat(b || []))).slice(0, cap || 8); }
function mergeIdInfo(a, b) {
  if (!a) return b; if (!b) return a;
  const k = sumMaps(a.k, b.k);
  const total = Object.values(k).reduce((x, y) => x + y, 0);
  const top = Object.entries(k).sort((x, y) => y[1] - x[1])[0];
  const out = { n: a.n + b.n, d: Math.max(a.d || 0, b.d || 0), k, kind: a.kind === b.kind ? a.kind : top && top[1] >= 0.8 * total ? top[0] : "mixed" };
  const ty = sumMaps(a.ty, b.ty); if (ty) out.ty = ty;
  const vnd = sumMaps(a.vnd, b.vnd); if (vnd) out.vnd = vnd;
  if (a.px || b.px) out.px = a.px === b.px || !b.px ? a.px : !a.px ? b.px : undefined;
  if (a.fp || b.fp) out.fp = Array.from(new Set((a.fp || []).concat(b.fp || []))).sort().slice(0, SKETCH);
  const m = sumMaps(a.m, b.m); if (m) out.m = m;
  if (a.wk || b.wk) out.wk = Math.max(a.wk || 0, b.wk || 0);
  if (a.amb || b.amb) out.amb = unionList(a.amb, b.amb, 7);
  if (a.sv || b.sv) out.sv = !a.sv ? b.sv : !b.sv ? a.sv : (a.sv.n >= b.sv.n ? a.sv : b.sv);
  if (a.vol || b.vol) out.vol = !a.vol ? b.vol : !b.vol ? a.vol : ((a.vol.k || 0) >= (b.vol.k || 0) ? a.vol : b.vol);
  return out;
}
// Annotation fields shared by string / number / object nodes.
function mergeAnnotations(out, a, b) {
  for (const f of ["tg", "sc", "cur", "db", "ec", "tn"]) { const m = sumMaps(a[f], b[f]); if (m) out[f] = m; }
  if (a.tz0 || b.tz0) out.tz0 = (a.tz0 || 0) + (b.tz0 || 0);
  for (const f of ["ck", "cn", "tbl"]) { const l = unionList(a[f], b[f], 8); if (l) out[f] = l; }
  if (a.id || b.id) out.id = mergeIdInfo(a.id, b.id);
  return out;
}

module.exports = { createCollector, nodeAt, typeNames, identityPair, stringFacts, numberFacts, cursorKind, mergeIdInfo, mergeAnnotations, isIdName, parseCreated, SKETCH, IDENT_KEYS, CREATED_KEY };
