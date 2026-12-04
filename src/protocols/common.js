"use strict";

// Shared helpers for the protocol decoders (v3 M4). Pure, bounded, no
// Electron, no I/O. Everything returned here is value-free: identifiers that
// pass publish.mayPublishIdentifier, templated topics, format classes,
// counts, or per-run keyed fingerprints.
//
//   ident(s)              identifier or null (schema / event / table names)
//   nameOf(s)             identifier or "[ident:len=N]"
//   fp(value, key)        per-run keyed fingerprint "hmac-sha256:<24 hex>"
//   jsonParse(text, b)    JSON.parse with an op-budget charge; undefined on error
//   tpl(str)              templated topic / path: { s: [segments], j: [separator char codes] }
//                         (the record sanitizer rejects "{id}" inside a string and a
//                         leading "/", so templates travel as segment arrays)
//   tplString(t)          back to "room:{id}" / "/user/{id}/queue"
//   fieldsOf(value, max)  compact value-free field list [{ p: [keys], t, f?, n? }]
//   score(ws)             1 - prod(1 - w)

const crypto = require("crypto");
const { mayPublishIdentifier, looksPersonalOrSecret } = require("../redact/publish");
const shapes = require("./shapes");

const FALLBACK_KEY = crypto.randomBytes(32);

function ident(s, max) {
  if (typeof s !== "string") return null;
  const v = s.trim();
  if (!v || v.length > (max || 80)) return null;
  if (!mayPublishIdentifier(v)) return null;
  if (/@/.test(v) || /^eyJ/.test(v)) return null;
  return v;
}
function nameOf(s) {
  if (s == null) return null;
  return ident(String(s)) || "[ident:len=" + String(s).length + "]";
}

// Event / method / table names published from traffic: an identifier that
// does not look like data (IDs, e-mails, dates, tokens, free text).
function eventName(s) {
  const v = ident(s, 64);
  if (!v) return null;
  if (/\s/.test(v)) {
    // "chat message": up to four plain words; prose and personal data are not names.
    if (!/^[A-Za-z][\w.:-]{0,30}(?: [A-Za-z][\w.:-]{0,30}){1,3}$/.test(v) || /\d{3,}/.test(v)) return null;
    return v;
  }
  if (looksPersonalOrSecret(v) && !/^[A-Za-z][\w.:-]*$/.test(v)) return null;
  return v;
}

function fp(value, key) {
  const k = key ? Buffer.from(String(key), "hex") : FALLBACK_KEY;
  return "hmac-sha256:" + crypto.createHmac("sha256", k.length ? k : FALLBACK_KEY).update("rs.proto/1|").update(String(value)).digest("hex").slice(0, 24);
}

function jsonParse(text, budget) {
  if (text == null) return undefined;
  const s = String(text);
  if (budget) budget.take(Math.ceil(s.length / 4) + 1);
  if (!/^\s*[[{"\d\-tfn]/.test(s.slice(0, 16))) return undefined;
  try { return JSON.parse(s); } catch (e) { return undefined; }
}

const ID_SEG = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{12,}|[A-Za-z0-9_-]{20,}|[A-Za-z]*\d[A-Za-z\d]*\d[A-Za-z\d]*)$/i;
function isIdSegment(seg) {
  const s = String(seg);
  if (!s) return false;
  if (ID_SEG.test(s)) {
    // short words with one or two digits stay literal (v1, v2, utf8, oauth2, h264)
    if (/^[a-z]{1,8}\d{1,2}$/i.test(s) || /^v\d{1,3}$/i.test(s)) return false;
    return true;
  }
  if (/^[^@\s]+@[^@\s]+$/.test(s)) return true;
  return looksPersonalOrSecret(s);
}

// Template one topic / destination / path: ID-like segments -> {id}; any
// segment that is not a publishable identifier -> {x}.
const TPL_SEP = /[:/.]/;
function tpl(str, opts) {
  const s = String(str == null ? "" : str).slice(0, 300);
  const maxSegs = (opts && opts.maxSegs) || 24;
  const segs = [], seps = [];
  let cur = "", sep = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (TPL_SEP.test(c)) { segs.push(cur); seps.push(sep); cur = ""; sep = c.charCodeAt(0); if (segs.length >= maxSegs) break; }
    else cur += c;
  }
  if (segs.length < maxSegs) { segs.push(cur); seps.push(sep); }
  const out = { s: [], j: [] };
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    let v;
    if (seg === "") v = "";
    else if (isIdSegment(seg)) v = "{id}";
    else {
      // "private-App" / "user-17": a trailing numeric part is an ID too.
      const m = /^([A-Za-z][\w$-]*?)([-_])(\d+)$/.exec(seg);
      if (m && ident(m[1])) v = m[1] + m[2] + "{id}";
      else v = ident(seg) && !/[{}]/.test(seg) ? seg : "{x}";
    }
    out.s.push(v === "" ? "{empty}" : v); out.j.push(seps[i]);
  }
  return out;
}
function tplString(t) {
  if (!t) return null;
  if (typeof t === "string") return t;
  if (!Array.isArray(t.s)) return null;
  let out = "";
  for (let i = 0; i < t.s.length; i++) {
    const seg = t.s[i] === "{empty}" ? "" : /^\[value:/.test(String(t.s[i])) ? "{x}" : String(t.s[i]);
    out += (t.j && t.j[i] ? String.fromCharCode(t.j[i]) : "") + seg;
  }
  return out;
}

// Compact value-free field list of a JSON value (key paths, types, formats).
// Array elements: segment "{items}"; ID-keyed maps: "{map}".
function fieldsOf(value, max) {
  const limit = max || 60;
  let sh;
  try { sh = shapes.shapeOf(value); } catch (e) { return []; }
  const out = [];
  const typeOf = (n) => (n.t === "number" ? (n.int ? "integer" : "number") : n.t === "bool" ? "boolean" : n.t);
  const visit = (n, path, depth) => {
    if (!n || out.length >= limit || depth > 6) return;
    if (n.t === "union") {
      const nonNull = n.of.filter((x) => x.t !== "null");
      if (nonNull.length === 1) { const e = out.length; visit(nonNull[0], path, depth); if (out[e]) out[e].n = true; return; }
      out.push({ p: path, t: "union" }); return;
    }
    if (n.t === "object") {
      if (path.length) out.push({ p: path, t: "object" });
      for (const [k, v] of Object.entries(n.k || {})) { if (/^\[key:/.test(k)) continue; visit(v, path.concat(k), depth + 1); }
      return;
    }
    if (n.t === "map") { out.push({ p: path, t: "map" }); visit(n.of, path.concat("{map}"), depth + 1); return; }
    if (n.t === "array") { out.push({ p: path, t: "array" }); if (n.of) visit(n.of, path.concat("{items}"), depth + 1); return; }
    const e = { p: path, t: typeOf(n) };
    if (n.f && !/^mixed/.test(n.f) && n.f !== "empty") e.f = n.f;
    if (n.t === "string" && n.f && /^mixed/.test(n.f)) e.f = "mixed";
    out.push(e);
  };
  visit(sh, [], 0);
  return out;
}

function keysOf(v, max) {
  if (!v || typeof v !== "object" || Array.isArray(v)) return [];
  const keys = Object.keys(v);
  if (shapes.mapKind(keys)) return ["{map}"];
  const out = [];
  for (const k of keys.slice(0, max || 30)) { const s = shapes.safeName(k); if (!/^\[key:/.test(s) && ident(s)) out.push(s); }
  return out;
}

function score(ws) { let p = 1; for (const w of ws) p *= 1 - Math.max(0, Math.min(1, w || 0)); return Math.round((1 - p) * 1000) / 1000; }

function urlOf(u) { try { return new URL(String(u)); } catch (e) { return null; } }
function headerOf(meta, name) {
  const h = (meta && meta.headers) || {};
  if (h[name] != null) return String(h[name]);
  const k = Object.keys(h).find((x) => x.toLowerCase() === name);
  return k ? String(h[k]) : null;
}
function kindOf(v) {
  if (v === null || v === undefined) return "null";
  if (Array.isArray(v)) return "array";
  if (typeof v === "number") return Number.isInteger(v) ? "int" : "float";
  if (typeof v === "boolean") return "boolean";
  return typeof v;
}
// Model / version ids such as "claude-3-5-sonnet-20241022": the trailing date
// stamp is split off so the identifier passes the record sanitizer.
function modelId(s) {
  if (typeof s !== "string" || s.length > 100) return null;
  const v = s.trim();
  if (ident(v)) return { id: v };
  const m = /^([A-Za-z][\w.:/-]{0,70}?)-?(\d{6,8})$/.exec(v);
  if (m && ident(m[1])) return { id: m[1], stamp: Number(m[2]) };
  const m2 = /^([A-Za-z][\w.:/-]{0,70}?)-(\d{4}-\d{2}-\d{2})$/.exec(v);
  if (m2 && ident(m2[1])) return { id: m2[1], date: m2[2].replace(/-/g, "") * 1 };
  return null;
}
function modelString(m) { if (!m) return null; if (typeof m === "string") return m; return m.id + (m.stamp ? "-" + m.stamp : m.date ? "-" + String(m.date).replace(/^(\d{4})(\d{2})(\d{2})$/, "$1-$2-$3") : ""); }

module.exports = { ident, nameOf, eventName, fp, jsonParse, tpl, tplString, isIdSegment, fieldsOf, keysOf, score, urlOf, headerOf, kindOf, modelId, modelString };
