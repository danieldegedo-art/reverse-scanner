"use strict";

// Firestore REST decoder (v3 M4 C4): collection ids, filtered / ordered /
// selected field paths and operators from documents:runQuery bodies, and
// from document responses the field names with their Firestore value types
// (stringValue, timestampValue, referenceValue -> the referenced collection,
// i.e. a foreign key). Document ids, values and project ids are never kept.

const C = require("./common");

function docPath(u) {
  const m = /\/v1(?:beta1)?\/projects\/[^/]+\/databases\/[^/]+\/documents(\/[^:]*)?(?::([A-Za-z]+))?$/.exec(u.pathname);
  if (!m) return null;
  return { path: (m[1] || "").split("/").filter(Boolean), verb: m[2] || null };
}

function sniff(meta) {
  const u = C.urlOf(meta.url);
  if (!u) return 0;
  return docPath(u) ? 0.8 : /firestore\.googleapis\.com$/.test(u.hostname) ? 0.5 : 0;
}

// alternating collection / document segments -> collection template
function collTemplate(segs) { return segs.map((s, i) => (i % 2 === 0 ? C.ident(decodeURIComponent(s)) || "{x}" : "{id}")); }
function refCollection(ref) {
  if (typeof ref !== "string") return null;
  const m = /\/documents\/(.+)$/.exec(ref);
  if (!m) return null;
  const segs = m[1].split("/");
  const coll = segs.filter((s, i) => i % 2 === 0).map((s) => C.ident(s) || "{x}");
  return coll.join(".");
}

const VALUE_TYPES = /^(nullValue|booleanValue|integerValue|doubleValue|timestampValue|stringValue|bytesValue|referenceValue|geoPointValue|arrayValue|mapValue)$/;
function docFields(fields, prefix, out, depth) {
  if (!fields || typeof fields !== "object" || depth > 4) return;
  for (const k of Object.keys(fields).slice(0, 120)) {
    if (out.length >= 150) return;
    const nm = C.ident(k);
    if (!nm) continue;
    const v = fields[k];
    if (!v || typeof v !== "object") continue;
    const type = Object.keys(v).find((t) => VALUE_TYPES.test(t));
    if (!type) continue;
    const e = { name: prefix ? prefix + "." + nm : nm, type: type.replace(/Value$/, "") };
    if (type === "referenceValue") e.ref = refCollection(v.referenceValue) || undefined;
    out.push(e);
    if (type === "mapValue" && v.mapValue && v.mapValue.fields) docFields(v.mapValue.fields, e.name, out, depth + 1);
    if (type === "arrayValue" && v.arrayValue && Array.isArray(v.arrayValue.values)) { const first = v.arrayValue.values.find((x) => x && x.mapValue); if (first) docFields(first.mapValue.fields, e.name + ".{items}", out, depth + 1); }
  }
}

function queryRec(sq, parent, ctx) {
  const rec = { kind: "firestore.query", parent: parent.length ? collTemplate(parent) : undefined };
  rec.collections = (Array.isArray(sq.from) ? sq.from : []).slice(0, 10).map((f) => ({ id: C.ident(f && f.collectionId) || "{x}", allDescendants: !!(f && f.allDescendants) || undefined }));
  const filters = [];
  const walk = (w, d) => {
    if (!w || typeof w !== "object" || d > 6 || filters.length > 40) return;
    ctx.budget.take(1);
    if (w.fieldFilter) filters.push({ field: C.ident(w.fieldFilter.field && w.fieldFilter.field.fieldPath) || "{x}", op: /^[A-Z_]{2,30}$/.test(w.fieldFilter.op || "") ? w.fieldFilter.op : undefined });
    if (w.unaryFilter) filters.push({ field: C.ident(w.unaryFilter.field && w.unaryFilter.field.fieldPath) || "{x}", op: /^[A-Z_]{2,30}$/.test(w.unaryFilter.op || "") ? w.unaryFilter.op : undefined });
    if (w.compositeFilter && Array.isArray(w.compositeFilter.filters)) w.compositeFilter.filters.forEach((x) => walk(x, d + 1));
  };
  walk(sq.where, 0);
  if (filters.length) rec.filters = filters;
  if (Array.isArray(sq.orderBy)) rec.orderBy = sq.orderBy.slice(0, 10).map((o) => C.ident(o && o.field && o.field.fieldPath) || "{x}");
  if (sq.select && Array.isArray(sq.select.fields)) rec.select = sq.select.fields.slice(0, 60).map((f) => C.ident(f && f.fieldPath) || "{x}");
  if (sq.limit != null) rec.limited = true;
  return rec;
}

function decode(input, ctx) {
  const meta = input.meta || {};
  const u = C.urlOf(meta.url);
  const dp = u && docPath(u);
  if (!dp) return { records: [] };
  const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf-8") : "";
  const body = C.jsonParse(text, ctx.budget);
  const records = [];
  if (ctx.transport === "http-req") {
    if (body && body.structuredQuery) records.push(queryRec(body.structuredQuery, dp.path, ctx));
    else if (body && body.structuredAggregationQuery && body.structuredAggregationQuery.structuredQuery) records.push(Object.assign(queryRec(body.structuredAggregationQuery.structuredQuery, dp.path, ctx), { aggregation: true }));
    else if (body && Array.isArray(body.writes)) records.push({ kind: "firestore.write", writes: body.writes.length, collections: Array.from(new Set(body.writes.map((w) => { const n = w && w.update && w.update.name; const m = typeof n === "string" ? /\/documents\/(.+)$/.exec(n) : null; return m ? collTemplate(m[1].split("/")).filter((x, i) => i % 2 === 0).join(".") : null; }).filter(Boolean))).slice(0, 20) });
    return { records, stats: { units: records.length } };
  }
  // Responses: runQuery arrays, single documents, lists, batchGet.
  const docs = [];
  const pushDoc = (d) => { if (d && typeof d === "object" && typeof d.name === "string" && docs.length < 100) docs.push(d); };
  if (Array.isArray(body)) for (const x of body.slice(0, 200)) { if (x && x.document) pushDoc(x.document); else if (x && x.found) pushDoc(x.found); }
  else if (body && Array.isArray(body.documents)) body.documents.slice(0, 200).forEach(pushDoc);
  else if (body && typeof body.name === "string" && body.fields) pushDoc(body);
  const byColl = new Map();
  for (const d of docs) {
    const m = /\/documents\/(.+)$/.exec(d.name);
    if (!m) continue;
    const segs = m[1].split("/");
    const coll = collTemplate(segs.length % 2 === 0 ? segs.slice(0, -1) : segs).filter((x, i) => i % 2 === 0).join(".");
    const fields = [];
    docFields(d.fields, "", fields, 0);
    const e = byColl.get(coll) || { kind: "firestore.docs", collection: coll, count: 0, fields: [] };
    e.count++;
    for (const f of fields) if (!e.fields.some((x) => x.name === f.name && x.type === f.type) && e.fields.length < 150) e.fields.push(f);
    byColl.set(coll, e);
  }
  for (const e of byColl.values()) records.push(e);
  if (!records.length && dp.path.length) records.push({ kind: "firestore.path", collection: collTemplate(dp.path).filter((x, i) => i % 2 === 0).join("."), verb: dp.verb ? C.ident(dp.verb) || undefined : undefined, status: meta.status || undefined });
  return { records, stats: { units: docs.length } };
}

module.exports = { id: "firestore", version: 1, transports: ["http-req", "http-body"], sniff, decode };
