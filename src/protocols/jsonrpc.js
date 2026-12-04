"use strict";

// JSON-RPC 2.0 decoder (v3 M4 C4), incl. batches and the Odoo call_kw
// convention: method names (and Odoo model / ORM method / requested field
// names) from request bodies, result shape or error code from responses.
// Request and response are joined by a per-run keyed fingerprint of the id.

const C = require("./common");

function sniff(meta, head) {
  const h = typeof head === "string" ? head : "";
  const ws = [];
  if (/"jsonrpc"\s*:\s*"2\.0"/.test(h)) ws.push(0.8);
  if (/\/(jsonrpc|json-rpc|rpc)\/?$/i.test((C.urlOf(meta.url) || {}).pathname || "")) ws.push(0.3);
  if (/\/web\/dataset\/call_kw/.test(meta.url || "")) ws.push(0.6);
  return C.score(ws);
}

function callRec(o, ctx, index, u) {
  if (!o || typeof o !== "object" || Array.isArray(o) || typeof o.method !== "string") return null;
  const rec = { kind: "jsonrpc.call", method: C.eventName(o.method) || "{x}", index };
  if (o.id != null) rec.id = C.fp(String(o.id), ctx.fpKey); else rec.notification = true;
  const p = o.params;
  rec.params = Array.isArray(p) ? "positional" : p && typeof p === "object" ? "named" : p === undefined ? "none" : C.kindOf(p);
  if (Array.isArray(p)) rec.paramCount = p.length;
  else if (p && typeof p === "object") rec.paramKeys = C.keysOf(p, 40);
  // Odoo: /web/dataset/call_kw[/<model>/<method>] {params:{model, method, args, kwargs}}
  if (p && typeof p === "object" && !Array.isArray(p) && typeof p.model === "string" && typeof p.method === "string") {
    rec.odoo = { model: C.ident(p.model) || "{x}", method: C.ident(p.method) || "{x}" };
    const kw = p.kwargs && typeof p.kwargs === "object" ? p.kwargs : null;
    if (kw) {
      rec.odoo.kwargs = C.keysOf(kw, 30);
      const f = Array.isArray(kw.fields) ? kw.fields : kw.specification && typeof kw.specification === "object" ? Object.keys(kw.specification) : null;
      if (f) rec.odoo.fields = f.filter((x) => typeof x === "string").map((x) => C.ident(x) || "{x}").slice(0, 80);
    }
  }
  return rec;
}

function resultRec(o, ctx, index) {
  if (!o || typeof o !== "object" || Array.isArray(o) || !("result" in o || "error" in o)) return null;
  const rec = { kind: "jsonrpc.result", index, ok: !o.error };
  if (o.id != null) rec.id = C.fp(String(o.id), ctx.fpKey);
  if (o.error && typeof o.error === "object") {
    if (typeof o.error.code === "number") rec.errorCode = o.error.code;
    const d = o.error.data;
    if (d && typeof d === "object" && typeof d.name === "string" && /^[a-z_]+(\.[a-z_]+)+\.[A-Z]\w+$/.test(d.name)) rec.errorClass = d.name; // Odoo exception class
  } else { rec.resultKind = C.kindOf(o.result); if (o.result && typeof o.result === "object") rec.resultFields = C.fieldsOf(Array.isArray(o.result) ? o.result.find((x) => x && typeof x === "object") || {} : o.result, 40); }
  return rec;
}

function decode(input, ctx) {
  const meta = input.meta || {};
  const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf-8") : "";
  const body = C.jsonParse(text, ctx.budget);
  const items = Array.isArray(body) ? body.slice(0, 50) : body !== undefined ? [body] : [];
  const records = [];
  const u = C.urlOf(meta.url);
  items.forEach((o, i) => {
    if (!o || typeof o !== "object") return;
    if (o.jsonrpc !== "2.0" && !(u && /call_kw/.test(u.pathname))) return;
    const r = ctx.transport === "http-req" ? callRec(o, ctx, i, u) : resultRec(o, ctx, i);
    if (r) records.push(r);
  });
  return { records, stats: { units: items.length } };
}

module.exports = { id: "jsonrpc", version: 1, transports: ["http-req", "http-body"], sniff, decode };
