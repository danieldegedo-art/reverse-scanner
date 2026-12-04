"use strict";

// tRPC v10 / v11 decoder (v3 M4 C4): procedure names from the URL
// (/api/trpc/post.byId,user.me?batch=1), value-free input shapes (GET
// ?input= or the POST body) incl. superjson type annotations, and per
// procedure the result shape or the error code / HTTP status / zod field
// names. Inputs, outputs and messages are never kept.

const C = require("./common");

const PROC = /^[A-Za-z_$][\w$-]{0,60}(\.[A-Za-z_$][\w$-]{0,60}){0,8}$/;

function procsOf(u) {
  const m = /\/trpc\/([^/?#]+)\/?$/.exec(u.pathname);
  if (!m) return null;
  let s = m[1];
  try { s = decodeURIComponent(s); } catch (e) {}
  const list = s.split(",").slice(0, 50);
  if (!list.length || !list.every((p) => PROC.test(p))) return null;
  return list;
}

function sniff(meta, head) {
  const u = C.urlOf(meta.url);
  if (!u) return 0;
  const ws = [];
  if (procsOf(u)) ws.push(0.6);
  if (u.searchParams.get("batch") === "1") ws.push(0.3);
  if (typeof head === "string" && /^\s*\[?\s*\{\s*"(result|error)"\s*:\s*\{/.test(head)) ws.push(0.4);
  return C.score(ws);
}

// superjson: { json, meta: { values: { "a.b": ["Date"] | "Date" } } }
function inputInfo(v) {
  if (v === undefined) return {};
  const j = v && typeof v === "object" && !Array.isArray(v) && "json" in v ? v.json : v;
  const out = { inputKind: C.kindOf(j) };
  if (j && typeof j === "object") out.inputFields = C.fieldsOf(j, 40);
  const meta = v && typeof v === "object" && v.meta && typeof v.meta === "object" ? v.meta : null;
  if (meta && meta.values && typeof meta.values === "object") {
    const types = new Set();
    const walk = (x, d) => { if (d > 4) return; if (typeof x === "string") { if (/^[A-Za-z][\w]{0,20}$/.test(x)) types.add(x); } else if (Array.isArray(x)) x.slice(0, 20).forEach((y) => walk(y, d + 1)); else if (x && typeof x === "object") Object.values(x).slice(0, 40).forEach((y) => walk(y, d + 1)); };
    walk(meta.values, 0);
    out.superjson = Array.from(types).slice(0, 12);
  }
  return out;
}

function resultInfo(r) {
  if (!r || typeof r !== "object") return null;
  if (r.result && typeof r.result === "object") {
    const d = r.result.data;
    const j = d && typeof d === "object" && !Array.isArray(d) && "json" in d ? d.json : d;
    const out = { ok: true, outputKind: C.kindOf(j) };
    if (j && typeof j === "object") out.outputFields = C.fieldsOf(j, 40);
    return out;
  }
  if (r.error && typeof r.error === "object") {
    const e = r.error.json && typeof r.error.json === "object" ? r.error.json : r.error;
    const data = e.data && typeof e.data === "object" ? e.data : {};
    const out = { ok: false };
    if (typeof data.code === "string" && /^[A-Z_]{2,40}$/.test(data.code)) out.errorCode = data.code;
    if (typeof data.httpStatus === "number") out.httpStatus = data.httpStatus;
    if (typeof e.code === "number") out.rpcCode = e.code;
    if (typeof data.path === "string" && PROC.test(data.path)) out.path = data.path;
    const z = data.zodError && typeof data.zodError === "object" ? data.zodError : null;
    if (z) { out.zod = true; if (z.fieldErrors && typeof z.fieldErrors === "object") out.zodFields = C.keysOf(z.fieldErrors, 30); }
    return out;
  }
  return null;
}

function decode(input, ctx) {
  const meta = input.meta || {};
  const u = C.urlOf(meta.url);
  const procs = u ? procsOf(u) : null;
  if (!procs) return { records: [] };
  const method = String(meta.method || "GET").toUpperCase();
  const batch = u.searchParams.get("batch") === "1";
  const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf-8") : "";
  const records = procs.map((p, i) => ({ kind: "trpc.call", proc: C.ident(p) || "{x}", type: method === "GET" ? "query" : "mutation", index: i, batch: batch || undefined }));
  if (ctx.transport === "http-req") {
    const body = C.jsonParse(text, ctx.budget);
    records.forEach((r, i) => Object.assign(r, inputInfo(batch ? body && body[String(i)] : body)));
    return { records, stats: { units: records.length } };
  }
  if (u.searchParams.has("input")) { const inp = C.jsonParse(u.searchParams.get("input"), ctx.budget); records.forEach((r, i) => Object.assign(r, inputInfo(batch ? inp && inp[String(i)] : inp))); }
  // Response: a batch array, a single object, or JSON lines (httpBatchStreamLink).
  let body = C.jsonParse(text, ctx.budget);
  if (body === undefined && /\n/.test(text)) body = text.split(/\r?\n/).filter(Boolean).slice(0, 100).map((l) => C.jsonParse(l, ctx.budget)).filter((x) => x !== undefined);
  const items = Array.isArray(body) ? body : body !== undefined ? [body] : [];
  records.forEach((r, i) => { const info = resultInfo(items[i]); if (info) Object.assign(r, info); });
  return { records, stats: { units: records.length } };
}

module.exports = { id: "trpc", version: 1, transports: ["http-body", "http-req"], sniff, decode, procsOf };
