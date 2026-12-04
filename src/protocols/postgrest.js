"use strict";

// PostgREST / Supabase query-grammar decoder (v3 M4 C4). Runs on the raw URL
// and bodies in the body worker and keeps IDENTIFIERS only: table, column,
// embedded relation, foreign-key hint, function and operator names. Filter
// values, ranges, bodies and row values are never kept.
//
//   GET  /rest/v1/<table>?select=a,b,alias:c,rel!fk_name(x,y)&col=eq.v&or=(a.eq.1,b.gt.2)&order=c.desc
//   POST /rest/v1/rpc/<fn>          (function call; argument names from the body)
//   POST|PATCH /rest/v1/<table>     (insert / update / upsert; written columns from the body)
//   Content-Range: 0-24/1234        (row count when the page asked for it)
//   errors {code:"42703"|"PGRST116", message, details, hint} (code only)
//   Supabase: /storage/v1/object/<bucket>/..., /functions/v1/<name>, /auth/v1/<endpoint>

const C = require("./common");

const OPS = new Set(["eq", "neq", "gt", "gte", "lt", "lte", "like", "ilike", "match", "imatch", "in", "is", "isdistinct", "fts", "plfts", "phfts", "wfts", "cs", "cd", "ov", "sl", "sr", "nxr", "nxl", "adj", "not", "all", "any"]);
const RESERVED = new Set(["select", "order", "limit", "offset", "on_conflict", "columns", "or", "and", "not.or", "not.and", "apikey"]);
const OP_VALUE = /^(not\.)?(eq|neq|gt|gte|lt|lte|like|ilike|match|imatch|in|is|isdistinct|fts|plfts|phfts|wfts|cs|cd|ov|sl|sr|nxr|nxl|adj)(\([a-z_]{1,20}\))?(\((any|all)\))?\./;
const COL = /^[A-Za-z_][\w$]{0,62}$/;

function svcOf(u) {
  const p = u.pathname;
  let m;
  if ((m = /\/rest\/v1\/rpc\/([^/]+)\/?$/.exec(p))) return { svc: "rpc", name: m[1] };
  if ((m = /\/rest\/v1\/([^/]+)\/?$/.exec(p))) return { svc: "rest", name: m[1] };
  if ((m = /\/storage\/v1\/object\/(?:(?:public|sign|authenticated|info|list|move|copy)\/)?([^/]+)/.exec(p))) return { svc: "storage", name: m[1] };
  if ((m = /\/storage\/v1\/bucket\/?([^/]*)/.exec(p))) return { svc: "storage-bucket", name: m[1] || null };
  if ((m = /\/functions\/v1\/([^/]+)/.exec(p))) return { svc: "function", name: m[1] };
  if ((m = /\/auth\/v1\/([a-z_/]{1,40}?)\/?$/.exec(p))) return { svc: "auth", name: m[1] };
  if ((m = /\/realtime\/v1\//.exec(p))) return { svc: "realtime", name: null };
  return null;
}

function hasOpParams(u) {
  for (const [k, v] of u.searchParams) if (!RESERVED.has(k) && OP_VALUE.test(v)) return true;
  return false;
}

function sniff(meta, head) {
  const u = C.urlOf(meta.url);
  if (!u) return 0;
  const ws = [];
  const s = svcOf(u);
  if (s) ws.push(s.svc === "rest" || s.svc === "rpc" ? 0.7 : 0.6);
  if (u.searchParams.has("select")) ws.push(0.3);
  if (hasOpParams(u)) ws.push(0.4);
  const cr = C.headerOf(meta, "content-range");
  if (cr && /^(\d+-\d+|\*)\/(\d+|\*)$/.test(cr.trim())) ws.push(0.3);
  if (typeof head === "string" && /^\s*\{\s*"code"\s*:\s*"(PGRST\d{3}|[0-9A-Z]{5})"/.test(head)) ws.push(0.3);
  return C.score(ws);
}

// select grammar -> { columns: [{ rel, name, cast?, alias? }], embeds: [{ parent, name, hint?, join?, alias?, spread? }] }
function parseSelect(sel, budget) {
  const s = String(sel).slice(0, 4000);
  budget.take(s.length);
  let i = 0;
  const columns = [], embeds = [];
  const ident = () => {
    if (s[i] === '"') { const j = s.indexOf('"', i + 1); if (j < 0) throw new Error("bad quote"); const v = s.slice(i + 1, j); i = j + 1; return v; }
    const m = /^[A-Za-z_*][\w$]*/.exec(s.slice(i, i + 80));
    if (!m) throw new Error("bad select");
    i += m[0].length; return m[0];
  };
  const list = (rel, depth) => {
    if (depth > 8) throw new Error("select nesting");
    for (let guard = 0; guard < 400 && i < s.length; guard++) {
      let spread = false;
      if (s.startsWith("...", i)) { spread = true; i += 3; }
      let first = ident(), alias = null;
      if (s[i] === ":" && s[i + 1] !== ":") { i++; alias = first; first = ident(); }
      // JSON path: col->a->>b
      while (s.startsWith("->", i)) { i += s.startsWith("->>", i) ? 3 : 2; ident(); }
      let hint = null, join = null;
      while (s[i] === "!") { i++; const h = ident(); if (h === "inner" || h === "left") join = h; else hint = h; }
      if (s[i] === "." && /^\.(count|sum|avg|min|max)\(\)/.test(s.slice(i, i + 8))) { i = s.indexOf(")", i) + 1; }
      let cast = null;
      if (s.startsWith("::", i)) { i += 2; cast = ident(); }
      if (s[i] === "(") {
        i++;
        if (s[i] === ")") { i++; columns.push({ rel, name: first + "()", aggregate: true }); }
        else {
          const childRel = rel ? rel + "." + (alias || first) : alias || first;
          embeds.push({ parent: rel || "", name: first, hint, join, alias: alias || undefined, spread: spread || undefined });
          list(childRel, depth + 1);
          if (s[i] !== ")") throw new Error("unclosed embed");
          i++;
        }
      } else columns.push({ rel: rel || "", name: first, cast: cast || undefined, alias: alias || undefined });
      if (s[i] === ",") { i++; continue; }
      break;
    }
  };
  list("", 0);
  return { columns, embeds };
}

// or=(a.eq.1,and(b.gt.2,c.is.null)) -> [{ col, op }]
function parseLogic(v, budget, out, depth) {
  if (depth > 6) return;
  let s = String(v).trim().slice(0, 4000);
  budget.take(s.length);
  if (s[0] === "(" && s[s.length - 1] === ")") s = s.slice(1, -1);
  let lvl = 0, cur = "";
  const terms = [];
  for (const ch of s) { if (ch === "(") lvl++; if (ch === ")") lvl--; if (ch === "," && lvl === 0) { terms.push(cur); cur = ""; } else cur += ch; }
  if (cur) terms.push(cur);
  for (const t of terms.slice(0, 50)) {
    const m = /^(not\.)?(and|or)(\(.*\))$/.exec(t);
    if (m) { parseLogic(m[3], budget, out, depth + 1); continue; }
    const fm = /^([A-Za-z_][\w$.]{0,120}?)\.(not\.)?([a-z]{2,10})(\([a-z_]{1,20}\))?\./.exec(t);
    if (fm && OPS.has(fm[3])) out.push({ col: fm[1], op: fm[3], not: fm[2] ? true : undefined });
  }
}

function decodeQuery(u, ctx, svc) {
  const rec = { kind: "postgrest.query", service: svc.svc, table: C.ident(decodeURIComponent(svc.name || "")) || "{x}" };
  if (!/\/rest\/v1\//.test(u.pathname)) rec.generic = true;
  const filters = [], order = [];
  for (const [k, v] of u.searchParams) {
    ctx.budget.take(1);
    if (k === "select") {
      try { const r = parseSelect(v, ctx.budget); rec.columns = r.columns.slice(0, 200).map((c) => ({ rel: c.rel ? C.ident(c.rel) || "{x}" : undefined, name: c.name === "*" ? "*" : C.ident(c.name) || "{x}", cast: c.cast ? C.ident(c.cast) || undefined : undefined, alias: c.alias ? C.ident(c.alias) || undefined : undefined, aggregate: c.aggregate || undefined })); rec.embeds = r.embeds.slice(0, 60).map((e) => ({ parent: e.parent ? C.ident(e.parent) || "{x}" : undefined, name: C.ident(e.name) || "{x}", hint: e.hint ? C.ident(e.hint) || "{x}" : undefined, join: e.join || undefined, alias: e.alias ? C.ident(e.alias) || undefined : undefined, spread: e.spread })); }
      catch (e) { rec.selectError = true; }
    } else if (k === "order" || /\.order$/.test(k)) {
      for (const part of v.split(",").slice(0, 20)) { const m = /^([A-Za-z_][\w$]{0,62})(\.(asc|desc))?/.exec(part); if (m) order.push({ col: m[1], rel: /\.order$/.test(k) ? C.ident(k.slice(0, -6)) || undefined : undefined, dir: m[3] || undefined }); }
    } else if (k === "or" || k === "and" || /^(not\.)?(or|and)$/.test(k) || /\.(or|and)$/.test(k)) {
      const out = []; parseLogic(v, ctx.budget, out, 0);
      for (const f of out) filters.push({ col: C.ident(f.col) || "{x}", op: f.op, not: f.not, logic: true });
    } else if (k === "on_conflict") rec.onConflict = v.split(",").map((x) => C.ident(x.trim()) || "{x}").slice(0, 10);
    else if (k === "columns") rec.columnsParam = v.split(",").map((x) => C.ident(x.trim().replace(/"/g, "")) || "{x}").slice(0, 60);
    else if (k === "limit" || k === "offset" || /\.(limit|offset)$/.test(k)) rec.paged = true;
    else if (!RESERVED.has(k)) {
      const m = OP_VALUE.exec(v);
      if (m && /^[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*)*$/.test(k) && k.length <= 120) filters.push({ col: C.ident(k) || "{x}", op: m[2], not: m[1] ? true : undefined });
    }
  }
  if (filters.length) rec.filters = filters.slice(0, 60);
  if (order.length) rec.order = order;
  return rec;
}

function decode(input, ctx) {
  const meta = input.meta || {};
  const u = C.urlOf(meta.url);
  if (!u) return { records: [] };
  const svc = svcOf(u) || (hasOpParams(u) || u.searchParams.has("select") ? { svc: "rest", name: u.pathname.split("/").filter(Boolean).pop() || null } : null);
  if (!svc) return { records: [] };
  const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf-8") : "";
  const method = String(meta.method || "GET").toUpperCase();
  const records = [];
  if (ctx.transport === "http-req") {
    const body = C.jsonParse(text, ctx.budget);
    if (svc.svc === "rpc") records.push({ kind: "postgrest.rpc", fn: C.ident(svc.name) || "{x}", args: C.keysOf(body, 60), argFields: body && typeof body === "object" ? C.fieldsOf(body, 40) : undefined, method });
    else if (svc.svc === "rest") {
      const rows = Array.isArray(body) ? body : body && typeof body === "object" ? [body] : [];
      const cols = new Set();
      for (const r of rows.slice(0, 50)) for (const k of C.keysOf(r, 80)) cols.add(k);
      records.push({ kind: "postgrest.write", table: C.ident(decodeURIComponent(svc.name || "")) || "{x}", method, rows: rows.length, columns: Array.from(cols).slice(0, 120), fields: rows[0] ? C.fieldsOf(rows[0], 60) : undefined });
    }
    return { records, stats: { units: 1 } };
  }
  // http-body: URL grammar + response facts.
  let rec;
  if (svc.svc === "rest") rec = decodeQuery(u, ctx, svc);
  else if (svc.svc === "rpc") { rec = decodeQuery(u, ctx, svc); rec.kind = "postgrest.rpc"; rec.fn = rec.table; delete rec.table; }
  else rec = { kind: "supabase.service", service: svc.svc, name: svc.name ? C.ident(decodeURIComponent(svc.name)) || "{x}" : undefined };
  rec.method = method;
  rec.status = meta.status || undefined;
  const cr = C.headerOf(meta, "content-range");
  if (cr) { const m = /^(\d+)-(\d+)\/(\d+|\*)$|^\*\/(\d+|\*)$/.exec(cr.trim()); if (m) { const tot = m[3] || m[4]; if (tot && tot !== "*") rec.total = Number(tot); if (m[1] != null) rec.rangeRows = Number(m[2]) - Number(m[1]) + 1; } }
  const body = /json/i.test(meta.mime || "") || /^\s*[[{]/.test(text.slice(0, 4)) ? C.jsonParse(text, ctx.budget) : undefined;
  if (body && !Array.isArray(body) && typeof body === "object" && typeof body.code === "string" && ("message" in body || "hint" in body || "details" in body)) {
    const code = body.code;
    if (/^PGRST\d{3}$/.test(code)) rec.errorCode = code;
    else if (/^[0-9A-Z]{5}$/.test(code)) rec.sqlstate = "SQLSTATE_" + code;
    // Undefined column / relation messages name the identifier the page asked for.
    const msg = typeof body.message === "string" ? body.message.slice(0, 300) : "";
    const m = /^column ([A-Za-z_][\w$]{0,62})\.([A-Za-z_][\w$]{0,62}) does not exist$/.exec(msg) || /^column "?([A-Za-z_][\w$]{0,62})"? of relation "?([A-Za-z_][\w$]{0,62})"? does not exist$/.exec(msg);
    if (m) rec.rejectedColumn = /^column [A-Za-z_][\w$]*\./.test(msg) ? { table: m[1], column: m[2] } : { table: m[2], column: m[1] };
    if (/^Could not find a relationship between '([A-Za-z_][\w$]{0,62})' and '([A-Za-z_][\w$]{0,62})'/.test(msg)) { const mm = /'([A-Za-z_][\w$]{0,62})' and '([A-Za-z_][\w$]{0,62})'/.exec(msg); rec.rejectedRelation = { from: mm[1], to: mm[2] }; }
  } else if (Array.isArray(body) || (body && typeof body === "object")) {
    const rows = Array.isArray(body) ? body : [body];
    const cols = new Set(), nested = {};
    for (const r of rows.slice(0, 50)) {
      if (!r || typeof r !== "object" || Array.isArray(r)) continue;
      for (const k of C.keysOf(r, 120)) {
        cols.add(k);
        const v = r[k];
        const inner = Array.isArray(v) ? v.find((x) => x && typeof x === "object") : v && typeof v === "object" ? v : null;
        if (inner && Object.keys(nested).length < 30) { nested[k] = nested[k] || new Set(); for (const kk of C.keysOf(inner, 80)) nested[k].add(kk); }
      }
    }
    rec.rows = rows.length;
    rec.respColumns = Array.from(cols).slice(0, 150);
    const ne = Object.entries(nested).map(([k, s]) => ({ rel: k, columns: Array.from(s).slice(0, 80) }));
    if (ne.length) rec.respNested = ne;
    if (rows[0] && typeof rows[0] === "object" && !Array.isArray(rows[0])) rec.fields = C.fieldsOf(rows[0], 80);
  }
  records.push(rec);
  return { records, stats: { units: 1 } };
}

module.exports = { id: "postgrest", version: 1, transports: ["http-body", "http-req"], sniff, decode, parseSelect, parseLogic };
