"use strict";

// GraphQL decoder plugin (v3 M4 C1). Runs in the body worker on raw bytes.
//
// Requests (transport http-req: POST JSON, incl. batched arrays; http-body:
// the GET form, whose document / variables / extensions travel in the URL;
// ws-text: graphql-ws "subscribe" and legacy "start") -> graphql.operation
// records: operation type and name, variables (name, declared type, value-free
// input shape), selected fields with response paths, fragment conditions,
// arguments (variables / typed literal placeholders / enum identifiers),
// directives, APQ persisted-query hash (keyed fingerprint; bound = the page
// sent the document too and sha256(document) equals the hash).
//
// Responses (http-body incl. multipart/mixed incremental delivery; ws-text
// "next" / "data" / "error") -> graphql.response records: data vs errors,
// error codes, the identifiers named by validation errors ("Cannot query
// field \"x\" on type \"Y\""), and the typed response tree: per response path
// the value kinds seen, list depth, string format class and __typename values.
//
// Never kept: literal values, variable values, response values, error text.
// Never sent: anything (no introspection, no APQ hash lookups).

const crypto = require("crypto");
const gql = require("./graphql-doc");
const C = require("./common");
const { stringFormat } = require("./shapes");

const MAX_BATCH = 50, MAX_PATHS = 500, MAX_ARRAY = 25;

function looksGraphqlPath(u) { return !!u && /(^|\/)(graphql|gql|graphiql|graph|v1\/graphql|graphql\/v1|api\/graphql)(\/|$|\?)/i.test(u.pathname || ""); }

function sniff(meta, head) {
  const u = C.urlOf(meta.url);
  const h = typeof head === "string" ? head : head ? head.toString("utf-8") : "";
  const ws = [];
  if (looksGraphqlPath(u)) ws.push(0.5);
  if (/graphql/i.test(meta.mime || "")) ws.push(0.6);
  if (meta.dir === "request" || meta.transport === "http-req") {
    if (/^\s*[[{]/.test(h) && /"query"\s*:\s*"\s*(query|mutation|subscription|fragment|\{)/.test(h)) ws.push(0.7);
    else if (/"(query|operationName)"\s*:/.test(h) && /"(variables|operationName|extensions)"\s*:/.test(h)) ws.push(0.5);
    if (/"persistedQuery"\s*:/.test(h)) ws.push(0.6);
    return C.score(ws);
  }
  if (/^(ws|wss)$/.test(String(meta.wsProtocol || "")) || /graphql-(transport-)?ws/.test(String(meta.wsProtocol || ""))) ws.push(0.6);
  if (/"type"\s*:\s*"(subscribe|start|next|data|complete|error)"/.test(h) && /"(id|payload)"\s*:/.test(h)) ws.push(0.4);
  if (u && /^(GET|HEAD)?$/i.test(meta.method || "GET") && (u.searchParams.has("query") || /persistedQuery/.test(u.searchParams.get("extensions") || ""))) ws.push(0.6);
  if (/^\s*\[?\s*\{\s*"(data|errors)"\s*:/.test(h)) ws.push(0.4);
  if (/^\s*\{\s*"data"\s*:\s*\{/.test(h) && /"__typename"\s*:/.test(h)) ws.push(0.3);
  if (/multipart\/mixed/i.test(meta.mime || "") && /deferSpec|subscriptionSpec/i.test(C.headerOf(meta, "content-type") || "")) ws.push(0.6);
  return C.score(ws);
}

function sha256hex(s) { return crypto.createHash("sha256").update(String(s), "utf-8").digest("hex"); }

// One GraphQL request (object form) -> operation record (value-free).
function decodeRequest(req, ctx, src, index) {
  if (!req || typeof req !== "object" || Array.isArray(req)) return null;
  const q = typeof req.query === "string" ? req.query : null;
  const ext = req.extensions && typeof req.extensions === "object" ? req.extensions : null;
  const pq = ext && ext.persistedQuery && typeof ext.persistedQuery === "object" ? ext.persistedQuery : null;
  const hash = pq && typeof pq.sha256Hash === "string" && /^[0-9a-f]{64}$/i.test(pq.sha256Hash) ? pq.sha256Hash.toLowerCase() : null;
  const docId = typeof req.documentId === "string" ? req.documentId : typeof req.doc_id === "string" ? req.doc_id : typeof req.queryId === "string" ? req.queryId : typeof req.id === "string" && !q ? req.id : null;
  const opName = typeof req.operationName === "string" ? req.operationName : null;
  // A GET carrying only operationName (+ variables) on a GraphQL path is a
  // document-less operation the server resolves by name (allow-listed).
  const byName = !q && !hash && !docId && src === "get" && !!opName;
  if (!q && !hash && !docId && !byName) return null;
  const rec = { kind: "graphql.operation", src };
  if (index != null) rec.index = index;
  if (opName) rec.name = C.nameOf(opName);
  if (byName) { rec.persisted = true; rec.apq = { kind: "operation-name" }; }
  if (hash || docId) {
    rec.persisted = true;
    rec.apq = { fp: C.fp(hash || docId, ctx.fpKey), kind: hash ? "apq-sha256" : req.documentId ? "documentId" : req.doc_id ? "doc_id" : "id" };
    if (hash) rec.apq.bound = q ? sha256hex(q) === hash : null;
  }
  if (ext) rec.extensions = C.keysOf(ext, 12);
  if (q) {
    rec.docBytes = q.length;
    let doc;
    try { doc = gql.parse(q, ctx.budget); } catch (e) {
      if (e instanceof gql.GqlSyntaxError) rec.parseError = /not an executable/.test(e.message) ? "not-executable" : "syntax";
      else throw e;
    }
    if (doc) {
      const flat = gql.flatten(doc);
      let op = null;
      if (opName) op = flat.operations.find((o) => o.name === opName) || null;
      else if (flat.operations.length === 1) op = flat.operations[0];
      rec.ops = flat.operations.length;
      rec.literals = flat.literals;
      rec.fragmentDefs = flat.fragmentCount;
      if (!op) rec.parseError = flat.operations.length ? "operation-not-selected" : "no-operation";
      else {
        rec.op = op.op;
        if (op.name) rec.name = C.nameOf(op.name);
        else rec.anonymous = true;
        rec.roots = op.roots;
        rec.fields = op.fields;
        if (op.fragments.length) rec.fragments = op.fragments.slice(0, 60);
        if (op.directives.length) rec.directives = op.directives;
        if (op.introspection) rec.introspection = true;
        if (op.truncated) rec.truncated = true;
        rec.vars = op.vars.slice(0, 60);
      }
    }
  }
  // Variables: names and value-free input shapes only.
  const vars = req.variables && typeof req.variables === "object" && !Array.isArray(req.variables) ? req.variables : null;
  if (vars) {
    const sent = [];
    for (const k of Object.keys(vars).slice(0, 60)) {
      const nm = C.ident(k);
      if (!nm) continue;
      const v = vars[k];
      const e = { name: nm, k: C.kindOf(v) };
      if (v && typeof v === "object") e.shape = C.fieldsOf(v, 40);
      sent.push(e);
    }
    rec.varsSent = sent;
  }
  return rec;
}

// Error message -> identifiers named by the server's validation (regexes are
// anchored on fixed text and bounded; the message itself is never kept).
function readErrors(errors) {
  const out = { count: 0, codes: [], rejected: [], unknownArgs: [], unknownTypes: [], paths: [], persistedNotFound: false, validation: false };
  if (!Array.isArray(errors)) return out;
  out.count = errors.length;
  const NM = "([_A-Za-z][_0-9A-Za-z]{0,63})";
  for (const e of errors.slice(0, 40)) {
    if (!e || typeof e !== "object") continue;
    const code = e.extensions && typeof e.extensions.code === "string" ? e.extensions.code : null;
    if (code && /^[A-Za-z][A-Za-z0-9_]{1,39}$/.test(code) && !out.codes.includes(code)) out.codes.push(code);
    const msg = typeof e.message === "string" ? e.message.slice(0, 400) : "";
    if (/^PersistedQueryNotFound$|^PersistedQueryNotSupported$/.test(msg) || code === "PERSISTED_QUERY_NOT_FOUND") out.persistedNotFound = true;
    let m;
    if ((m = new RegExp('^Cannot query field "' + NM + '" on type "' + NM + '"').exec(msg))) { out.rejected.push({ field: m[1], type: m[2] }); out.validation = true; }
    else if ((m = new RegExp('^Unknown argument "' + NM + '" on field "' + NM + '\\.' + NM + '"').exec(msg))) { out.unknownArgs.push({ arg: m[1], type: m[2], field: m[3] }); out.validation = true; }
    else if ((m = new RegExp('^Unknown argument "' + NM + '" on field "' + NM + '"(?: of type "' + NM + '")?').exec(msg))) { out.unknownArgs.push({ arg: m[1], field: m[2], type: m[3] || undefined }); out.validation = true; }
    else if ((m = new RegExp('^Unknown type "' + NM + '"').exec(msg))) { out.unknownTypes.push(m[1]); out.validation = true; }
    else if (/^(Variable "\$|Field "|Fragment "|Argument "|Expected type|Syntax Error|Cannot spread fragment|Unknown fragment|Unknown directive|There can be only one)/.test(msg)) out.validation = true;
    if (code === "GRAPHQL_VALIDATION_FAILED" || code === "GRAPHQL_PARSE_FAILED") out.validation = true;
    if (Array.isArray(e.path) && out.paths.length < 20) {
      const p = e.path.filter((x) => typeof x === "string").map((x) => C.ident(x) || "{x}").slice(0, 20);
      if (p.length) out.paths.push(p);
    }
  }
  return out;
}

// Typed response tree: per response path (aliases as keys) the kinds seen,
// list depth, format class of strings, __typename values.
function typeTree(data, ctx, prefix) {
  const paths = new Map();
  let truncated = false;
  const at = (p) => {
    const k = p.join("\u0000");
    let e = paths.get(k);
    if (!e) { if (paths.size >= MAX_PATHS) { truncated = true; return null; } e = { p: p.slice(), k: [], tn: [] }; paths.set(k, e); }
    return e;
  };
  const addKind = (e, kd) => { if (!e.k.includes(kd)) e.k.push(kd); };
  const walk = (v, p, depth, listDepth) => {
    ctx.budget.take(1);
    if (depth > 40) { truncated = true; return; }
    const e = at(p); if (!e) return;
    if (listDepth > (e.arr || 0)) e.arr = listDepth;
    if (Array.isArray(v)) {
      if (!v.length) { addKind(e, "emptyList"); return; }
      for (let i = 0; i < v.length && i < MAX_ARRAY; i++) walk(v[i], p, depth + 1, listDepth + 1);
      return;
    }
    if (v === null) { addKind(e, "null"); return; }
    if (typeof v === "object") {
      addKind(e, "object");
      const keys = Object.keys(v);
      if (keys.length >= 5 && require("./shapes").mapKind(keys)) { addKind(e, "map"); return; }
      if (typeof v.__typename === "string") { const t = C.ident(v.__typename, 64); if (t && !e.tn.includes(t) && e.tn.length < 12) e.tn.push(t); }
      for (const k of keys.slice(0, 200)) {
        if (k === "__typename") continue;
        const nm = C.ident(k, 64);
        if (!nm || !/^[_A-Za-z][_0-9A-Za-z]*$/.test(nm)) continue; // GraphQL response keys are Names
        walk(v[k], p.concat(nm), depth + 1, 0);
      }
      return;
    }
    if (typeof v === "string") { addKind(e, "string"); const f = stringFormat(v); if (!e.f) e.f = f; else if (e.f !== f) e.f = "mixed"; return; }
    if (typeof v === "number") { addKind(e, Number.isInteger(v) ? "int" : "float"); return; }
    if (typeof v === "boolean") { addKind(e, "boolean"); return; }
  };
  walk(data, prefix || [], 0, 0);
  const list = Array.from(paths.values()).map((e) => { const o = { p: e.p, k: e.k }; if (e.tn.length) o.tn = e.tn; if (e.arr) o.arr = e.arr; if (e.f && e.k.includes("string")) o.f = e.f === "mixed" || /^[a-z][a-z0-9-]{0,24}$/.test(e.f) ? e.f : undefined; return o; });
  return { paths: list, truncated };
}

function decodeResult(res, ctx, index, prefix) {
  if (!res || typeof res !== "object" || Array.isArray(res)) return null;
  if (!("data" in res) && !("errors" in res) && !("incremental" in res) && !("payload" in res)) return null;
  const rec = { kind: "graphql.response" };
  if (index != null) rec.index = index;
  const body = res.payload && typeof res.payload === "object" && ("data" in res.payload || "errors" in res.payload) ? res.payload : res;
  rec.hasData = body.data !== undefined && body.data !== null;
  if (body.data === null) rec.dataNull = true;
  const er = readErrors(body.errors);
  rec.hasErrors = er.count > 0;
  if (er.count) {
    rec.errorCount = er.count;
    if (er.codes.length) rec.errorCodes = er.codes;
    if (er.rejected.length) rec.rejected = er.rejected.slice(0, 20);
    if (er.unknownArgs.length) rec.unknownArgs = er.unknownArgs.slice(0, 20);
    if (er.unknownTypes.length) rec.unknownTypes = er.unknownTypes.slice(0, 20);
    if (er.paths.length) rec.errorPaths = er.paths;
    if (er.persistedNotFound) rec.persistedNotFound = true;
    if (er.validation) rec.validationError = true;
  }
  if (rec.hasData) { const t = typeTree(body.data, ctx, prefix); rec.paths = t.paths; if (t.truncated) rec.truncated = true; }
  if (Array.isArray(res.incremental)) {
    rec.incremental = res.incremental.length;
    const extra = [];
    for (const inc of res.incremental.slice(0, 20)) {
      if (!inc || typeof inc !== "object") continue;
      const pre = Array.isArray(inc.path) ? inc.path.filter((x) => typeof x === "string").map((x) => C.ident(x) || "{x}") : [];
      if (inc.data && typeof inc.data === "object") extra.push(...typeTree(inc.data, ctx, pre).paths);
      if (Array.isArray(inc.items)) for (const it of inc.items.slice(0, 10)) extra.push(...typeTree(it, ctx, pre).paths);
      const ie = readErrors(inc.errors); if (ie.count) { rec.hasErrors = true; rec.errorCount = (rec.errorCount || 0) + ie.count; }
    }
    if (extra.length) { rec.paths = (rec.paths || []).concat(extra).slice(0, MAX_PATHS); rec.hasData = true; }
  }
  if (typeof res.hasNext === "boolean") rec.hasNext = res.hasNext;
  return rec;
}

function multipartParts(text, meta) {
  const ct = C.headerOf(meta, "content-type") || "";
  const m = /boundary="?([^";,]{1,70})"?/i.exec(ct);
  const boundary = "--" + (m ? m[1] : "-");
  const parts = [];
  let i = text.indexOf(boundary);
  while (i >= 0 && parts.length < 200) {
    const next = text.indexOf(boundary, i + boundary.length);
    const chunk = text.slice(i + boundary.length, next < 0 ? text.length : next);
    const sep = chunk.search(/\r?\n\r?\n/);
    const body = sep >= 0 ? chunk.slice(sep).trim() : chunk.trim();
    if (body && body !== "--" && /^[{[]/.test(body)) parts.push(body.replace(/\r?\n?--$/, ""));
    if (next < 0) break;
    i = next;
  }
  return parts;
}

function decodeUrl(u, ctx) {
  const sp = u.searchParams;
  if (!sp.has("query") && !sp.has("extensions") && !sp.has("documentId") && !(sp.has("operationName") && looksGraphqlPath(u))) return null;
  const req = {};
  if (sp.has("query")) req.query = sp.get("query");
  if (sp.has("operationName")) req.operationName = sp.get("operationName");
  if (sp.has("documentId")) req.documentId = sp.get("documentId");
  const vars = C.jsonParse(sp.get("variables"), ctx.budget); if (vars && typeof vars === "object") req.variables = vars;
  const ext = C.jsonParse(sp.get("extensions"), ctx.budget); if (ext && typeof ext === "object") req.extensions = ext;
  return decodeRequest(req, ctx, "get", null);
}

function decode(input, ctx) {
  const meta = input.meta || {};
  const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf-8") : "";
  const records = [];
  const stats = { units: 0 };
  const t = ctx.transport;
  if (t === "http-req") {
    const body = C.jsonParse(text, ctx.budget);
    if (Array.isArray(body)) { body.slice(0, MAX_BATCH).forEach((x, i) => { const r = decodeRequest(x, ctx, "batch", i); if (r) { r.batch = body.length; records.push(r); } }); stats.units = Math.min(body.length, MAX_BATCH); }
    else { const r = decodeRequest(body, ctx, "post", null); if (r) records.push(r); stats.units = 1; }
    if (!records.length || records.every((r) => r.parseError && !r.persisted && !r.name && !looksGraphqlPath(C.urlOf(meta.url)))) return { records: [], stats };
    return { records, stats };
  }
  if (t === "ws-text" || t === "ws-binary") {
    const msg = C.jsonParse(text, ctx.budget);
    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return { records, stats };
    const st = ctx.state || { resp: {} };
    const sid = msg.id != null ? C.fp(String(msg.id), ctx.fpKey) : null;
    if ((msg.type === "subscribe" || msg.type === "start") && msg.payload && typeof msg.payload === "object") {
      const r = decodeRequest(msg.payload, ctx, "ws", null);
      if (r) { r.sid = sid; r.wsType = msg.type; records.push(r); }
    } else if ((msg.type === "next" || msg.type === "data") && msg.payload && typeof msg.payload === "object") {
      const n = (st.resp[sid] || 0) + 1; st.resp[sid] = n;
      if (Object.keys(st.resp).length > 400) st.resp = {};
      if (n <= 4) { const r = decodeResult(msg.payload, ctx, null); if (r) { r.sid = sid; r.seq = n; records.push(r); } }
    } else if (msg.type === "error") {
      const r = decodeResult({ errors: Array.isArray(msg.payload) ? msg.payload : msg.payload && msg.payload.errors ? msg.payload.errors : [msg.payload] }, ctx, null);
      if (r) { r.sid = sid; records.push(r); }
    }
    stats.units = 1;
    return { records, stats, state: st };
  }
  // http-body: GET documents in the URL, then the response.
  const u = C.urlOf(meta.url);
  if (u && !/^POST$/i.test(meta.method || "")) { const r = decodeUrl(u, ctx); if (r && (!r.parseError || r.persisted || looksGraphqlPath(u))) records.push(r); }
  if (/multipart\/mixed/i.test(meta.mime || "")) {
    const parts = multipartParts(text, meta);
    parts.forEach((p, i) => { const v = C.jsonParse(p, ctx.budget); const r = decodeResult(v, ctx, null); if (r) { r.part = i; r.multipart = true; records.push(r); } });
    stats.units = parts.length;
    return { records, stats };
  }
  const body = C.jsonParse(text, ctx.budget);
  if (Array.isArray(body)) body.slice(0, MAX_BATCH).forEach((x, i) => { const r = decodeResult(x, ctx, i); if (r) records.push(r); });
  else { const r = decodeResult(body, ctx, null); if (r) records.push(r); }
  stats.units = records.length;
  return { records, stats };
}

module.exports = { id: "graphql", version: 1, transports: ["http-req", "http-body", "ws-text"], sniff, decode, decodeRequest, decodeResult, readErrors };
