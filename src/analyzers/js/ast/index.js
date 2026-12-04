"use strict";

// "AST islands" stage (v3 M5 A1). Runs inside the parse worker on the raw
// script text (memory only) and returns VALUE-FREE facts: request
// templates, methods, parameter / body key names, GraphQL operations and
// types. Never evaluates code.
//
//   1. Whole-file parse (acorn, ecmaVersion latest, module -> script
//      fallback) when the file fits maxBytes; the parse is interruptible
//      (deadline checked from acorn's onToken hook).
//   2. Islands otherwise (truncated / unparseable / too large): from each
//      anchor hit, the nearest preceding webpack module function or function /
//      variable declaration is parsed with parseExpressionAt (max 256 KB per
//      island, 2,000 islands per file).
//   3. decode.js walks the AST(s) under the same deadline; a hit records
//      status "partial" (what was found is kept).
// The vendored parser failing verification = status "not-determined"
// (the tokenizer path still produced its results).

const { loadParser } = require("./vendor-acorn");
const { analyzeAst } = require("./decode");
const OBF = require("./obfuscator");
const { mayPublishIdentifier } = require("../../../redact/publish");
const { redactRef } = require("../extractors");

const DEFAULTS = { maxBytes: 12 * 1024 * 1024, islandBytes: 256 * 1024, maxIslands: 2000, msPerMb: 400, minMs: 2000 };
const ANCHOR = /fetch\(|axios|\.(?:get|post|put|patch|delete)\(|method\s*:|\bquery\s+[A-Z_]|\bmutation\s+[A-Z_]|operationKind|OperationDefinition|baseURL|relativeUrl|\burl\s*:/g;

class Deadline extends Error {}

function parseWhole(acorn, text, deadline) {
  let n = 0;
  const onToken = () => { if ((++n & 4095) === 0 && Date.now() > deadline) throw new Deadline("time budget"); };
  const base = { ecmaVersion: "latest", allowHashBang: true, allowReturnOutsideFunction: true, allowImportExportEverywhere: true, allowAwaitOutsideFunction: true, onToken };
  try { return { ast: acorn.parse(text, Object.assign({ sourceType: "module" }, base)), mode: "module" }; }
  catch (e) {
    if (e instanceof Deadline) throw e;
    n = 0;
    try { return { ast: acorn.parse(text, Object.assign({ sourceType: "script" }, base)), mode: "script" }; }
    catch (e2) { if (e2 instanceof Deadline) throw e2; return { ast: null, error: String(e2.message || e2).slice(0, 80) }; }
  }
}

// Island starts preceding `pos` (nearest first): webpack module functions
// (`12345:function(e,t,n){`, `12345:(e,t,n)=>{`, `12345(e,t,n){`), function
// declarations / expressions, and variable initializers.
const HEADERS = /(?:[{,]\s*(\d{1,9})\s*:\s*(function\s*\(|\([\w$,\s]{0,40}\)\s*=>|[\w$]{1,3}\s*=>))|(?:[{,]\s*\d{1,9}(\([\w$,\s]{0,40}\)\s*\{))|(\bfunction\s*[\w$]*\s*\()|(?:\b(?:const|let|var)\s+[\w$]{1,60}\s*=\s*(?=[[{(`"'\w$]))/g;
function islandStarts(text, pos, maxBack) {
  const from = Math.max(0, pos - maxBack);
  const win = text.slice(from, pos);
  const out = [];
  HEADERS.lastIndex = 0;
  let m, k = 0;
  while ((m = HEADERS.exec(win)) && k++ < 5000) {
    let start, wrap = null;
    if (m[2]) start = from + m.index + m[0].length - m[2].length;
    else if (m[3]) { start = from + m.index + m[0].length - m[3].length; wrap = "function"; }
    else if (m[4]) start = from + m.index + m[0].length - m[4].length;
    else start = from + m.index + m[0].length;
    out.push({ start, wrap });
  }
  return out.reverse().slice(0, 4);
}

function parseIslands(acorn, text, deadline, o) {
  const islands = [];
  const covered = [];
  let hits = 0, failed = 0;
  ANCHOR.lastIndex = 0;
  let m;
  while ((m = ANCHOR.exec(text))) {
    if (Date.now() > deadline) throw new Deadline("time budget");
    hits++;
    const pos = m.index;
    if (covered.some((c) => pos >= c[0] && pos < c[1])) continue;
    if (islands.length >= o.maxIslands) break;
    let ok = false;
    for (const s of islandStarts(text, pos, o.islandBytes)) {
      // The island is parsed from its own slice (positions are island-relative;
      // acorn counts lines before a non-zero start, which is O(file)).
      const pre = s.wrap || "";
      const src = pre + text.slice(s.start, s.start + o.islandBytes);
      try {
        const node = acorn.parseExpressionAt(src, 0, { ecmaVersion: "latest", allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
        const end = s.start + node.end - pre.length;
        if (end <= pos) continue;
        islands.push({ type: "Program", body: [{ type: "ExpressionStatement", expression: node, start: node.start, end: node.end }], start: node.start, end: node.end, sourceType: "script" });
        covered.push([s.start, end]);
        ok = true;
        break;
      } catch (e) { /* try the next candidate */ }
    }
    if (!ok) { failed++; covered.push([pos, pos + 64]); }
    ANCHOR.lastIndex = Math.max(ANCHOR.lastIndex, pos + 1);
  }
  return { islands, hits, failed };
}

const pubId = (s) => typeof s === "string" && mayPublishIdentifier(s) && s.length <= 80;
const pubKey = (s) => typeof s === "string" && /^[A-Za-z_$][\w$.-]{0,60}$/.test(s) && mayPublishIdentifier(s);

// Template through the shared URL redaction; `{name}` placeholders (names
// that pass the identifier gate) are shielded so they survive it.
function redactTemplate(t) {
  const names = [];
  const shielded = String(t).replace(/\{([A-Za-z_$][\w$]{0,60})\}/g, (m, n) => {
    if (!pubKey(n)) return "{EXPR}";
    names.push(n);
    return "{q" + (names.length - 1) + "}";
  });
  return redactRef(shielded).replace(/\{q(\d{1,3})\}/g, (m, i) => "{" + (names[Number(i)] || "EXPR") + "}");
}

// Value-free, redacted result for the journal.
function publishable(r) {
  const api = [];
  for (const e of r.api) {
    let template = e.template;
    try { template = redactTemplate(template); } catch (x) { template = "[unparseable]"; }
    const rec = { method: e.method, methodVia: e.methodVia, template, kind: e.kind, via: String(e.via || "").slice(0, 80), sites: e.sites };
    if (e.host) rec.host = String(e.host).slice(0, 120);
    if (e.base) { try { rec.base = /^\{[\w]+\}$/.test(e.base) ? (pubKey(e.base.slice(1, -1)) ? e.base : "{base}") : redactTemplate(String(e.base)); } catch (x) { rec.base = "{base}"; } }
    if (e.query.length) rec.query = e.query.filter(pubKey);
    if (e.pathParams.length) rec.pathParams = e.pathParams.filter(pubKey);
    if (e.body) rec.body = e.body.kind === "object" ? { kind: "object", keys: (e.body.keys || []).filter((k) => k === "..." || pubKey(k)) } : { kind: /^(expr|form)$/.test(e.body.kind) ? e.body.kind : "expr" };
    if (e.errors.length) rec.errors = e.errors.filter((x) => /^\d{3}$/.test(x));
    if (e.op && pubId(e.op)) rec.op = e.op;
    if (e.mediaType && /^[a-z]+\/[\w.+-]{1,60}$/i.test(e.mediaType)) rec.mediaType = e.mediaType;
    api.push(rec);
  }
  const gql = r.gql.filter((g) => g.name === "(anonymous)" || pubId(g.name)).map((g) => {
    const x = { type: g.type, name: g.name, sources: g.sources };
    const vars = g.vars.filter((v) => pubId(v.name) && /^[[\]!\w?]{1,80}$/.test(v.type || "?"));
    if (vars.length) x.vars = vars;
    const root = g.root.filter(pubId); if (root.length) x.root = root;
    const sp = g.spreads.filter(pubId); if (sp.length) x.spreads = sp;
    if (g.on && pubId(g.on)) x.on = g.on;
    if (g.persisted) x.persisted = true;
    return x;
  });
  const typeFields = {};
  for (const [t, fs] of Object.entries(r.typeFields)) if (pubId(t)) { const f = fs.filter(pubId); if (f.length) typeFields[t] = f; }
  return { api, gql, types: r.types.filter(pubId), typeFields, opNames: r.opNames.filter(pubId), persisted: r.persisted, stats: r.stats };
}

// One script text -> value-free facts. opts: { budgetMs, maxBytes, truncated, url }
function analyzeText(text, opts) {
  const o = Object.assign({}, DEFAULTS);
  for (const [k, v] of Object.entries(opts || {})) if (v !== undefined) o[k] = v; // an absent task field keeps the default
  const t0 = Date.now();
  const src = String(text || "");
  const mb = src.length / 1048576;
  const fileMs = Math.max(o.minMs, Math.round(o.msPerMb * mb));
  const budgetMs = Math.max(0, Math.min(o.budgetMs != null ? o.budgetMs : fileMs, fileMs));
  const deadline = t0 + budgetMs;
  const base = { v: 1, bytes: src.length, budgetMs };
  const P = o.parser || loadParser();
  if (!P.ok) return Object.assign(base, { status: "not-determined", reason: "vendored parser unavailable: " + P.reason, ms: Date.now() - t0 });
  if (budgetMs <= 0) return Object.assign(base, { status: "skipped", reason: "scan AST time budget exhausted", ms: 0 });
  base.parser = P.version;
  let asts = [], mode = null, islands = null, parseError = null;
  try {
    if (src.length <= o.maxBytes && !o.truncated) {
      const w = parseWhole(P.acorn, src, deadline);
      if (w.ast) { asts = [w.ast]; mode = w.mode; } else parseError = w.error;
      // obfuscator.io string arrays (D12): analyze the decoded shadow source.
      if (w.ast && OBF.looksObfuscated(src)) {
        const d = OBF.deobfuscate(src, w.ast, P.walk, { deadline: Math.min(deadline, Date.now() + Math.max(1000, budgetMs / 3)) });
        if (d) {
          base.deobfuscated = { status: d.status, variant: d.variant, rotation: d.rotation || null, strings: d.strings, replaced: d.replaced };
          if (d.text) { const w2 = parseWhole(P.acorn, d.text, deadline); if (w2.ast) asts = [w2.ast]; else base.deobfuscated.status = "reparse-failed"; }
        }
      }
    }
    if (!asts.length) {
      const isl = parseIslands(P.acorn, src, deadline, o);
      asts = isl.islands; mode = "islands"; islands = { parsed: isl.islands.length, anchors: isl.hits, failed: isl.failed };
    }
  } catch (e) {
    if (!(e instanceof Deadline)) return Object.assign(base, { status: "failed", reason: String(e && e.message || e).slice(0, 120), ms: Date.now() - t0 });
    return Object.assign(base, { status: "partial", reason: "time budget hit while parsing (" + budgetMs + " ms)", ms: Date.now() - t0, api: [], gql: [], types: [], typeFields: {}, opNames: [], persisted: 0 });
  }
  // Merge the walks of all islands into one result.
  let merged = null;
  const stats = { nodes: 0, descriptors: 0, calls: 0, wrapperCalls: 0, wrappers: 0, exportMethods: 0, unresolved: 0, gqlDocs: 0, budget: null };
  for (const ast of asts) {
    const r = analyzeAst(ast, { walk: P.walk, deadline });
    for (const k of Object.keys(stats)) if (typeof r.stats[k] === "number") stats[k] += r.stats[k];
    if (r.stats.budget) stats.budget = r.stats.budget;
    if (!merged) merged = r;
    else {
      merged.api = merged.api.concat(r.api); merged.gql = merged.gql.concat(r.gql);
      merged.types = Array.from(new Set(merged.types.concat(r.types)));
      for (const [t, f] of Object.entries(r.typeFields)) merged.typeFields[t] = Array.from(new Set((merged.typeFields[t] || []).concat(f)));
      merged.opNames = Array.from(new Set(merged.opNames.concat(r.opNames))); merged.persisted += r.persisted;
    }
    if (stats.budget) break;
  }
  merged = merged || { api: [], gql: [], types: [], typeFields: {}, opNames: [], persisted: 0 };
  merged.stats = stats;
  const pub = publishable(merged);
  const status = stats.budget ? "partial" : mode === "islands" ? "islands" : "parsed";
  return Object.assign(base, { status, mode, islands, parseError, reason: stats.budget ? "time budget hit while decoding (" + budgetMs + " ms); partial results kept" : (mode === "islands" ? (o.truncated ? "body truncated at the capture cap" : src.length > o.maxBytes ? "file over " + o.maxBytes + " bytes" : "whole-file parse failed" + (parseError ? " (" + parseError + ")" : "")) : null), ms: Date.now() - t0 }, pub);
}

// Worker op "ast": { text, url, budgetMs, maxBytes, truncated }
function runAstTask(t) {
  try { return analyzeText(t.text, { budgetMs: t.budgetMs, maxBytes: t.maxBytes, truncated: !!t.truncated }); }
  catch (e) { return { v: 1, status: "failed", reason: String(e && e.message || e).slice(0, 120) }; }
}

module.exports = { analyzeText, runAstTask, publishable, redactTemplate, islandStarts, DEFAULTS };
