"use strict";

// Bounded GraphQL document parser (pure, no dependencies). Parses the
// executable documents a client ships (queries, mutations, subscriptions,
// fragments) into value-free summaries: operation names, variable names and
// TYPES, root fields, fragment type conditions and the fields selected on
// each named type. Argument VALUES are never kept (they are replaced by
// "$lit"); names only. Used by the tokenizer extractors (strings) and the AST
// stage (strings, Relay `params.text`). Never executes or sends anything.
//
//   isGqlDocStart(text)            cheap test: starts like a document
//   parseDocument(text, opts)      -> { defs: [...], errors, truncated, tokens }
//     def (operation): { kind: "operation", type, name, vars: [{ name, type }],
//                        root: [field], spreads: [fragment], directives: [] }
//     def (fragment):  { kind: "fragment", type: "fragment", name, on, root,
//                        spreads }
//     plus .typeFields: { TypeName: [field, ...] } (fragments / inline
//     fragments on a named type; operation roots on Query/Mutation/Subscription)

const MAX_TOKENS = 40000;
const MAX_DEPTH = 40;
const NAME = /[_A-Za-z][_0-9A-Za-z]*/y;
const NUM = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

function isGqlDocStart(text) {
  return /^\s*(?:#[^\n]{0,400}\n\s*){0,20}(query|mutation|subscription|fragment)\s+[_A-Za-z]/.test(String(text || "").slice(0, 4000));
}

// GraphQL lexer: [{ t: "name"|"punct"|"num"|"str", v }]. Bounded.
function lex(src, maxTokens) {
  const s = String(src);
  const out = [];
  let i = 0;
  const n = s.length;
  while (i < n) {
    if (out.length >= maxTokens) return { tokens: out, truncated: true };
    const c = s.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13 || c === 44 || c === 0xfeff) { i++; continue; } // whitespace and commas
    if (c === 35) { const j = s.indexOf("\n", i); i = j === -1 ? n : j + 1; continue; } // # comment
    if (c === 34) { // string / block string
      if (s.startsWith('"""', i)) { const j = s.indexOf('"""', i + 3); i = j === -1 ? n : j + 3; out.push({ t: "str" }); continue; }
      let j = i + 1;
      while (j < n && s.charCodeAt(j) !== 34 && s.charCodeAt(j) !== 10) j += s.charCodeAt(j) === 92 ? 2 : 1;
      i = j + 1; out.push({ t: "str" }); continue;
    }
    if (c === 46 && s.startsWith("...", i)) { out.push({ t: "punct", v: "..." }); i += 3; continue; }
    if ("!$&()=:@[]{}|".indexOf(s[i]) !== -1) { out.push({ t: "punct", v: s[i] }); i++; continue; }
    NAME.lastIndex = i;
    let m = NAME.exec(s);
    if (m) { out.push({ t: "name", v: m[0] }); i += m[0].length; continue; }
    NUM.lastIndex = i;
    m = NUM.exec(s);
    if (m && m[0].length) { out.push({ t: "num" }); i += m[0].length; continue; }
    i++; // unknown character (template placeholder residue): skipped
  }
  return { tokens: out, truncated: false };
}

function parseDocument(text, opts) {
  const o = opts || {};
  const src = String(text || "").replace(/\{EXPR\}/g, " ");
  const lx = lex(src, o.maxTokens || MAX_TOKENS);
  const tk = lx.tokens;
  let p = 0;
  const errors = [];
  const typeFields = {};
  const defs = [];
  const peek = (k) => tk[p + (k || 0)];
  const isP = (v, k) => { const t = peek(k); return !!t && t.t === "punct" && t.v === v; };
  const isN = (v, k) => { const t = peek(k); return !!t && t.t === "name" && (v == null || t.v === v); };
  const expectP = (v) => { if (!isP(v)) throw new Error("expected " + v); p++; };
  const name = () => { const t = peek(); if (!t || t.t !== "name") throw new Error("expected name"); p++; return t.v; };
  const addField = (type, f) => {
    if (!type || f === "__typename") return;
    const arr = typeFields[type] || (typeFields[type] = []);
    if (!arr.includes(f) && arr.length < 300) arr.push(f);
  };

  function value(depth) {
    if (depth > MAX_DEPTH) throw new Error("too deep");
    const t = peek(); if (!t) throw new Error("eof");
    if (t.t === "punct" && t.v === "$") { p++; name(); return; }
    if (t.t === "punct" && t.v === "[") { p++; while (!isP("]")) { if (!peek()) throw new Error("eof"); value(depth + 1); } p++; return; }
    if (t.t === "punct" && t.v === "{") { p++; while (!isP("}")) { if (!peek()) throw new Error("eof"); name(); expectP(":"); value(depth + 1); } p++; return; }
    if (t.t === "num" || t.t === "str" || t.t === "name") { p++; return; }
    throw new Error("bad value");
  }
  function typeRef(depth) {
    if (depth > 10) throw new Error("too deep");
    let out;
    if (isP("[")) { p++; out = "[" + typeRef(depth + 1) + "]"; expectP("]"); }
    else out = name();
    if (isP("!")) { p++; out += "!"; }
    return out;
  }
  function args() { if (!isP("(")) return; p++; while (!isP(")")) { if (!peek()) throw new Error("eof"); name(); expectP(":"); value(0); } p++; }
  function directives(list) { while (isP("@")) { p++; const d = name(); if (list && list.length < 10 && !list.includes(d)) list.push(d); args(); } }
  // Selection set on `type` (null = unknown parent type). Returns the
  // top-level field names; spreads collected into `spreads`.
  function selectionSet(type, depth, spreads) {
    if (depth > MAX_DEPTH) throw new Error("too deep");
    expectP("{");
    const top = [];
    while (!isP("}")) {
      if (!peek()) throw new Error("eof");
      if (isP("...")) {
        p++;
        if (isN("on")) { p++; const tc = name(); directives(); selectionSet(tc, depth + 1, spreads); continue; }
        if (isP("{") || isP("@")) { directives(); selectionSet(type, depth + 1, spreads); continue; }
        const fr = name(); if (spreads && spreads.length < 100 && !spreads.includes(fr)) spreads.push(fr); directives(); continue;
      }
      let f = name();
      if (isP(":")) { p++; f = name(); } // alias: field
      args(); directives();
      if (top.length < 200 && !top.includes(f)) top.push(f);
      addField(type, f);
      if (isP("{")) selectionSet(null, depth + 1, spreads);
    }
    p++;
    return top;
  }

  while (p < tk.length) {
    const start = p;
    try {
      if (isP("{")) { // shorthand query
        const spreads = [];
        const root = selectionSet("Query", 0, spreads);
        defs.push({ kind: "operation", type: "query", name: null, vars: [], root, spreads, directives: [] });
        continue;
      }
      if (isN("query") || isN("mutation") || isN("subscription")) {
        const type = name();
        const nm = isN() ? name() : null;
        const vars = [];
        if (isP("(")) {
          p++;
          while (!isP(")")) {
            if (!peek()) throw new Error("eof");
            expectP("$"); const vn = name(); expectP(":"); const vt = typeRef(0);
            if (isP("=")) { p++; value(0); }
            directives();
            if (vars.length < 60) vars.push({ name: vn, type: vt });
          }
          p++;
        }
        const dirs = [];
        directives(dirs);
        const spreads = [];
        const rootType = type === "query" ? "Query" : type === "mutation" ? "Mutation" : "Subscription";
        const root = selectionSet(rootType, 0, spreads);
        defs.push({ kind: "operation", type, name: nm, vars, root, spreads, directives: dirs });
        continue;
      }
      if (isN("fragment")) {
        p++;
        const nm = name();
        if (!isN("on")) throw new Error("expected on"); p++;
        const on = name();
        directives();
        const spreads = [];
        const root = selectionSet(on, 0, spreads);
        defs.push({ kind: "fragment", type: "fragment", name: nm, on, root, spreads });
        continue;
      }
      throw new Error("unexpected token");
    } catch (e) {
      if (errors.length < 5) errors.push(String(e.message).slice(0, 60));
      // Resync at the next top-level definition keyword.
      p = Math.max(p, start + 1);
      while (p < tk.length && !(tk[p].t === "name" && /^(query|mutation|subscription|fragment)$/.test(tk[p].v) && (tk[p + 1] && (tk[p + 1].t === "name" || (tk[p + 1].t === "punct" && /[({@]/.test(tk[p + 1].v)))))) p++;
    }
    if (defs.length >= 2000) break;
  }
  return { defs, typeFields, errors, truncated: lx.truncated, tokens: tk.length };
}

module.exports = { parseDocument, isGqlDocStart, lex };
