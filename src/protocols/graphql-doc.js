"use strict";

// Zero-dependency GraphQL executable-document lexer and parser (v3 M4 C1).
// Follows the GraphQL spec (October 2021) grammar for executable documents:
// operations, variables (with default values), fragments, inline fragments,
// aliases, directives, arguments. Literal VALUES are never kept: a string /
// number / boolean literal becomes a typed placeholder (<string>, <int>,
// <float>, <boolean>), as in Apollo's usage-reporting signatures; enum
// literals and input-object field names are schema identifiers and stay.
//
//   parse(text, budget?)  -> { definitions: [...], literals }   (throws on syntax error)
//   flatten(doc)          -> per operation: { op, name, vars, fields, fragments, directives, roots, introspection }
//
// Bounded: the op budget (registry) is charged per character and per token,
// nesting depth is capped at 48, tokens at 200,000.

const MAX_TOKENS = 200000, MAX_DEPTH = 48, MAX_FIELDS = 600;

class GqlSyntaxError extends Error {}

function lex(src, budget) {
  const s = String(src);
  const n = s.length;
  if (budget) budget.take(n + 1);
  const toks = [];
  let i = 0;
  const push = (k, v) => { if (toks.length >= MAX_TOKENS) throw new GqlSyntaxError("token cap"); toks.push({ k, v }); };
  while (i < n) {
    const c = s.charCodeAt(i);
    // ignored: BOM, whitespace, line terminators, commas
    if (c === 0xfeff || c === 32 || c === 9 || c === 10 || c === 13 || c === 44) { i++; continue; }
    if (c === 35) { while (i < n && s.charCodeAt(i) !== 10 && s.charCodeAt(i) !== 13) i++; continue; } // #comment
    if (c === 46) { if (s.charCodeAt(i + 1) === 46 && s.charCodeAt(i + 2) === 46) { push("p", "..."); i += 3; continue; } throw new GqlSyntaxError("unexpected '.'"); }
    // ! $ & ( ) : = @ [ ] { | }
    if (c === 33 || c === 36 || c === 38 || c === 40 || c === 41 || c === 58 || c === 61 || c === 64 || c === 91 || c === 93 || c === 123 || c === 124 || c === 125) { push("p", s[i]); i++; continue; }
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95) {
      let j = i + 1;
      while (j < n) { const d = s.charCodeAt(j); if ((d >= 65 && d <= 90) || (d >= 97 && d <= 122) || (d >= 48 && d <= 57) || d === 95) j++; else break; }
      push("n", s.slice(i, j)); i = j; continue;
    }
    if (c === 45 || (c >= 48 && c <= 57)) {
      let j = i; if (s.charCodeAt(j) === 45) j++;
      const digits = () => { const st = j; while (j < n && s.charCodeAt(j) >= 48 && s.charCodeAt(j) <= 57) j++; return j - st; };
      if (!digits()) throw new GqlSyntaxError("bad number");
      let float = false;
      if (s.charCodeAt(j) === 46) { j++; if (!digits()) throw new GqlSyntaxError("bad float"); float = true; }
      if (s.charCodeAt(j) === 101 || s.charCodeAt(j) === 69) { j++; if (s.charCodeAt(j) === 43 || s.charCodeAt(j) === 45) j++; if (!digits()) throw new GqlSyntaxError("bad exponent"); float = true; }
      push("lit", float ? "float" : "int"); i = j; continue;
    }
    if (c === 34) {
      if (s.charCodeAt(i + 1) === 34 && s.charCodeAt(i + 2) === 34) { // block string
        let j = i + 3;
        for (;;) {
          const k = s.indexOf('"""', j);
          if (k < 0) throw new GqlSyntaxError("unterminated block string");
          if (s.charCodeAt(k - 1) === 92) { j = k + 3; continue; } // \"""
          j = k; break;
        }
        push("lit", "string"); i = j + 3; continue;
      }
      let j = i + 1;
      for (;;) {
        if (j >= n) throw new GqlSyntaxError("unterminated string");
        const d = s.charCodeAt(j);
        if (d === 34) break;
        if (d === 10 || d === 13) throw new GqlSyntaxError("newline in string");
        j += d === 92 ? 2 : 1;
      }
      push("lit", "string"); i = j + 1; continue;
    }
    throw new GqlSyntaxError("unexpected character code " + c);
  }
  return toks;
}

function parse(src, budget) {
  const T = lex(src, budget);
  let p = 0;
  let literals = 0;
  const peek = (v) => p < T.length && T[p].v === v && T[p].k !== "lit";
  const peekName = () => p < T.length && T[p].k === "n";
  const eat = (v) => { if (!peek(v)) throw new GqlSyntaxError("expected '" + v + "'"); p++; };
  const name = () => { const x = T[p]; if (!x || x.k !== "n") throw new GqlSyntaxError("expected a name"); p++; if (budget) budget.take(1); return x.v; };

  function value(depth, constOnly) {
    if (depth > MAX_DEPTH) throw new GqlSyntaxError("value nesting too deep");
    const x = T[p];
    if (!x) throw new GqlSyntaxError("expected a value");
    if (budget) budget.take(1);
    if (x.k === "p" && x.v === "$") { if (constOnly) throw new GqlSyntaxError("variable in a constant value"); p++; return { k: "var", v: name() }; }
    if (x.k === "p" && x.v === "[") {
      p++; const items = [];
      while (!peek("]")) { if (p >= T.length) throw new GqlSyntaxError("unterminated list"); items.push(value(depth + 1, constOnly)); }
      p++;
      return { k: "list", of: items.length ? items[0] : null, n: items.length, items };
    }
    if (x.k === "p" && x.v === "{") {
      p++; const fields = [];
      while (!peek("}")) { if (p >= T.length) throw new GqlSyntaxError("unterminated object"); const k = name(); eat(":"); fields.push({ name: k, value: value(depth + 1, constOnly) }); }
      p++;
      return { k: "obj", fields };
    }
    p++;
    if (x.k === "lit") { literals++; return { k: "lit", v: x.v }; }
    if (x.k === "n") {
      if (x.v === "true" || x.v === "false") { literals++; return { k: "lit", v: "boolean" }; }
      if (x.v === "null") return { k: "null" };
      return { k: "enum", v: x.v };
    }
    throw new GqlSyntaxError("unexpected '" + x.v + "' in a value");
  }
  function args(depth, constOnly) {
    const out = [];
    if (!peek("(")) return out;
    p++;
    while (!peek(")")) { if (p >= T.length) throw new GqlSyntaxError("unterminated arguments"); const k = name(); eat(":"); out.push({ name: k, value: value(depth + 1, constOnly) }); }
    p++;
    if (!out.length) throw new GqlSyntaxError("empty arguments");
    return out;
  }
  function directives(depth, constOnly) {
    const out = [];
    while (peek("@")) { p++; out.push({ name: name(), args: args(depth, constOnly) }); }
    return out;
  }
  function typeRef(depth) {
    if (depth > 16) throw new GqlSyntaxError("type nesting too deep");
    let t;
    if (peek("[")) { p++; t = { list: typeRef(depth + 1) }; eat("]"); }
    else t = { name: name() };
    if (peek("!")) { p++; t = { nonNull: t }; }
    return t;
  }
  function selectionSet(depth) {
    if (depth > MAX_DEPTH) throw new GqlSyntaxError("selection nesting too deep");
    eat("{");
    const sel = [];
    while (!peek("}")) {
      if (p >= T.length) throw new GqlSyntaxError("unterminated selection set");
      if (budget) budget.take(1);
      if (peek("...")) {
        p++;
        if (peekName() && T[p].v === "on") {
          p++; const on = name(); const dirs = directives(depth);
          sel.push({ kind: "inline", on, directives: dirs, sel: selectionSet(depth + 1) });
        } else if (peek("{") || peek("@")) {
          const dirs = directives(depth);
          sel.push({ kind: "inline", on: null, directives: dirs, sel: selectionSet(depth + 1) });
        } else {
          const fname = name(); if (fname === "on") throw new GqlSyntaxError("bad fragment spread");
          sel.push({ kind: "spread", name: fname, directives: directives(depth) });
        }
        continue;
      }
      let fieldName = name(), alias = null;
      if (peek(":")) { p++; alias = fieldName; fieldName = name(); }
      const node = { kind: "field", name: fieldName, alias, args: args(depth), directives: directives(depth) };
      if (peek("{")) node.sel = selectionSet(depth + 1);
      sel.push(node);
    }
    p++;
    if (!sel.length) throw new GqlSyntaxError("empty selection set");
    return sel;
  }

  const definitions = [];
  while (p < T.length) {
    if (peek("{")) { definitions.push({ kind: "operation", op: "query", name: null, vars: [], directives: [], sel: selectionSet(1), shorthand: true }); continue; }
    const kw = name();
    if (kw === "fragment") {
      const fname = name();
      if (fname === "on") throw new GqlSyntaxError("fragment named 'on'");
      if (!(peekName() && T[p].v === "on")) throw new GqlSyntaxError("expected 'on'");
      p++;
      const on = name();
      definitions.push({ kind: "fragment", name: fname, on, directives: directives(1), sel: selectionSet(1) });
      continue;
    }
    if (kw !== "query" && kw !== "mutation" && kw !== "subscription") throw new GqlSyntaxError("not an executable definition: " + (/^(schema|scalar|type|interface|union|enum|input|directive|extend)$/.test(kw) ? kw : "name"));
    const opName = peekName() ? name() : null;
    const vars = [];
    if (peek("(")) {
      p++;
      while (!peek(")")) {
        if (p >= T.length) throw new GqlSyntaxError("unterminated variable definitions");
        eat("$"); const v = name(); eat(":"); const type = typeRef(0);
        let def = null; if (peek("=")) { p++; def = value(1, true); }
        vars.push({ name: v, type, defaultValue: def, directives: directives(1, true) });
      }
      p++;
    }
    const dirs = directives(1);
    definitions.push({ kind: "operation", op: kw, name: opName, vars, directives: dirs, sel: selectionSet(1) });
  }
  if (!definitions.length) throw new GqlSyntaxError("empty document");
  return { definitions, literals };
}

// Type reference -> { name, w } where w lists wrappers outer -> inner:
// "n" non-null, "l" list ("[ID!]!" -> { name: "ID", w: "nln" }).
function typeSig(t) {
  let w = "", cur = t;
  for (let i = 0; i < 20 && cur; i++) {
    if (cur.nonNull) { w += "n"; cur = cur.nonNull; } else if (cur.list) { w += "l"; cur = cur.list; } else break;
  }
  return { name: cur && cur.name ? cur.name : null, w };
}
function printType(name, w) {
  // w: outer -> inner. Build inner -> outer.
  let s = name;
  for (let i = (w || "").length - 1; i >= 0; i--) s = w[i] === "n" ? s + "!" : "[" + s + "]";
  return s;
}

// Literal-free argument summary.
function argOf(a) {
  const v = a.value;
  const out = { n: a.name, k: v.k };
  if (v.k === "var" || v.k === "enum") out.v = v.v;
  else if (v.k === "lit") out.v = v.v;
  else if (v.k === "list") { out.of = v.of ? v.of.k : null; if (v.of && (v.of.k === "lit" || v.of.k === "enum" || v.of.k === "var")) out.v = v.of.v; }
  else if (v.k === "obj") {
    const keys = [], vars = [];
    const walk = (o, pre, d) => { if (d > 3 || keys.length > 30) return; for (const f of o.fields) { const k = pre ? pre + "." + f.name : f.name; keys.push(k); if (f.value.k === "obj") walk(f.value, k, d + 1); if (f.value.k === "var") vars.push(f.value.v); } };
    walk(v, "", 0);
    out.keys = keys; if (vars.length) out.vars = vars.slice(0, 20);
  }
  return out;
}

// Per operation, the fields it selects with their response paths (aliases),
// the fragment type condition that applies to their parent, arguments and
// directives. Fragment spreads are expanded (cycle-safe).
function flatten(doc) {
  const frags = new Map();
  for (const d of doc.definitions) if (d.kind === "fragment" && !frags.has(d.name)) frags.set(d.name, d);
  const ops = [];
  for (const d of doc.definitions) {
    if (d.kind !== "operation") continue;
    const fields = [], seen = new Set(), usedFrags = new Set();
    let introspection = false, truncated = false;
    const walk = (sel, path, on, stack, depth) => {
      for (const s of sel) {
        if (fields.length >= MAX_FIELDS) { truncated = true; return; }
        if (s.kind === "spread") {
          const f = frags.get(s.name);
          usedFrags.add(s.name);
          if (!f || stack.includes(s.name) || depth > MAX_DEPTH) continue;
          walk(f.sel, path, f.on, stack.concat(s.name), depth + 1);
          continue;
        }
        if (s.kind === "inline") { walk(s.sel, path, s.on || on, stack, depth + 1); continue; }
        const key = s.alias || s.name;
        if (s.name === "__schema" || s.name === "__type") introspection = true;
        const p = path.concat(key);
        const dedupe = p.join("\u0000") + "\u0001" + (on || "") + "\u0001" + s.name;
        if (!seen.has(dedupe)) {
          seen.add(dedupe);
          const e = { p, f: s.name };
          if (s.alias && s.alias !== s.name) e.alias = s.alias;
          if (on) e.on = on;
          if (s.args.length) e.a = s.args.map(argOf);
          if (s.directives.length) e.d = s.directives.map((x) => x.name);
          if (!s.sel) e.leaf = true;
          fields.push(e);
        }
        if (s.sel) walk(s.sel, p, null, stack, depth + 1);
      }
    };
    walk(d.sel, [], null, [], 0);
    ops.push({
      op: d.op, name: d.name, shorthand: !!d.shorthand,
      vars: d.vars.map((v) => Object.assign({ name: v.name }, (() => { const t = typeSig(v.type); return { ty: t.name, w: t.w || undefined }; })(), v.defaultValue ? { hasDefault: true } : {})),
      directives: d.directives.map((x) => x.name),
      roots: d.sel.filter((s) => s.kind === "field").map((s) => s.name).slice(0, 40),
      fields, fragments: Array.from(usedFrags).map((n) => ({ name: n, on: frags.has(n) ? frags.get(n).on : null })),
      introspection, truncated,
    });
  }
  return { operations: ops, fragmentCount: frags.size, literals: doc.literals };
}

module.exports = { lex, parse, flatten, typeSig, printType, GqlSyntaxError, MAX_FIELDS };
