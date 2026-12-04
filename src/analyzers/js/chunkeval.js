"use strict";

// Webpack 4/5 chunk-URL recovery without executing page code (v3 M5 A0/A4).
// Finds the runtime's chunk-filename functions (`X.u = e => ...`,
// `X.miniCssF = ...`), parses them with a tiny RESTRICTED expression parser
// (string / number literals, the parameter, `+`, `?:`, `===`/`==`/`!==`,
// `||`/`&&`/`??`, parentheses and member access on object literals) and
// evaluates them for every chunk id found in their own maps, in their
// comparisons and in `X.e(<id>)` calls. Anything else stops evaluation
// (never eval / Function / vm). Every step is budgeted.
//
// Covers: `"p" + {id:"hash"}[e] + ".js"`, ternary chains
// `7340===e ? "static/js/7340.27a1.chunk.js" : ...`, named + hash maps
// `"static/js/" + ({12:"name"}[e]||e) + "." + {12:"hash"}[e] + ".chunk.js"`,
// hash-only `"" + e + "." + {..}[e] + ".js"`.

const MAX_FN_SRC = 200 * 1024;
const MAX_FNS = 8;
const MAX_IDS = 3000;
const STEP_BUDGET = 400000; // per file, all ids together

const PUNCT = ["===", "!==", "=>", "==", "!=", "||", "&&", "??", "+", "?", ":", "(", ")", "{", "}", "[", "]", ",", ";", "."];

function lex(src) {
  const out = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1, v = "";
      while (j < n && src[j] !== c) { if (src[j] === "\\") { v += src[j + 1] || ""; j += 2; continue; } if (src[j] === "\n") return null; v += src[j]; j++; }
      out.push({ t: "str", v }); i = j + 1; continue;
    }
    if (c === "`") return null; // templates are out of the restricted grammar
    const num = /^(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?)/i.exec(src.slice(i, i + 32));
    if (num && /[0-9]/.test(c)) { out.push({ t: "num", v: Number(num[0]) }); i += num[0].length; continue; }
    const id = /^[A-Za-z_$][\w$]*/.exec(src.slice(i, i + 128));
    if (id) { out.push({ t: "id", v: id[0] }); i += id[0].length; continue; }
    const p = PUNCT.find((x) => src.startsWith(x, i));
    if (!p) return null;
    out.push({ t: "p", v: p }); i += p.length;
    if (out.length > 200000) return null;
  }
  return out;
}

// Restricted parser -> small expression tree. Throws on anything else.
function parseFn(tokens) {
  let p = 0;
  const peek = () => tokens[p];
  const isP = (v) => tokens[p] && tokens[p].t === "p" && tokens[p].v === v;
  const isId = (v) => tokens[p] && tokens[p].t === "id" && (v == null || tokens[p].v === v);
  const exP = (v) => { if (!isP(v)) throw new Error("expected " + v); p++; };
  let param = null;
  // function(e){return X} | (e)=>X | e=>X | (e)=>{return X}
  const done = (body) => { while (isP(";") || isP("}")) p++; if (p !== tokens.length) throw new Error("trailing tokens"); return { param, body }; };
  if (isId("function")) { p++; if (isId()) p++; exP("("); param = tokens[p++].v; exP(")"); exP("{"); if (!isId("return")) throw new Error("no return"); p++; return done(expr(0)); }
  if (isP("(")) { p++; param = tokens[p++].v; exP(")"); } else if (isId()) param = tokens[p++].v; else throw new Error("not a function");
  exP("=>");
  if (isP("{")) { p++; if (!isId("return")) throw new Error("no return"); p++; return done(expr(0)); }
  return done(expr(0));

  function expr(d) { if (d > 200) throw new Error("deep"); return ternary(d + 1); }
  // Ternary chains (`a?x:b?y:...`, hundreds long in webpack runtimes) are
  // parsed iteratively into one flat node, so depth does not grow with them.
  function ternary(d) {
    let t = logical(d);
    if (!isP("?")) return t;
    const cases = [];
    for (;;) {
      p++; const a = expr(d); exP(":");
      cases.push({ t, a });
      if (cases.length > 20000) throw new Error("big");
      const next = logical(d);
      if (isP("?")) { t = next; continue; }
      return { k: "?:", cases, otherwise: next };
    }
  }
  function logical(d) { let l = equality(d); while (isP("||") || isP("&&") || isP("??")) { const op = tokens[p++].v; l = { k: op, l, r: equality(d) }; } return l; }
  function equality(d) { let l = additive(d); while (isP("===") || isP("==") || isP("!==") || isP("!=")) { const op = tokens[p++].v; l = { k: op, l, r: additive(d) }; } return l; }
  function additive(d) { let l = member(d); while (isP("+")) { p++; l = { k: "+", l, r: member(d) }; } return l; }
  function member(d) {
    let o = primary(d);
    for (;;) {
      if (isP("[")) { p++; const k = expr(d); exP("]"); o = { k: "[]", o, key: k }; continue; }
      if (isP(".") && tokens[p + 1] && tokens[p + 1].t === "id") { p++; o = { k: "[]", o, key: { k: "lit", v: tokens[p++].v } }; continue; }
      return o;
    }
  }
  function primary(d) {
    const t = peek(); if (!t) throw new Error("eof");
    if (t.t === "str" || t.t === "num") { p++; return { k: "lit", v: t.v }; }
    if (t.t === "id") { p++; if (t.v === "undefined") return { k: "lit", v: undefined }; if (t.v === "void" && tokens[p] && tokens[p].t === "num") { p++; return { k: "lit", v: undefined }; } return { k: "id", v: t.v }; }
    if (isP("(")) { p++; const e = expr(d); exP(")"); return e; }
    if (isP("{")) {
      p++; const props = new Map();
      while (!isP("}")) {
        const kt = tokens[p++]; if (!kt || !(kt.t === "id" || kt.t === "str" || kt.t === "num")) throw new Error("key");
        exP(":"); props.set(String(kt.v), expr(d));
        if (isP(",")) p++; else if (!isP("}")) throw new Error("obj");
        if (props.size > 20000) throw new Error("big");
      }
      p++; return { k: "obj", props };
    }
    throw new Error("unsupported " + (t.v || t.t));
  }
}

function evaluate(fn, id, budget) {
  const ev = (n) => {
    if (--budget.left < 0) throw new Error("budget");
    switch (n.k) {
      case "lit": return n.v;
      case "id": if (n.v === fn.param) return id; throw new Error("free variable");
      case "?:": { for (const c of n.cases) { if (--budget.left < 0) throw new Error("budget"); if (ev(c.t)) return ev(c.a); } return ev(n.otherwise); }
      case "||": { const a = ev(n.l); return a || ev(n.r); }
      case "&&": { const a = ev(n.l); return a && ev(n.r); }
      case "??": { const a = ev(n.l); return a == null ? ev(n.r) : a; }
      case "===": case "==": return String(ev(n.l)) === String(ev(n.r));
      case "!==": case "!=": return String(ev(n.l)) !== String(ev(n.r));
      case "+": { const a = ev(n.l), b = ev(n.r); if (a === undefined || b === undefined) return undefined; return typeof a === "number" && typeof b === "number" ? a + b : String(a) + String(b); }
      case "[]": { if (n.o.k !== "obj") throw new Error("member on non-literal"); const k = ev(n.key); const v = n.o.props.get(String(k)); return v ? ev(v) : undefined; }
      case "obj": throw new Error("object value");
      default: throw new Error("node");
    }
  };
  return ev(fn.body);
}

// Ids a function mentions: numeric object keys and numbers in comparisons.
function idsIn(node, out, depth) {
  if (!node || depth > 400 || out.size >= MAX_IDS) return;
  if (node.k === "obj") { for (const [k, v] of node.props) { if (/^\d{1,9}$/.test(k)) out.add(k); idsIn(v, out, depth + 1); if (out.size >= MAX_IDS) return; } return; }
  if ((node.k === "===" || node.k === "==") && (node.l.k === "lit" || node.r.k === "lit")) { const l = node.l.k === "lit" ? node.l.v : node.r.v; if (/^\d{1,9}$/.test(String(l))) out.add(String(l)); }
  if (node.k === "?:") { for (const c of node.cases) { idsIn(c.t, out, depth + 1); idsIn(c.a, out, depth + 1); } idsIn(node.otherwise, out, depth + 1); return; }
  for (const c of [node.l, node.r, node.o, node.key]) if (c) idsIn(c, out, depth + 1);
}

// Source text of the function starting at `start` (function keyword or the
// arrow parameter), bounded; strings skipped while matching brackets.
function functionExtent(text, start) {
  const end = Math.min(text.length, start + MAX_FN_SRC);
  let i = start, depth = 0, sawArrowBody = false, inBlock = false, atBodyStart = false;
  const arrow = !/^function\b/.test(text.slice(start, start + 9));
  for (; i < end; i++) {
    const c = text[i];
    if (c === " " || c === "\n" || c === "\t" || c === "\r") continue;
    const bodyStart = atBodyStart; atBodyStart = false;
    if (c === '"' || c === "'") { const q = c; i++; while (i < end && text[i] !== q) { if (text[i] === "\\") i++; if (text[i] === "\n") return null; i++; } continue; }
    if (c === "`") return null;
    if (c === "(" || c === "[" || c === "{") { if (c === "{" && depth === 0 && (arrow ? bodyStart : true) && !inBlock) inBlock = true; depth++; continue; }
    if (c === ")" || c === "]" || c === "}") {
      depth--;
      if (depth < 0) return text.slice(start, i);
      if (depth === 0 && inBlock && c === "}") return text.slice(start, i + 1);
      continue;
    }
    if (arrow && depth === 0 && c === "=" && text[i + 1] === ">") { sawArrowBody = true; atBodyStart = true; i++; continue; }
    if (arrow && sawArrowBody && depth === 0 && !inBlock && (c === "," || c === ";")) return text.slice(start, i);
  }
  return i >= text.length ? text.slice(start, i) : null;
}

// -> { chunks: [url], fns: n, ids: n, failed: n, kinds: [...] }
function chunkUrls(text, opts) {
  const o = opts || {};
  const src = String(text || "");
  const out = { chunks: [], fns: 0, ids: 0, failed: 0 };
  const re = /(?:__webpack_require__|\b[A-Za-z_$][\w$]{0,3})\.(u|miniCssF)\s*=\s*(?=function\b|\(?\s*[A-Za-z_$][\w$]{0,3}\s*\)?\s*=>)/g;
  const fns = [];
  let m, guard = 0;
  while ((m = re.exec(src)) && guard++ < 200 && fns.length < MAX_FNS) {
    const body = functionExtent(src, m.index + m[0].length);
    if (!body) { out.failed++; continue; }
    const toks = lex(body);
    if (!toks) { out.failed++; continue; }
    try { fns.push(Object.assign(parseFn(toks), { kind: m[1] })); } catch (e) { out.failed++; }
  }
  out.fns = fns.length;
  if (!fns.length) return out;
  const ids = new Set();
  for (const f of fns) idsIn(f.body, ids, 0);
  const ce = /\.e\(\s*(\d{1,9})\s*\)/g; guard = 0;
  while ((m = ce.exec(src)) && guard++ < 20000 && ids.size < MAX_IDS) ids.add(m[1]);
  out.ids = ids.size;
  const budget = { left: o.steps || STEP_BUDGET };
  const seen = new Set();
  for (const f of fns) {
    for (const id of ids) {
      if (out.chunks.length >= (o.max || 2000)) break;
      let v;
      try { v = evaluate(f, /^\d+$/.test(id) ? Number(id) : id, budget); } catch (e) { if (budget.left < 0) { out.budgetExhausted = true; return out; } continue; }
      if (typeof v !== "string" || v.length > 300 || !/\.(m?js|css)(\?|$)/.test(v) || /undefined/.test(v) || seen.has(v)) continue;
      seen.add(v); out.chunks.push(v);
    }
  }
  return out;
}

module.exports = { chunkUrls, parseFn, lex, evaluate, functionExtent };
