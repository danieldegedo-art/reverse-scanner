"use strict";

// Scope index + bounded symbolic string evaluator over an acorn (ESTree)
// AST. NEVER evaluates code: only whitelisted node types are folded
// (literals, template literals, `+`, identifiers resolved to their nearest
// binding, member access on object literals / module constants, X.join(),
// [..].join(sep), single-return helper inlining with argument substitution).
// Unknown parts become "{hint}" placeholders. Every fold is depth- and
// step-budgeted.
//
// Scope model: function-level (Program, FunctionDeclaration,
// FunctionExpression, ArrowFunctionExpression). A binding is
// { st, init, scope }; a use resolves to the nearest PRECEDING binding in the
// innermost scope that has one (closures fall back to the last binding).

const FN = new Set(["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"]);
const MAX_DEPTH = 7;

class Budget extends Error {}

function propName(p) {
  if (!p || (p.type !== "Property" && p.type !== "PropertyDefinition" && p.type !== "MethodDefinition")) return null;
  const k = p.key; if (!k) return null;
  if (k.type === "Identifier" && !p.computed) return k.name;
  if (k.type === "Literal" && (typeof k.value === "string" || typeof k.value === "number")) return String(k.value);
  if (k.type === "PrivateIdentifier") return k.name;
  return null;
}
function objProps(o) { const m = Object.create(null); if (o && o.type === "ObjectExpression") for (const p of o.properties) { const n = propName(p); if (n != null && !(n in m)) m[n] = p.value; } return m; }
function objKeys(o) { return o && o.type === "ObjectExpression" ? o.properties.map(propName).filter((x) => x != null) : null; }

class Scopes {
  constructor(root, opts) {
    this.root = root;
    this.parent = new WeakMap(); // fn -> enclosing scope node
    this.binds = new WeakMap(); // scope -> Map(name -> [{ st, init, scope }])
    this.params = new WeakMap(); // fn -> Map(name -> { index, def })
    this.memberConsts = new Map(); // ".KEY" -> string | null (conflict)
    this.namedFns = new Map(); // method / object-method name -> fn | null (conflict)
    this.steps = 0;
    this.maxSteps = (opts && opts.maxSteps) || 3e6;
  }
  step(n) { this.steps += n || 1; if (this.steps > this.maxSteps) throw new Budget("fold budget"); }
  scopeIn(anc, skipSelf) {
    for (let i = anc.length - (skipSelf ? 2 : 1); i >= 0; i--) if (FN.has(anc[i].type)) return anc[i];
    return this.root;
  }
  bind(scope, name, init, st) {
    let m = this.binds.get(scope); if (!m) { m = new Map(); this.binds.set(scope, m); }
    let arr = m.get(name); if (!arr) { arr = []; m.set(name, arr); }
    if (arr.length < 64) arr.push({ st, init, scope });
  }
  // Pass-1 visitor (post-order, called for every node with ancestors).
  index(node, anc) {
    switch (node.type) {
      case "FunctionDeclaration": case "FunctionExpression": case "ArrowFunctionExpression": {
        const outer = this.scopeIn(anc, true);
        this.parent.set(node, outer);
        const pm = new Map();
        node.params.forEach((p, i) => {
          if (p.type === "Identifier") pm.set(p.name, { index: i, def: null });
          else if (p.type === "AssignmentPattern" && p.left.type === "Identifier") pm.set(p.left.name, { index: i, def: p.right });
        });
        this.params.set(node, pm);
        if (node.type === "FunctionDeclaration" && node.id) this.bind(outer, node.id.name, node, node.start);
        const par = anc[anc.length - 2];
        if (par && (par.type === "MethodDefinition" || par.type === "Property") && par.value === node) { const n = propName(par); if (n) this.namedFns.set(n, this.namedFns.has(n) && this.namedFns.get(n) !== node ? null : node); }
        break;
      }
      case "VariableDeclarator":
        if (node.id.type === "Identifier" && node.init) {
          this.bind(this.scopeIn(anc), node.id.name, node.init, node.start);
          if (FN.has(node.init.type)) { const n = node.id.name; this.namedFns.set(n, this.namedFns.has(n) && this.namedFns.get(n) !== node.init ? null : node.init); }
        }
        break;
      case "AssignmentExpression":
        if (node.operator !== "=") break;
        if (node.left.type === "Identifier") this.bind(this.scopeIn(anc), node.left.name, node.right, node.start);
        else if (node.left.type === "MemberExpression" && !node.left.computed && node.left.property.type === "Identifier") {
          const k = "." + node.left.property.name;
          if (node.right.type === "Literal" && typeof node.right.value === "string") this.memberConsts.set(k, this.memberConsts.has(k) && this.memberConsts.get(k) !== node.right.value ? null : node.right.value);
          if (FN.has(node.right.type)) { const n = node.left.property.name; this.namedFns.set(n, this.namedFns.has(n) && this.namedFns.get(n) !== node.right ? null : node.right); }
        }
        break;
      default: break;
    }
  }
  // -> { kind: "param", index, fn, def } | { kind: "binding", init, scope } | null
  resolve(name, pos, scope) {
    let s = scope, first = true;
    for (let hops = 0; s && hops < 200; hops++) {
      this.step();
      const pm = this.params.get(s);
      const bm = this.binds.get(s);
      const arr = bm && bm.get(name);
      if (arr && arr.length) {
        let best = null;
        for (const b of arr) if (b.st < pos && (!best || b.st > best.st)) best = b;
        if (!best) best = first ? arr[0] : arr[arr.length - 1];
        if (!(pm && pm.has(name) && best.st < s.start)) return { kind: "binding", init: best.init, scope: best.scope };
      }
      if (pm && pm.has(name)) { const p = pm.get(name); return { kind: "param", index: p.index, fn: s, def: p.def }; }
      if (s === this.root) return null;
      s = this.parent.get(s) || this.root;
      first = false;
    }
    return null;
  }
}

const hintOf = (e) => {
  if (!e) return "p";
  if (e.type === "Identifier") return e.name.length > 2 ? e.name : "p";
  if (e.type === "MemberExpression" && !e.computed && e.property.type === "Identifier") return e.property.name.length > 2 ? e.property.name : "p";
  if (e.type === "CallExpression" && e.arguments[0]) return hintOf(e.arguments[0]);
  return "p";
};
const PH = (h) => "{" + String(h).replace(/[^\w]/g, "").slice(0, 40) + "}";
// Value-free joins: a folded operand with no URL structure (no / ? = & {),
// appended right after a path "/" (not the scheme's "//"), is a VALUE (a
// user name, an id baked into the code) and becomes a placeholder.
const isValueOperand = (left, v) => typeof left === "string" && /[^/]\/$/.test(left) && typeof v === "string" && v.length > 0 && !/[/?=&{}\u0000]/.test(v);

// Folding context: { scope, pos, subst: Map(param index -> { node, ctx }) |
// null, markFn: fn whose params become "\u0000<i>\u0000" markers | null }.
function makeFolder(S) {
  function single(fn) {
    if (!fn || !FN.has(fn.type)) return null;
    if (fn.body.type !== "BlockStatement") return fn.body;
    const b = fn.body.body;
    return b.length === 1 && b[0].type === "ReturnStatement" && b[0].argument ? b[0].argument : null;
  }
  function val(node, ctx, depth) {
    if (!node || depth > MAX_DEPTH) return null;
    S.step();
    switch (node.type) {
      case "Literal": return typeof node.value === "string" ? node.value : typeof node.value === "number" ? String(node.value) : null;
      case "TemplateLiteral": {
        let s = "";
        node.quasis.forEach((q, i) => {
          s += q.value.cooked == null ? q.value.raw : q.value.cooked;
          if (i < node.expressions.length) { const e = node.expressions[i]; const v = val(e, ctx, depth + 1); s += v != null && !isValueOperand(s, v) ? v : PH(hintOf(e)); }
        });
        return s;
      }
      case "BinaryExpression": {
        if (node.operator !== "+") return null;
        const a = val(node.left, ctx, depth + 1), b = val(node.right, ctx, depth + 1);
        if (a == null && b == null) return null;
        const left = a == null ? PH(hintOf(node.left)) : a;
        return left + (b == null || isValueOperand(left, b) ? PH(hintOf(node.right)) : b);
      }
      case "Identifier": {
        const r = S.resolve(node.name, node.start, ctx.scope);
        if (!r) return null;
        if (r.kind === "param") {
          if (ctx.markFn && r.fn === ctx.markFn) return "\u0000" + r.index + "\u0000";
          if (ctx.subst && r.fn === ctx.substFn && ctx.subst.has(r.index)) { const sb = ctx.subst.get(r.index); return val(sb.node, sb.ctx, depth + 1); }
          if (r.def) return val(r.def, Object.assign({}, ctx, { scope: r.fn }), depth + 1);
          return null;
        }
        if (FN.has(r.init.type)) return null;
        return val(r.init, Object.assign({}, ctx, { scope: r.scope, pos: r.init.start }), depth + 1);
      }
      case "MemberExpression": {
        if (node.computed && !(node.property.type === "Literal")) return null;
        const key = node.computed ? String(node.property.value) : node.property.name;
        const obj = objectOf(node.object, ctx, depth + 1);
        if (obj) { const v = objProps(obj)[key]; return v ? val(v, Object.assign({}, ctx, { scope: obj.__scope || ctx.scope }), depth + 1) : null; }
        const c = S.memberConsts.get("." + key);
        return c == null ? null : c;
      }
      case "LogicalExpression": {
        const a = val(node.left, ctx, depth + 1);
        if (a != null && node.operator !== "&&") return a;
        return node.operator === "&&" ? null : val(node.right, ctx, depth + 1);
      }
      case "ConditionalExpression": {
        const a = val(node.consequent, ctx, depth + 1), b = val(node.alternate, ctx, depth + 1);
        return a != null && a === b ? a : null;
      }
      case "CallExpression": {
        const cal = node.callee;
        const nm = cal.type === "MemberExpression" && !cal.computed ? cal.property.name : cal.type === "Identifier" ? cal.name : null;
        if (nm === "encodeURIComponent" || nm === "encodeURI" || nm === "String" || nm === "toString") return node.arguments[0] ? (val(node.arguments[0], ctx, depth + 1) || PH(hintOf(node.arguments[0]))) : null;
        if (nm === "join" && cal.type === "MemberExpression") {
          if (cal.object.type === "ArrayExpression") {
            const sep = node.arguments[0] ? val(node.arguments[0], ctx, depth + 1) : ",";
            if (sep == null) return null;
            return cal.object.elements.map((e) => { const v = val(e, ctx, depth + 1); return v == null ? PH(hintOf(e)) : v; }).join(sep);
          }
          // URLExt.join / path.join / posix.join
          if (!node.arguments.length) return null;
          const parts = node.arguments.map((a) => { const v = val(a, ctx, depth + 1); return v == null ? PH(hintOf(a)) : v; });
          return parts.join("/").replace(/([^:])\/{2,}/g, "$1/");
        }
        if (nm === "concat" && cal.type === "MemberExpression") {
          const base = val(cal.object, ctx, depth + 1); if (base == null) return null;
          return base + node.arguments.map((a) => { const v = val(a, ctx, depth + 1); return v == null ? PH(hintOf(a)) : v; }).join("");
        }
        // Single-return helper inlining (depth-limited): f(a, b) -> body[a, b].
        if (cal.type === "Identifier" && depth < 4) {
          const r = S.resolve(cal.name, node.start, ctx.scope);
          const fn = r && r.kind === "binding" ? r.init : null;
          const body = single(fn);
          if (body) {
            const subst = new Map();
            node.arguments.forEach((a, i) => subst.set(i, { node: a, ctx }));
            return val(body, { scope: fn, pos: body.start, subst, substFn: fn, markFn: ctx.markFn }, depth + 1);
          }
        }
        return null;
      }
      case "AwaitExpression": case "SequenceExpression": return null;
      default: return null;
    }
  }
  // Object literal a node evaluates to (identifier / member chains).
  function objectOf(node, ctx, depth) {
    if (!node || depth > MAX_DEPTH) return null;
    S.step();
    if (node.type === "ObjectExpression") return node;
    if (node.type === "Identifier") {
      const r = S.resolve(node.name, node.start, ctx.scope);
      if (r && r.kind === "binding" && r.init.type === "ObjectExpression") { r.init.__scope = r.scope; return r.init; }
      if (r && r.kind === "binding" && r.init.type === "Identifier") return objectOf(r.init, Object.assign({}, ctx, { scope: r.scope }), depth + 1);
      if (r && r.kind === "param" && ctx.subst && r.fn === ctx.substFn && ctx.subst.has(r.index)) { const sb = ctx.subst.get(r.index); return objectOf(sb.node, sb.ctx, depth + 1); }
      return null;
    }
    if (node.type === "MemberExpression" && !node.computed) {
      const o = objectOf(node.object, ctx, depth + 1);
      const v = o ? objProps(o)[node.property.name] : null;
      return v ? objectOf(v, Object.assign({}, ctx, { scope: o.__scope || ctx.scope }), depth + 1) : null;
    }
    return null;
  }
  return { val, objectOf, single };
}

module.exports = { Scopes, makeFolder, propName, objProps, objKeys, hintOf, Budget, FN };
