"use strict";

// API-client decoder (v3 M5 A2) and GraphQL schema mirror (A3) over one
// acorn AST. Two walks: (1) scope index, module constants, webpack export
// maps, request wrappers; (2) request descriptors, request calls, GraphQL
// documents (strings, Relay ConcreteRequest / normalization ASTs,
// DocumentNode objects). Output is value-free: methods, path TEMPLATES,
// parameter / body KEY names, status codes, operation names and types.
// Literal values are never kept (body / query values -> keys only).

const { Scopes, makeFolder, propName, objProps, objKeys, Budget, FN } = require("./fold");
const { parseDocument, isGqlDocStart } = require("../graphql-doc");

const METHODS = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i;
const URL_KEYS = /^(url|relativeUrl|endpoint|uri|path|apiPath|apiUrl|requestUrl)$/;
const REQ_SIBLINGS = /^(method|type|params|query|data|body|json|headers|responseType|errors|mediaType|formData|searchParams|credentials|withCredentials)$/;
const API_SEG = /(^|\/)(api|ajax-api|rest|rpc|trpc|graphql|gql|v\d{1,2}(?:\.\d{1,2})?)(\/|$|\?)/i;
const STATIC_EXT = /\.(m?js|css|png|svg|jpe?g|gif|webp|ico|woff2?|ttf|otf|map|html?|txt|md|scss|less|tsx?|jsx|vue|wasm)(\?|$)/i;
const MIME = /^(text|application|image|audio|video|font|multipart|model)\/[a-z0-9.+-]+$/i;
const SKIP_OP = /^(queryFn|mutationFn|value|default|fn|url|path|query|params|body|data|then|catch|call|apply|request|exports|module|constructor)$/;
const NOT_HTTP_OBJ = /^(params|searchParams|headers|map|cache|storage|localStorage|sessionStorage|query|formData|cookies|store|state|registry|weakMap|set)$/i;
const CLIENT_HINT = /(axios|^ky$|ofetch|http|api|client|instance|request|ajax|^\$$|fetcher|service|rest)/i;
// Router entries ({ path, element | children | component ... }) are client routes.
const ROUTE_KEYS = /^(element|children|component|Component|lazy|loader|errorElement|index|handle|redirect|redirectTo|exact|routes|meta|pathMatch|canActivate|loadChildren|loadComponent)$/;
// Sinks that certainly make a request (their URLs need no API lexicon).
const REAL_SINK = /(^|\()(fetch|axios|ofetch|\$fetch|ky|useFetch|XMLHttpRequest|makeRequest|navigator\.sendBeacon|client instance)\b/;
const API_HOST = /^(api|graphql|gql|rest|backend|gateway)[.-]/i;

// Folded URL -> { kind, template, base } or null (not API-ish).
function classify(u, strict) {
  if (typeof u !== "string") return null;
  let s = u.replace(/\u0000\d+\u0000/g, "{p}").trim();
  if (s.length < 2 || s.length > 600 || /\s/.test(s) || MIME.test(s) || /^(data|blob|javascript|mailto|tel):/i.test(s)) return null;
  let base = null;
  const lead = /^\{([A-Za-z_][\w]{0,40})\}(?=\/)/.exec(s);
  if (lead) { base = "{" + lead[1] + "}"; s = s.slice(lead[0].length).replace(/^\/{2,}/, "/"); }
  // A template with no literal path text (only placeholders) says nothing.
  if (!/[A-Za-z]/.test(s.replace(/\{[^}]{0,60}\}/g, "").replace(/^(?:https?|wss?):/, ""))) return null;
  const abs = /^((?:https?|wss?):)?\/\/([A-Za-z0-9.-]{3,}(?::\d{2,5})?)(\/[^\s#]*)?$/.exec(s);
  if (abs) {
    const p = (abs[3] || "/").replace(/\/{2,}/g, "/");
    if (STATIC_EXT.test(p) || /\{/.test(abs[2])) return null;
    if (strict && !API_SEG.test(p) && !API_HOST.test(abs[2])) return null;
    return { kind: "url", host: abs[2].toLowerCase(), template: p, base, scheme: (abs[1] || "https:").replace(":", "") };
  }
  s = s.replace(/([^:])\/{2,}/g, "$1/");
  if (/^\/[^/*]/.test(s)) { if (STATIC_EXT.test(s) || !/[A-Za-z]/.test(s)) return null; if (strict && !API_SEG.test(s) && !base) return null; return { kind: "path", template: s, base }; }
  if (/^[a-z][\w-]{0,60}(\/[\w{}\-.:%]{1,120}){1,12}\/?(\?[^\s]{0,200})?$/i.test(s) && !STATIC_EXT.test(s)) {
    if (!API_SEG.test(s) && (strict || !base)) return null;
    return { kind: "relpath", template: s, base };
  }
  return null;
}

function analyzeAst(ast, opts) {
  const o = opts || {};
  const walk = o.walk;
  const deadline = o.deadline || Infinity;
  const S = new Scopes(ast, { maxSteps: o.maxSteps || 4e6 });
  const F = makeFolder(S);
  const out = {
    api: new Map(), gql: new Map(), types: new Set(), typeFields: new Map(), opNames: new Set(), persisted: 0,
    stats: { nodes: 0, descriptors: 0, calls: 0, wrapperCalls: 0, wrappers: 0, exportMethods: 0, unresolved: 0, gqlDocs: 0, budget: null },
  };
  let tick = 0;
  const check = () => { if ((++tick & 1023) === 0 && Date.now() > deadline) throw new Budget("time budget"); };
  const funcs = [];
  const dCalls = [];

  // ---- pass 1: scope index, function list, webpack export maps ----------
  try {
    walk.fullAncestor(ast, (node, st, anc) => {
      check();
      S.index(node, anc);
      if (FN.has(node.type) && funcs.length < 20000) funcs.push(node);
      if (node.type === "CallExpression" && node.callee.type === "MemberExpression" && !node.callee.computed && node.callee.property.name === "d" && node.arguments.length === 2 && node.arguments[1].type === "ObjectExpression") dCalls.push({ node, scope: S.scopeIn(anc) });
    });
  } catch (e) { if (!(e instanceof Budget)) throw e; out.stats.budget = "pass 1: " + e.message; return finish(out); }
  out.stats.nodes = tick;

  // ---- request wrappers ---------------------------------------------------
  // A wrapper is a function whose body makes a request whose URL derives
  // from one of its parameters: { urlParam, prefix/suffix (folded),
  // method | methodParam | initParam, via }. Two rounds (wrapper of wrapper).
  const wrappers = new Map(); // fn -> descriptor
  const sinkOf = (call, scope) => requestSink(call, scope, null);
  function argMethod(init, ctx) {
    // -> { method } | { methodParam } | { initParam } | null
    if (!init) return null;
    if (init.type === "Identifier") { const r = S.resolve(init.name, init.start, ctx.scope); if (r && r.kind === "param" && ctx.markFn && r.fn === ctx.markFn) return { initParam: r.index }; }
    // Object.assign({ headers }, defaults, init): the last argument that names a method wins.
    if (init.type === "CallExpression" && init.callee.type === "MemberExpression" && !init.callee.computed && init.callee.property.name === "assign" && init.callee.object.type === "Identifier" && init.callee.object.name === "Object") {
      let res = null;
      for (const a of init.arguments.slice(0, 6)) { const m = argMethod(a, ctx); if (m) res = m; }
      return res;
    }
    const obj = F.objectOf(init, ctx, 0);
    if (!obj) return null;
    const m = objProps(obj).method || objProps(obj).type;
    if (!m) { // {...opts, body} spread of a parameter
      for (const p of obj.properties) if (p.type === "SpreadElement" && p.argument.type === "Identifier") { const r = S.resolve(p.argument.name, p.argument.start, ctx.scope); if (r && r.kind === "param" && ctx.markFn && r.fn === ctx.markFn) return { initParam: r.index }; }
      return null;
    }
    const v = F.val(m, ctx, 0);
    if (v && METHODS.test(v)) return { method: v.toUpperCase() };
    if (v && /^\u0000(\d+)\u0000$/.test(v)) return { methodParam: Number(v.slice(1, -1)) };
    if (m.type === "MemberExpression" && !m.computed && METHODS.test(m.property.name)) return { method: m.property.name.toUpperCase() };
    if (m.type === "MemberExpression" && !m.computed && m.object.type === "Identifier") { const r = S.resolve(m.object.name, m.start, ctx.scope); if (r && r.kind === "param" && ctx.markFn && r.fn === ctx.markFn) return { initParam: r.index }; }
    return null;
  }
  // A call that makes a request: -> { urlNode, initNode, method, methodParam,
  // initParam, descriptor, via } or null. ctx.markFn set during wrapper analysis.
  function requestSink(call, scope, markFn) {
    const ctx = { scope, pos: call.start, markFn };
    const cal = call.callee;
    const a0 = call.arguments[0], a1 = call.arguments[1];
    let name = null, objName = null, objNode = null;
    if (cal.type === "Identifier") name = cal.name;
    else if (cal.type === "MemberExpression" && !cal.computed && cal.property.type === "Identifier") { name = cal.property.name; objNode = cal.object; objName = objNode.type === "Identifier" ? objNode.name : objNode.type === "MemberExpression" && !objNode.computed ? objNode.property.name : objNode.type === "ThisExpression" ? "this" : null; }
    else if (cal.type === "SequenceExpression" && cal.expressions.length === 2 && cal.expressions[1].type === "MemberExpression" && !cal.expressions[1].computed) { name = cal.expressions[1].property.name; objName = "(0,x)"; }
    if (!name || !a0) return null;
    // Built-in request APIs.
    if ((name === "fetch" && (!objName || /^(window|self|globalThis)$/.test(objName))) || name === "ofetch" || name === "$fetch" || name === "useFetch" || name === "ky" || name === "makeRequest" && !wrappersByName(name)) {
      if (a0.type === "ObjectExpression") return null;
      const m = argMethod(a1, ctx) || {};
      return Object.assign({ urlNode: a0, initNode: a1, via: name, defaultMethod: name === "fetch" || name === "ky" || name === "ofetch" || name === "$fetch" ? "GET" : null }, m);
    }
    if (name === "axios" || (name === "request" && objName && /axios/i.test(objName))) {
      if (a0.type === "ObjectExpression" || (F.objectOf(a0, ctx, 0) && !F.val(a0, ctx, 0))) return { descriptor: F.objectOf(a0, ctx, 0), via: "axios(config)" };
      const m = argMethod(a1, ctx) || {};
      return Object.assign({ urlNode: a0, initNode: a1, via: "axios", defaultMethod: "GET" }, m);
    }
    if (/^(get|post|put|patch|delete|head|options)$/i.test(name) && objName && objName !== "(0,x)") {
      if (NOT_HTTP_OBJ.test(objName)) return null;
      let base = null, instance = false;
      if (objNode) { const inst = instanceBase(objNode, ctx); if (inst) { instance = true; base = inst.base; } }
      if (markFn && !instance && !CLIENT_HINT.test(objName) && !/^(default|Z|A|a)$/.test(objName)) return null;
      const bodyArg = /^(post|put|patch)$/i.test(name);
      return { urlNode: a0, initNode: bodyArg ? call.arguments[2] : a1, bodyNode: bodyArg ? a1 : null, method: name.toUpperCase(), via: (instance ? "client instance" : objName) + "." + name, base };
    }
    if (name === "open" && call.arguments.length >= 2 && a0.type === "Literal" && METHODS.test(String(a0.value))) return { urlNode: a1, method: String(a0.value).toUpperCase(), via: "XMLHttpRequest.open" };
    if (name === "sendBeacon") return { urlNode: a0, method: "POST", via: "navigator.sendBeacon" };
    if (name === "ajax" && a0.type === "ObjectExpression") return { descriptor: a0, via: "$.ajax" };
    return null;
  }
  function wrappersByName(name) { const fn = S.namedFns.get(name); return fn ? wrappers.get(fn) : null; }
  // axios.create({ baseURL }) / ky.create({ prefixUrl }) / ofetch.create(...)
  function instanceBase(objNode, ctx) {
    let n = objNode;
    if (n.type === "Identifier") { const r = S.resolve(n.name, n.start, ctx.scope); if (!r || r.kind !== "binding") return null; n = r.init; ctx = Object.assign({}, ctx, { scope: r.scope }); }
    if (n.type !== "CallExpression" || n.callee.type !== "MemberExpression" || n.callee.computed || !/^(create|extend)$/.test(n.callee.property.name)) return null;
    const cfg = n.arguments[0] && F.objectOf(n.arguments[0], ctx, 0);
    const p = cfg ? objProps(cfg) : {};
    const b = p.baseURL || p.baseUrl || p.prefixUrl;
    return { base: b ? F.val(b, ctx, 0) : null };
  }
  // Wrapper descriptor of `fn` (its body calls a sink / wrapper with a URL
  // derived from a parameter).
  function analyzeWrapper(fn) {
    if (!fn.params.length) return null;
    let found = null;
    const visit = (n, depth) => {
      if (found || !n || typeof n !== "object" || depth > 60) return;
      S.step();
      if (n !== fn && FN.has(n.type) && n.type !== "ArrowFunctionExpression") return;
      if (n.type === "CallExpression") {
        const sink = requestSink(n, fn, fn) || wrapperCall(n, fn, fn);
        if (sink && sink.urlNode) {
          const u = F.val(sink.urlNode, { scope: fn, pos: sink.urlNode.start, markFn: fn }, 0);
          const pm = u && /\u0000(\d+)\u0000/.exec(u);
          if (pm) { found = Object.assign({}, sink, { url: u, urlParam: Number(pm[1]) }); return; }
        }
      }
      for (const k in n) { if (k === "__scope") continue; const c = n[k]; if (Array.isArray(c)) { for (const x of c) if (x && typeof x.type === "string") visit(x, depth + 1); } else if (c && typeof c.type === "string") visit(c, depth + 1); }
    };
    visit(fn.body, 0);
    if (!found) return null;
    return { url: found.url, urlParam: found.urlParam, method: found.method || null, methodParam: found.methodParam != null ? found.methodParam : null, initParam: found.initParam != null ? found.initParam : null, defaultMethod: found.defaultMethod || null, via: found.via, base: found.base || null };
  }
  // Call of a known wrapper: -> sink-like object.
  function wrapperCall(call, scope, markFn) {
    const cal = call.callee;
    let w = null, wname = null;
    if (cal.type === "Identifier") { const r = S.resolve(cal.name, call.start, scope); if (r && r.kind === "binding" && FN.has(r.init.type)) { w = wrappers.get(r.init); wname = cal.name; } }
    else if (cal.type === "MemberExpression" && !cal.computed && cal.property.type === "Identifier") { wname = cal.property.name; w = wrappersByName(wname) || exportWrappers.get(wname) || null; }
    else if (cal.type === "SequenceExpression" && cal.expressions.length === 2 && cal.expressions[1].type === "MemberExpression" && !cal.expressions[1].computed) { wname = cal.expressions[1].property.name; w = exportWrappers.get(wname) || null; }
    if (!w) return null;
    const ctx = { scope, pos: call.start, markFn };
    const args = call.arguments;
    const subst = (s) => s.replace(/\u0000(\d+)\u0000/g, (m, i) => { const a = args[Number(i)]; if (!a) return "{p}"; const v = F.val(a, ctx, 1); return v != null ? v : "{" + require("./fold").hintOf(a) + "}"; });
    const res = { urlNode: null, url: subst(w.url), via: "wrapper " + wname + " (" + w.via + ")", wrapper: wname, base: w.base };
    if (w.method) res.method = w.method;
    else if (w.methodParam != null && args[w.methodParam]) { const v = F.val(args[w.methodParam], ctx, 0); if (v && METHODS.test(v)) res.method = v.toUpperCase(); else if (v && /^\u0000\d+\u0000$/.test(v)) res.methodParam = Number(v.slice(1, -1)); }
    else if (w.initParam != null) { const m = argMethod(args[w.initParam], ctx); if (m) Object.assign(res, m); res.initNode = args[w.initParam]; }
    if (!res.method && res.methodParam == null && res.initParam == null && w.defaultMethod) res.defaultMethod = w.defaultMethod;
    // URL as a synthetic node for the caller (wrapper analysis needs markers).
    res.urlNode = { type: "Literal", value: res.url, start: call.start };
    return res;
  }
  const exportWrappers = new Map();
  const exportMethods = new Map();
  try {
    for (let round = 0; round < 2; round++) {
      let added = 0;
      for (const fn of funcs) { check(); if (wrappers.has(fn)) continue; const w = analyzeWrapper(fn); if (w) { wrappers.set(fn, w); added++; } }
      // webpack 5 export maps X.d(exports, { B2: () => S }): exported
      // wrappers by export name; exported functions with ONE literal method.
      for (const d of dCalls) for (const p of d.node.arguments[1].properties) {
        const en = propName(p); const v = p.value;
        if (!en || !v || v.type !== "ArrowFunctionExpression" || v.body.type !== "Identifier") continue;
        const r = S.resolve(v.body.name, d.node.start, d.scope);
        const fn = r && r.kind === "binding" && FN.has(r.init.type) ? r.init : null;
        if (!fn) continue;
        if (wrappers.has(fn)) exportWrappers.set(en, exportWrappers.has(en) && exportWrappers.get(en) !== wrappers.get(fn) ? null : wrappers.get(fn));
        if (round === 0) {
          const ms = new Set();
          walk.simple(fn.body, { Property(q) { if (propName(q) !== "method") return; const x = q.value; const lit = x.type === "Literal" ? String(x.value) : x.type === "MemberExpression" && !x.computed ? x.property.name : null; if (lit && METHODS.test(lit)) ms.add(lit.toUpperCase()); } });
          if (ms.size === 1) { const m = Array.from(ms)[0]; exportMethods.set(en, exportMethods.has(en) && exportMethods.get(en) !== m ? null : m); }
        }
      }
      if (!added) break;
    }
  } catch (e) { if (!(e instanceof Budget)) throw e; out.stats.budget = "wrappers: " + e.message; }
  for (const [k, v] of exportWrappers) if (!v) exportWrappers.delete(k);
  out.stats.wrappers = wrappers.size;
  out.stats.exportMethods = Array.from(exportMethods.values()).filter(Boolean).length;

  // ---- pass 2: descriptors, calls, GraphQL ---------------------------------
  const opName = (anc) => {
    for (let i = anc.length - 2; i >= 0 && i > anc.length - 10; i--) {
      const a = anc[i];
      if (a.type === "MethodDefinition" || a.type === "Property") { const n = propName(a); if (n && !URL_KEYS.test(n) && !SKIP_OP.test(n) && n.length > 2 && !/^\d/.test(n)) return n; }
      if (a.type === "AssignmentExpression" && a.left.type === "MemberExpression" && !a.left.computed && a.left.property.name.length > 2) return a.left.property.name;
      if (a.type === "VariableDeclarator" && a.id.type === "Identifier" && a.id.name.length > 2) return a.id.name;
      if (a.type === "FunctionDeclaration" && a.id && a.id.name.length > 2) return a.id.name;
    }
    return null;
  };
  const keysOrExpr = (n, ctx) => {
    if (!n) return null;
    if (n.type === "CallExpression" && n.callee.type === "MemberExpression" && !n.callee.computed && n.callee.property.name === "stringify" && n.arguments[0]) n = n.arguments[0];
    const ob = n.type === "ObjectExpression" ? n : F.objectOf(n, ctx, 0);
    if (ob) return ob.properties.map((p) => (p.type === "SpreadElement" ? "..." : propName(p))).filter(Boolean).slice(0, 40);
    if (n.type === "NewExpression" && n.callee.type === "Identifier" && n.callee.name === "FormData") return "form";
    return "expr";
  };
  const addApi = (u, rec) => {
    const c = classify(u, rec.strict);
    if (!c) { out.stats.unresolved++; return; }
    let template = c.template.split("#")[0];
    const q = template.indexOf("?");
    const queryFromUrl = [];
    if (q >= 0) { for (const kv of template.slice(q + 1).split("&")) { const k = kv.split("=")[0]; if (/^[A-Za-z_][\w.[\]-]{0,40}$/.test(k)) queryFromUrl.push(k); } template = template.slice(0, q); }
    const method = rec.method ? rec.method.toUpperCase() : null;
    const key = (method || "?") + " " + (c.host || "") + (c.base || rec.base || "") + "|" + template;
    let e = out.api.get(key);
    if (!e) {
      if (out.api.size >= (o.maxApi || 1500)) { out.stats.apiDropped = (out.stats.apiDropped || 0) + 1; return; }
      e = { method, methodVia: rec.methodVia || null, template, kind: c.kind, host: c.host || null, scheme: c.scheme || null, base: c.base || rec.base || null, query: [], pathParams: [], body: null, errors: [], op: null, via: rec.via, mediaType: null, sites: 0 };
      out.api.set(key, e);
    }
    e.sites++;
    for (const k of (rec.query || []).concat(queryFromUrl)) if (typeof k === "string" && !e.query.includes(k) && e.query.length < 40) e.query.push(k);
    for (const k of rec.pathParams || []) if (!e.pathParams.includes(k) && e.pathParams.length < 20) e.pathParams.push(k);
    for (const k of rec.errors || []) if (!e.errors.includes(k) && e.errors.length < 20) e.errors.push(k);
    if (rec.body && !e.body) e.body = Array.isArray(rec.body) ? { kind: "object", keys: rec.body } : { kind: rec.body };
    if (rec.op && !e.op) e.op = rec.op;
    if (rec.mediaType && !e.mediaType) e.mediaType = rec.mediaType;
  };
  const relayLinked = (obj, ctx) => {
    const p = objProps(obj);
    const t = p.concreteType && F.val(p.concreteType, ctx, 0);
    if (t && /^[_A-Za-z]\w{0,80}$/.test(t)) {
      out.types.add(t);
      const sel = p.selections;
      if (sel && sel.type === "ArrayExpression") for (const el of sel.elements.slice(0, 300)) {
        const so = el && (el.type === "ObjectExpression" ? el : F.objectOf(el, ctx, 0));
        if (!so) continue;
        const sp = objProps(so);
        const kind = sp.kind && F.val(sp.kind, ctx, 0);
        const nm = sp.name && F.val(sp.name, ctx, 0);
        if (nm && /^(ScalarField|LinkedField)$/.test(kind || "")) addTypeField(t, nm);
      }
    }
  };
  const addTypeField = (t, f) => { if (f === "__typename" || !/^[_A-Za-z]\w{0,80}$/.test(f)) return; let a = out.typeFields.get(t); if (!a) { a = []; out.typeFields.set(t, a); } if (!a.includes(f) && a.length < 300) a.push(f); };
  const addGqlDoc = (text, source, extra) => {
    if (out.stats.gqlDocs >= (o.maxGqlDocs || 3000)) return;
    let doc = null;
    try { doc = parseDocument(text, { maxTokens: 20000 }); } catch (e) { doc = null; }
    if (!doc || !doc.defs.length) return;
    out.stats.gqlDocs++;
    for (const d of doc.defs) addGqlDef(d, source, extra);
    for (const [t, fs] of Object.entries(doc.typeFields)) for (const f of fs) addTypeField(t, f);
  };
  const addGqlDef = (d, source, extra) => {
    const name = d.name || "(anonymous)";
    const key = d.type + " " + name;
    let g = out.gql.get(key);
    if (!g) {
      if (out.gql.size >= (o.maxGql || 3000)) { out.stats.gqlDropped = (out.stats.gqlDropped || 0) + 1; return; }
      g = { type: d.type, name, vars: [], root: [], spreads: [], on: d.on || null, sources: [], persisted: false };
      out.gql.set(key, g);
    } else out.stats.gqlDuplicates = (out.stats.gqlDuplicates || 0) + 1;
    if (!g.sources.includes(source)) g.sources.push(source);
    for (const v of d.vars || []) if (!g.vars.some((x) => x.name === v.name) && g.vars.length < 60) g.vars.push(v);
    for (const r of d.root || []) if (!g.root.includes(r) && g.root.length < 40) g.root.push(r);
    for (const s of d.spreads || []) if (!g.spreads.includes(s) && g.spreads.length < 60) g.spreads.push(s);
    if (extra && extra.persisted) g.persisted = true;
  };
  const docNodeType = (t, ctx, depth) => {
    if (!t || depth > 8) return null;
    const p = objProps(t.type === "ObjectExpression" ? t : F.objectOf(t, ctx, 0));
    const k = p.kind && F.val(p.kind, ctx, 0);
    if (k === "NonNullType") { const i = docNodeType(p.type, ctx, depth + 1); return i ? i + "!" : null; }
    if (k === "ListType") { const i = docNodeType(p.type, ctx, depth + 1); return i ? "[" + i + "]" : null; }
    if (k === "NamedType") { const n = p.name && objProps(F.objectOf(p.name, ctx, 0) || {}).value; return n ? F.val(n, ctx, 0) : null; }
    return null;
  };
  const nameValue = (n, ctx) => { const ob = n && F.objectOf(n, ctx, 0); const v = ob && objProps(ob).value; return v ? F.val(v, ctx, 0) : null; };

  try {
    walk.fullAncestor(ast, (node, st, anc) => {
      check();
      if (node.type === "ObjectExpression") {
        const scope = S.scopeIn(anc);
        const ctx = { scope, pos: node.start };
        const m = objProps(node);
        // GraphQL: Relay ConcreteRequest params, normalization ASTs, DocumentNode.
        if (m.operationKind && m.name && (m.text || m.id || m.cacheID)) {
          const k = F.val(m.operationKind, ctx, 0), nm = F.val(m.name, ctx, 0);
          const text = m.text ? F.val(m.text, ctx, 0) : null;
          if (k && nm && /^(query|mutation|subscription)$/.test(k)) {
            if (text && isGqlDocStart(text)) addGqlDoc(text, "relay");
            else addGqlDef({ type: k, name: nm, vars: [], root: [] }, "relay", { persisted: true });
          }
        }
        if (m.concreteType && m.kind) relayLinked(node, ctx);
        if (m.kind && (m.definitions || m.operation || m.typeCondition)) {
          const kind = F.val(m.kind, ctx, 0);
          if (kind === "OperationDefinition" || kind === "FragmentDefinition") {
            const nm = nameValue(m.name, ctx);
            const type = kind === "FragmentDefinition" ? "fragment" : F.val(m.operation, ctx, 0);
            if (nm && type) {
              const vars = [];
              if (m.variableDefinitions && m.variableDefinitions.type === "ArrayExpression") for (const vd of m.variableDefinitions.elements.slice(0, 60)) { const vp = objProps(vd); const vn = vp.variable && nameValue(objProps(F.objectOf(vp.variable, ctx, 0) || {}).name, ctx); const vt = docNodeType(vp.type, ctx, 0); if (vn) vars.push({ name: vn, type: vt || "?" }); }
              const root = [];
              const ss = m.selectionSet && objProps(F.objectOf(m.selectionSet, ctx, 0) || {}).selections;
              if (ss && ss.type === "ArrayExpression") for (const el of ss.elements.slice(0, 60)) { const ep = objProps(el && F.objectOf(el, ctx, 0) || {}); if (ep.kind && F.val(ep.kind, ctx, 0) === "Field") { const fn = nameValue(ep.name, ctx); if (fn && fn !== "__typename") root.push(fn); } }
              const on = kind === "FragmentDefinition" ? nameValue(objProps(F.objectOf(m.typeCondition, ctx, 0) || {}).name, ctx) : null;
              addGqlDef({ type, name: nm, vars, root, on }, "documentnode");
              if (on) for (const r of root) addTypeField(on, r);
            }
          }
        }
        if (m.operationName) { const v = F.val(m.operationName, ctx, 0); if (v && /^[_A-Za-z]\w{0,80}$/.test(v) && out.opNames.size < 500) out.opNames.add(v); }
        if (m.sha256Hash) { const v = F.val(m.sha256Hash, ctx, 0); if (v && /^[0-9a-f]{64}$/.test(v)) out.persisted++; }
        // Request descriptors { url, method, path, query, body, errors }.
        const uk = Object.keys(m).find((k) => URL_KEYS.test(k));
        if (!uk) return;
        const u = F.val(m[uk], ctx, 0);
        if (u == null) return;
        const mm = m.method || m.type;
        let method = mm ? F.val(mm, ctx, 0) : null;
        if (!method && mm && mm.type === "MemberExpression" && !mm.computed && METHODS.test(mm.property.name)) method = mm.property.name;
        if (method && !METHODS.test(method)) method = null;
        let methodVia = method ? "literal" : null;
        const par = anc[anc.length - 2];
        if (!method && par && par.type === "CallExpression" && par.arguments[0] === node) {
          const cal = par.callee;
          const en = cal.type === "SequenceExpression" && cal.expressions[1] && cal.expressions[1].type === "MemberExpression" && !cal.expressions[1].computed ? cal.expressions[1].property.name : cal.type === "MemberExpression" && !cal.computed ? cal.property.name : null;
          if (en && exportMethods.get(en)) { method = exportMethods.get(en); methodVia = "export-map wrapper " + en; }
        }
        const siblings = Object.keys(m).filter((k) => REQ_SIBLINGS.test(k));
        const hasReq = !!method || siblings.length > 0;
        if (uk === "path" && !method && !API_SEG.test(u)) return; // client routes, not API
        if (!method && Object.keys(m).some((k) => ROUTE_KEYS.test(k))) return; // router entry
        out.stats.descriptors++;
        addApi(u, { method, methodVia, strict: !hasReq, via: "descriptor", op: opName(anc),
          pathParams: m.path && m.path.type === "ObjectExpression" ? objKeys(m.path) : null,
          query: objKeys(m.query || m.params || m.searchParams || null) || [],
          body: m.body ? keysOrExpr(m.body, ctx) : m.data ? keysOrExpr(m.data, ctx) : m.json ? keysOrExpr(m.json, ctx) : m.formData ? "form" : null,
          errors: m.errors ? (objKeys(m.errors) || []).filter((k) => /^\d{3}$/.test(k)) : [],
          mediaType: m.mediaType ? F.val(m.mediaType, ctx, 0) : null });
        return;
      }
      if (node.type === "CallExpression") {
        const scope = S.scopeIn(anc);
        const sink = requestSink(node, scope, null) || wrapperCall(node, scope, null);
        if (!sink) {
          // (0, x.B2)(url, init) through an export-map method (INFERRED).
          const cal = node.callee;
          const en = cal.type === "SequenceExpression" && cal.expressions[1] && cal.expressions[1].type === "MemberExpression" && !cal.expressions[1].computed ? cal.expressions[1].property.name : null;
          if (en && exportMethods.get(en) && node.arguments[0] && node.arguments[0].type !== "ObjectExpression") {
            const u = F.val(node.arguments[0], { scope, pos: node.start }, 0);
            if (u != null) { out.stats.calls++; addApi(u, { method: exportMethods.get(en), methodVia: "export-map wrapper " + en, strict: true, via: "export-map wrapper", op: opName(anc) }); }
          }
          return;
        }
        if (sink.descriptor) return; // the object literal is handled as a descriptor
        // A wrapper whose parameter supplies the PATH (base + p) is reported
        // through its call sites, not as "/base{p}"; one whose parameter fills
        // a segment ("/sessions/" + id) is an endpoint itself.
        for (let i = anc.length - 2; i >= 0; i--) {
          const fn = anc[i];
          if (!FN.has(fn.type)) continue;
          if (wrappers.has(fn) && sink.urlNode) { const wu = F.val(sink.urlNode, { scope, pos: node.start, markFn: fn }, 0); if (wu && /(^|[^/])\u0000\d+\u0000/.test(wu.split("?")[0])) { out.stats.wrapperBodies = (out.stats.wrapperBodies || 0) + 1; return; } }
          break;
        }
        const ctx = { scope, pos: node.start };
        const u = sink.url != null ? sink.url : F.val(sink.urlNode, ctx, 0);
        if (u == null) { out.stats.unresolved++; return; }
        if (/\u0000/.test(u)) return;
        if (sink.wrapper) out.stats.wrapperCalls++; else out.stats.calls++;
        let method = sink.method || null, methodVia = sink.method ? (sink.wrapper ? "wrapper" : /\.(get|post|put|patch|delete|head|options)$/i.test(sink.via) ? "client method" : "literal") : null;
        if (!method && sink.defaultMethod) { method = sink.defaultMethod; methodVia = "default"; }
        let body = null;
        if (sink.bodyNode) body = keysOrExpr(sink.bodyNode, ctx);
        else if (sink.initNode) { const ob = F.objectOf(sink.initNode, ctx, 0); if (ob) { const ip = objProps(ob); if (ip.body) body = keysOrExpr(ip.body, ctx); else if (ip.json) body = keysOrExpr(ip.json, ctx); } }
        let base = sink.base || null;
        if (!base && /\.(get|post|put|patch|delete|head|options)$/.test(sink.via) && node.callee.type === "MemberExpression") { const ib = instanceBase(node.callee.object, ctx); if (ib && ib.base) base = ib.base; }
        let url = u;
        if (base && !/^(https?:)?\/\//.test(u)) url = base.replace(/\/+$/, "") + (u.startsWith("/") ? "" : "/") + u;
        addApi(url, { method, methodVia, strict: !REAL_SINK.test(sink.via), via: sink.via, op: opName(anc), body, base: null });
        return;
      }
      if (node.type === "Literal" && typeof node.value === "string" && node.value.length > 12 && isGqlDocStart(node.value)) { addGqlDoc(node.value, "string"); return; }
      if (node.type === "TemplateLiteral" && node.quasis.length) {
        const first = node.quasis[0].value.cooked || "";
        const par = anc[anc.length - 2];
        const tagged = par && par.type === "TaggedTemplateExpression" && par.quasi === node && /^(gql|graphql)$/.test(par.tag.type === "Identifier" ? par.tag.name : par.tag.type === "MemberExpression" && !par.tag.computed ? par.tag.property.name : "");
        if (tagged || isGqlDocStart(first)) addGqlDoc(node.quasis.map((q) => q.value.cooked || "").join("\n"), tagged ? "gql-tag" : "string");
      }
    });
  } catch (e) { if (!(e instanceof Budget)) throw e; out.stats.budget = "pass 2: " + e.message; }
  return finish(out);
}

function finish(out) {
  return {
    api: Array.from(out.api.values()),
    gql: Array.from(out.gql.values()),
    types: Array.from(out.types).slice(0, 2000),
    typeFields: Object.fromEntries(Array.from(out.typeFields.entries()).slice(0, 2000)),
    opNames: Array.from(out.opNames),
    persisted: out.persisted,
    stats: out.stats,
  };
}

module.exports = { analyzeAst, classify };
