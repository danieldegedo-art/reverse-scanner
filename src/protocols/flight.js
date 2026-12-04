"use strict";

// React Server Components "Flight" decoder (v3 M4 C2) for text/x-component
// bodies (Next.js App Router RSC payloads and server-action responses).
//
// Row grammar (ReactFlightClient): <hex id>:<tag><payload>\n, except the
// length-prefixed rows (T text and the binary typed-array tags) which are
// <hex id>:<tag><hex byte length>,<bytes>. Tags: I module reference (client
// component), H hint (HL preload ...), E error, D / W / N / J dev and
// profiling rows, R r X x C streams, P postpone; otherwise a JSON model row.
//
// Value-free output: row and tag counts, client component export names and
// the app routes their chunks belong to (app/blog/[slug]/page -> /blog/{slug}),
// prop KEY sets of client elements (the server -> client contract), error
// rows (counted, digests dropped), server-reference markers ($h / $F, counted),
// the router tree carried by the root row (dynamic segment values dropped),
// T text as a byte count only.

const C = require("./common");

const LEN_TAGS = new Set(["T", "A", "O", "o", "U", "S", "s", "L", "l", "G", "g", "M", "m", "V", "b"]);
const TAG_NAMES = { I: "import", H: "hint", E: "error", T: "text", D: "debug", W: "console", N: "timing", J: "json-legacy", R: "stream", r: "stream", X: "stream", x: "stream", C: "close", P: "postpone" };
const MAX_ROWS = 20000;

function sniff(meta, head) {
  const ws = [];
  if (/text\/x-component/i.test(meta.mime || "")) ws.push(0.8);
  const u = C.urlOf(meta.url);
  if (u && u.searchParams.has("_rsc")) ws.push(0.4);
  const h = typeof head === "string" ? head : head ? head.toString("latin1") : "";
  if (/^[0-9a-f]{1,8}:(I|HL|E|T[0-9a-f]+,|\[|\{|"\$)/.test(h)) ws.push(0.4);
  return C.score(ws);
}

// Chunk path -> app route template: "static/chunks/app/blog/%5Bslug%5D/page-abc.js"
function routeOfChunk(ch) {
  if (typeof ch !== "string") return null;
  let s = ch; try { s = decodeURIComponent(ch); } catch (e) {}
  const m = /(?:^|\/)app\/(.*?)(?:\/)?(page|layout|loading|error|not-found|template|default|route)(?:-[0-9a-f]{6,})?\.js$/.exec(s);
  if (!m) return null;
  return { route: segsToTpl(m[1].split("/").filter(Boolean)), file: m[2] };
}
function segsToTpl(segs) {
  const out = { s: [], j: [] };
  for (const seg of segs.slice(0, 20)) {
    let v;
    if (/^\(.+\)$/.test(seg)) continue; // route group: not a URL segment
    if (/^@/.test(seg)) v = C.ident(seg.slice(1)) ? "slot_" + seg.slice(1) : "{x}";
    else if (/^\[\[\.\.\.([A-Za-z_]\w{0,40})\]\]$/.test(seg)) v = "{" + seg.slice(5, -2) + "__opt}";
    else if (/^\[\.\.\.([A-Za-z_]\w{0,40})\]$/.test(seg)) v = "{" + seg.slice(4, -1) + "__all}";
    else if (/^\[([A-Za-z_]\w{0,40})\]$/.test(seg)) v = "{" + seg.slice(1, -1) + "}";
    else v = C.ident(seg) && !C.isIdSegment(seg) ? seg : "{x}";
    out.s.push(v); out.j.push(47);
  }
  if (!out.s.length) { out.s.push("{empty}"); out.j.push(47); }
  return out;
}

// Router state tree tuples: [segment, { children: [...], <slot>: [...] }, ...]
// segment = "name" | ["param", "<value>", "d"|"c"|"oc"|"ci(..)"...]
function isSeg(x) { return typeof x === "string" || (Array.isArray(x) && x.length >= 3 && typeof x[0] === "string" && typeof x[2] === "string" && /^(d|c|oc|ci|ci\(.+\))/.test(x[2])); }
function isTree(a) {
  return Array.isArray(a) && a.length >= 2 && isSeg(a[0]) && a[1] && typeof a[1] === "object" && !Array.isArray(a[1]) && Object.keys(a[1]).length > 0 && Object.values(a[1]).every((v) => Array.isArray(v) && v.length >= 2 && isSeg(v[0]));
}
function treeRoutes(tree, budget) {
  const routes = new Map();
  let nodes = 0;
  const walk = (t, segs, depth) => {
    if (!isTree(t) && !(Array.isArray(t) && isSeg(t[0]))) return;
    if (++nodes > 2000 || depth > 30) return;
    budget.take(1);
    const seg = t[0];
    let next = segs;
    if (typeof seg === "string") {
      if (/^__PAGE__/.test(seg)) { const tp = segsToTpl(segs); routes.set(C.tplString(tp), tp); return; }
      if (/^__DEFAULT__/.test(seg)) return;
      if (seg !== "" && !/^\(.+\)$/.test(seg)) next = segs.concat(seg);
    } else {
      const kind = seg[2];
      next = segs.concat(kind === "c" ? "[..." + seg[0] + "]" : kind === "oc" ? "[[..." + seg[0] + "]]" : "[" + seg[0] + "]");
    }
    const par = t[1] && typeof t[1] === "object" && !Array.isArray(t[1]) ? t[1] : {};
    for (const k of Object.keys(par).slice(0, 20)) walk(par[k], k === "children" ? next : next.concat("@" + k), depth + 1);
  };
  walk(tree, [], 0);
  return Array.from(routes.values());
}
function findTrees(v, budget, out, depth) {
  if (out.length >= 4 || depth > 12 || !v || typeof v !== "object") return;
  budget.take(1);
  if (isTree(v)) { out.push(v); return; }
  if (Array.isArray(v)) { for (const x of v.slice(0, 50)) findTrees(x, budget, out, depth + 1); return; }
  for (const k of Object.keys(v).slice(0, 50)) findTrees(v[k], budget, out, depth + 1);
}

function decode(input, ctx) {
  const buf = input.buf || Buffer.from(String(input.text || ""), "utf-8");
  const budget = ctx.budget;
  budget.take(Math.ceil(buf.length / 8) + 1);
  const tags = {};
  const imports = new Map(); // row id -> { name, routes }
  const elements = new Map(); // "$L<id>" -> prop keys
  let rows = 0, errors = 0, textBytes = 0, serverRefs = 0, parseErrors = 0, truncated = false, root = null;
  const models = [];
  let i = 0;
  const n = buf.length;
  while (i < n) {
    if (rows >= MAX_ROWS) { truncated = true; break; }
    // id
    let j = i;
    while (j < n && j - i < 9 && ((buf[j] >= 48 && buf[j] <= 57) || (buf[j] >= 97 && buf[j] <= 102))) j++;
    if (j === i || buf[j] !== 58) { // not a row: skip to the next line
      const nl = buf.indexOf(10, i); parseErrors++; if (nl < 0) break; i = nl + 1; continue;
    }
    const id = buf.toString("latin1", i, j);
    i = j + 1;
    const t = String.fromCharCode(buf[i]);
    if (LEN_TAGS.has(t) && /[0-9a-f]/.test(String.fromCharCode(buf[i + 1] || 0))) {
      const comma = buf.indexOf(44, i + 1);
      if (comma < 0 || comma - i > 10) { parseErrors++; break; }
      const len = parseInt(buf.toString("latin1", i + 1, comma), 16);
      if (!Number.isFinite(len)) { parseErrors++; break; }
      tags[t === "T" ? "T" : "binary"] = (tags[t === "T" ? "T" : "binary"] || 0) + 1;
      if (t === "T") textBytes += len;
      rows++;
      i = comma + 1 + len;
      continue;
    }
    const nl = buf.indexOf(10, i);
    const end = nl < 0 ? n : nl;
    let tag = "json", payloadStart = i;
    if (t === "H") { const t2 = String.fromCharCode(buf[i + 1] || 0); tag = /[A-Z]/.test(t2) ? "H" + t2 : "H"; payloadStart = i + tag.length; }
    else if (TAG_NAMES[t]) { tag = t; payloadStart = i + 1; }
    tags[tag] = (tags[tag] || 0) + 1;
    rows++;
    const payload = buf.toString("utf-8", payloadStart, end);
    i = end + 1;
    if (tag === "E") { errors++; continue; }
    if (tag === "I") {
      const v = C.jsonParse(payload, budget);
      let name = null, chunks = [];
      if (Array.isArray(v)) { chunks = Array.isArray(v[1]) ? v[1] : []; name = typeof v[2] === "string" ? v[2] : null; }
      else if (v && typeof v === "object") { chunks = Array.isArray(v.chunks) ? v.chunks : []; name = typeof v.name === "string" ? v.name : null; }
      const routes = [];
      for (const ch of chunks.slice(0, 40)) { const r = routeOfChunk(ch); if (r && !routes.some((x) => C.tplString(x.route) === C.tplString(r.route) && x.file === r.file)) routes.push(r); }
      imports.set(id, { name: name === "" ? "*" : C.ident(name) || "{x}", routes: routes.slice(0, 6) });
      continue;
    }
    if (tag !== "json" && tag !== "J") continue;
    if (payload.length > 2 * 1024 * 1024) { truncated = true; continue; }
    const v = C.jsonParse(payload, budget);
    if (v === undefined) { parseErrors++; continue; }
    if (id === "0" && root == null) root = v;
    if (models.length < 400) models.push(v);
  }
  // Walk JSON model rows: client elements, server references, router trees.
  let nodes = 0;
  const walk = (v, depth) => {
    if (++nodes > 200000 || depth > 60) { truncated = true; return; }
    if (nodes % 64 === 0) budget.take(64);
    if (typeof v === "string") { if (/^\$[hF][0-9a-f]/.test(v)) serverRefs++; return; }
    if (!v || typeof v !== "object") return;
    if (Array.isArray(v)) {
      if (v.length === 4 && v[0] === "$" && typeof v[1] === "string") {
        const ref = /^\$L([0-9a-f]{1,8})$/.exec(v[1]);
        const props = v[3] && typeof v[3] === "object" && !Array.isArray(v[3]) ? v[3] : null;
        if (ref && props && elements.size < 200) { const s = elements.get(ref[1]) || new Set(); for (const k of C.keysOf(props, 40)) if (k !== "children" && s.size < 60) s.add(k); elements.set(ref[1], s); }
      }
      for (const x of v.slice(0, 5000)) walk(x, depth + 1);
      return;
    }
    for (const k of Object.keys(v).slice(0, 500)) walk(v[k], depth + 1);
  };
  for (const m of models) walk(m, 0);
  const trees = [];
  if (root) findTrees(root, budget, trees, 0);
  const routeMap = new Map();
  for (const tr of trees) for (const r of treeRoutes(tr, budget)) routeMap.set(C.tplString(r), r);
  const components = [];
  for (const [rid, imp] of imports) {
    const props = elements.get(rid);
    components.push({ name: imp.name, routes: imp.routes.length ? imp.routes.map((r) => ({ route: r.route, file: r.file })) : undefined, props: props && props.size ? Array.from(props) : undefined, rendered: !!props || undefined });
    if (components.length >= 120) break;
  }
  const rec = { kind: "rsc.flight", rows, bytes: buf.length, tags, components, errors, serverRefs, textBytes, routes: Array.from(routeMap.values()).slice(0, 80) };
  if (root && !Array.isArray(root) && typeof root === "object") { rec.rootKeys = C.keysOf(root, 20); if (typeof root.b === "string") rec.hasBuildId = true; if ("a" in root) rec.actionResult = true; }
  else if (Array.isArray(root) && typeof root[0] === "string" && Array.isArray(root[1])) rec.hasBuildId = true;
  if (parseErrors) rec.parseErrors = parseErrors;
  if (truncated) rec.truncated = true;
  return { records: rows ? [rec] : [], stats: { units: rows, bytes: buf.length } };
}

module.exports = { id: "flight", version: 1, transports: ["http-body"], sniff, decode, routeOfChunk, treeRoutes, segsToTpl };
