"use strict";

// Canonical identity (v3 M2.5): ONE normalizer for "the same endpoint" across
// collectors, analyzers, decoders, the knowledge graph and the diff. Inputs
// are URLs that were already redacted at ingest (typed tags such as
// "[REDACTED:uuid-v4:len=36]"); nothing here ever sees a raw value.
//
//   segmentClass(seg)        -> null (literal) | "int" | "uuid" | "objectid" | ...
//   templatePath(pathname)   -> "/users/{int}/orders/{uuid}"
//   endpointKey(method, url, op?) -> "GET api.example.com/users/{int}#op"
//   endpointId(...)          -> "ep:" + 12 hex (stable across scans)
//   templatizeObserved(obs)  -> schema-gated merging of literal segments
//
// Schema-gated templating: a literal path position becomes a parameter only
// when (a) it holds >= 3 distinct values across observations AND (b) the
// responses at the sibling paths share one response shape, AND (c) none of
// the values is a code-attested literal (a route string found in the site's
// own JavaScript). A cardinality-only rule merged 300 distinct resources into
// one endpoint and swallowed "/products/new".

const crypto = require("crypto");

const TAG = /^\[REDACTED[: ](?:([a-z0-9:_-]{1,40}):)?len=\d+\]$/;

// Class of one (redacted) path segment; null = keep the literal.
function segmentClass(seg) {
  let s = String(seg || "");
  try { s = decodeURIComponent(s); } catch (e) {}
  if (!s) return null;
  const t = TAG.exec(s);
  if (t) {
    const shape = t[1] || "token";
    if (/^uuid/.test(shape)) return "uuid";
    if (/^prefixed:/.test(shape)) return shape.split(":")[1] + "_id";
    return shape.replace(/[^a-z0-9_]/g, "_");
  }
  if (/^\d+$/.test(s)) return /^(19|20)\d\d$/.test(s) ? null : "int"; // years stay literal (date paths)
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return "uuid";
  if (/^[0-9a-f]{24}$/i.test(s)) return "objectid";
  if (/^[0-9a-f]{16,}$/i.test(s)) return "hex";
  if (/^\{[a-z0-9_]+\}$/i.test(s)) return s.slice(1, -1); // already a template
  return null;
}

function templatePath(pathname) {
  const segs = String(pathname || "/").split("/");
  return segs.map((s) => { const c = segmentClass(s); return c ? "{" + c + "}" : s; }).join("/") || "/";
}

function parse(url) {
  try { return new URL(url); } catch (e) { try { return new URL(url, "https://unknown.invalid"); } catch (x) { return null; } }
}

// "GET api.example.com/users/{int}" (+ "#OperationName" for GraphQL / RPC).
function endpointKey(method, url, op) {
  const u = parse(url);
  const host = u ? u.host.toLowerCase() : "?";
  const path = u ? templatePath(u.pathname) : templatePath(String(url));
  return String(method || "GET").toUpperCase() + " " + host + path + (op ? "#" + op : "");
}

function endpointId(method, url, op) {
  return "ep:" + crypto.createHash("sha1").update(endpointKey(method, url, op)).digest("hex").slice(0, 12);
}

function hostId(host) { return "host:" + String(host || "").toLowerCase(); }

// Schema-gated templating over observations of literal paths.
//   obs: [{ method, host, path (already templatePath'ed), shapeHash? }]
//   opts.attested: Set of literal paths / segments found in first-party code
// Returns Map(originalKey -> mergedKey) for keys that were generalized.
const CONTAINER_SEG = /^(|api|apis|rest|v\d+(\.\d+)?|public|internal|admin|graphql|rpc|json|data)$/i;
const PLAIN_WORD = /^[a-z][a-z_]{1,39}$/;
function templatizeObserved(obs, opts) {
  const o = opts || {};
  const attested = o.attested || new Set();
  const minDistinct = o.minDistinct || 3;
  const keyOf = (x) => x.method + " " + x.host + x.path;
  const out = new Map();
  const bySig = new Map();
  for (const x of obs) {
    const segs = x.path.split("/");
    const sig = x.method + " " + x.host + " " + segs.length;
    if (!bySig.has(sig)) bySig.set(sig, []);
    bySig.get(sig).push(Object.assign({ segs }, x));
  }
  for (const list of bySig.values()) {
    if (list.length < minDistinct) continue;
    const n = list[0].segs.length;
    for (let i = 1; i < n; i++) {
      // Siblings: same segments everywhere except position i.
      const buckets = new Map();
      for (const x of list) {
        if (/^\{.*\}$/.test(x.segs[i])) continue;
        const k = x.segs.map((s, j) => (j === i ? "*" : s)).join("/");
        if (!buckets.has(k)) buckets.set(k, []);
        buckets.get(k).push(x);
      }
      for (const [k, all] of buckets) {
        // Code-attested literals are never merged; the rest is grouped by
        // response shape (unknown shape = never merged).
        const byShape = new Map();
        for (const m of all) {
          if (attested.has(m.segs[i]) || attested.has(m.path) || !m.shapeHash) continue;
          if (!byShape.has(m.shapeHash)) byShape.set(m.shapeHash, []);
          byShape.get(m.shapeHash).push(m);
        }
        for (const members of byShape.values()) {
          if (new Set(members.map((m) => m.segs[i])).size < minDistinct) continue;
          // Collection names, not values: plain words right under a container
          // segment (/api/v1/owners, /api/v1/stores with the same generic
          // envelope) are never merged into one template.
          if (CONTAINER_SEG.test(members[0].segs[i - 1] || "") && members.every((m) => PLAIN_WORD.test(m.segs[i]))) continue;
          const merged = k.replace("*", "{" + (paramNameFor(members[0].segs, i) || "param") + "}");
          for (const m of members) out.set(keyOf(m), m.method + " " + m.host + merged);
        }
      }
    }
  }
  // Propagation: a value that was generalized under a path prefix is the same
  // parameter wherever it appears under that prefix (one call to
  // /articles/<slug>/comments is a {article_slug} once /articles/<slug> was
  // generalized from three different slugs). Host-level, any method.
  const known = new Map(); // host + prefix (segments before i) -> { name, values }
  for (const x of obs) {
    const merged = out.get(keyOf(x)); if (!merged) continue;
    const mpath = merged.slice(merged.indexOf("/"));
    const ms = mpath.split("/"), os = x.path.split("/");
    if (ms.length !== os.length) continue;
    for (let i = 1; i < ms.length; i++) {
      const pm = /^\{([a-z0-9_]+)\}$/i.exec(ms[i]);
      if (!pm || /^\{/.test(os[i])) continue;
      const pk = x.host + " " + os.slice(0, i).join("/");
      const e = known.get(pk) || { name: pm[1], values: new Set() };
      e.values.add(os[i]); known.set(pk, e);
    }
  }
  if (known.size) for (const x of obs) {
    const segs = (out.has(keyOf(x)) ? out.get(keyOf(x)).slice(out.get(keyOf(x)).indexOf("/")) : x.path).split("/");
    let changed = false;
    for (let i = 1; i < segs.length; i++) {
      const pk = x.host + " " + x.path.split("/").slice(0, i).join("/");
      const e = known.get(pk);
      if (e && e.values.has(segs[i]) && !attested.has(segs[i])) { segs[i] = "{" + e.name + "}"; changed = true; }
    }
    if (changed) out.set(keyOf(x), x.method + " " + x.host + segs.join("/"));
  }
  return out;
}

// Route templates the client itself declares (Next.js router-state trees:
// "rs-tree:/team/{member} | /dashboard") name the dynamic segments of the
// paths it requests. A literal path matching a declared template on every
// literal segment takes that template ("/team/quillon" -> "/team/{member}"),
// so a dynamic value is never published as a literal. Exact literal routes
// win; among templates the most literal one wins.
function routeHintsOf(header) {
  const s = String(header || "");
  if (!/^rs-tree:\//.test(s)) return [];
  return s.slice(8).split(" | ").filter((r) => /^\/[\w{}./-]{0,200}$/.test(r) && !/__(all|opt)\}/.test(r));
}
function routeHintFor(path, hints) {
  const ps = String(path || "").split("/");
  let best = null, bestLit = -1;
  for (const h of hints || []) {
    if (h === path) return null; // a literal route: nothing to template
    const hs = h.split("/");
    if (hs.length !== ps.length) continue;
    let lit = 0, ok = true, differs = false;
    for (let i = 1; i < hs.length && ok; i++) {
      if (/^\{[^}]+\}$/.test(hs[i])) { if (ps[i] !== hs[i]) differs = true; continue; }
      if (hs[i] !== ps[i]) ok = false; else lit++;
    }
    if (ok && differs && lit > bestLit) { best = h; bestLit = lit; }
  }
  return best;
}

// "/users/{x}" -> "user"; "/articles/{x}" -> "article"; else null.
function paramNameFor(segs, i) {
  const prev = String(segs[i - 1] || "").toLowerCase();
  if (!/^[a-z][a-z_-]{1,30}$/.test(prev)) return null;
  const one = prev.split("-").map((w, k, a) => (k === a.length - 1 ? require("../datamodel/names").singular(w) : w)).join("_");
  return one + "_slug";
}

// The observed operation a request belongs to: an operation whose template IS
// the request's path wins over a templated sibling that would also match
// (/posts/recent is its own operation, not /posts/{post_slug}).
function findOperation(ops, method, host, path) {
  let wild = null;
  for (const o of ops || []) {
    if (o.codeOnly || o.method !== method || o.host !== host) continue;
    if (o.template === path) return o;
    if (!wild) {
      const a = String(o.template).split("/"), b = String(path).split("/");
      if (a.length === b.length && a.every((x, i) => /^\{[^}]*\}$/.test(x) || x === b[i])) wild = o;
    }
  }
  return wild;
}

module.exports = { routeHintsOf, routeHintFor, segmentClass, templatePath, endpointKey, endpointId, hostId, templatizeObserved, paramNameFor, findOperation };
