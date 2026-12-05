"use strict";

// Protocol decoders analyzer (v3 M4). Merges the value-free decoder records
// (src/protocols/*) carried by the bundle - rec.reqDecoded (request bodies),
// rec.decoded (response bodies, SSE bodies, GET GraphQL URLs) and
// channel.decoded (WebSocket / EventSource frames) - across every non-leak
// pass into facts.protocols:
//
//   graphql   operations (one identity per operation: endpointKey(..., op),
//             which splits the single /graphql row, B4), a PARTIAL schema
//             typed from the documents the page sent and the responses it got
//             (sdl = schema.partial.graphql text) with per-field confidence:
//             CONFIRMED only when the page sent the document and the server
//             answered data without errors (a valid execution implies every
//             selected field and argument exists); INFERRED otherwise. Never
//             introspection: the scanner sends nothing.
//   realtime  per-socket catalog (protocol, confidence, namespaces, topics,
//             events with payload field lists, Supabase tables) + AsyncAPI 3.0
//   baas      PostgREST / Supabase tables, columns, embeds (foreign keys),
//             filter operators, rpc functions, counts; tRPC procedures;
//             JSON-RPC methods; Firestore collections and field types
//   next      RSC Flight payloads (client components, routes, errors, server
//             references), server actions (Next-Action ids), router routes
//   ai        AI streaming endpoints: provider format, model ids, tool names
//             and argument keys, text as counts only
//   stats     per-decoder inputs / records / errors, caps hit
//   graph     claims for the knowledge graph (analyzers/index.js GRAPH_SOURCES)
//
// Pure: no Electron, no filesystem, no network. Everything in here is already
// value-free (the registry sanitizes decoder records); this module only
// merges, types and counts.

const { endpointKey, templatePath } = require("../model/ids");
const { isLeakPass } = require("../model/evidence");
const { printType } = require("../protocols/graphql-doc");
const { tplString, modelString } = require("../protocols/common");

const W = { direct: 8, code: 3, heuristic: 3, page: 1.5 };
const CAP = { ops: 400, types: 300, fieldsPerType: 200, sockets: 60, sigs: 200, tables: 300, procs: 300, methods: 300, collections: 200, components: 300, actions: 200, routes: 200, ai: 60, sdlBytes: 256 * 1024 };
const ROOT = { query: "Query", mutation: "Mutation", subscription: "Subscription" };
const BY = "protocols@1";

function parseUrl(u) { try { return new URL(u); } catch (e) { return null; } }
const hostTpl = (u) => u.host.toLowerCase() + templatePath(u.pathname);
const add = (set, v, max) => { if (v != null && v !== "" && (!max || set.size < max || set.has(v))) set.add(v); };
const arr = (s, n) => Array.from(s).slice(0, n || 200);
const isName = (s) => typeof s === "string" && /^[_A-Za-z][_0-9A-Za-z]{0,79}$/.test(s);

// ---------------------------------------------------------------- graph ----
function Graph() {
  const nodes = new Map(), edges = new Map(), attrs = [];
  const claimInto = (t, c, ev) => {
    const k = c.signal + (c.against ? "|against" : "");
    let e = t.claims.get(k);
    if (!e) { e = Object.assign({ evs: [], n: 0 }, c); t.claims.set(k, e); }
    e.n++;
    if (ev && e.evs.length < 40 && !e.evs.some((x) => x.pass === ev.pass && x.id === ev.id)) e.evs.push(ev);
  };
  return {
    node(type, key, a, c, ev) {
      const id = type + ":" + key;
      let t = nodes.get(id);
      if (!t) { if (nodes.size >= 4000) return null; t = { type, key, attrs: {}, claims: new Map() }; nodes.set(id, t); }
      if (a) for (const [k, v] of Object.entries(a)) if (v !== undefined) t.attrs[k] = v;
      if (c) claimInto(t, c, ev);
      return { type, key };
    },
    edge(type, from, to, a, c, ev) {
      if (!from || !to) return;
      const id = type + "|" + from.type + ":" + from.key + "|" + to.type + ":" + to.key;
      let t = edges.get(id);
      if (!t) { if (edges.size >= 8000) return; t = { type, from, to, attrs: {}, claims: new Map() }; edges.set(id, t); }
      if (a) for (const [k, v] of Object.entries(a)) if (v !== undefined) t.attrs[k] = v;
      if (c) claimInto(t, c, ev);
    },
    attr(node, name, value, c) { if (node && attrs.length < 4000) attrs.push({ node, name, value, claim: c }); },
    toJSON() {
      // One claim per distinct evidence item (up to 5), so repeated
      // observations raise the fused belief the same way bkg's own do.
      const claims = (t) => {
        const out = [];
        for (const e of t.claims.values()) {
          const k = Math.max(1, Math.min(5, e.evs.length || 1));
          for (let i = 0; i < k; i++) {
            const c = { signal: e.signal, w: e.w };
            if (e.direct) c.direct = true; if (e.against) c.against = true; if (e.family) c.family = e.family;
            c.ev = k === 1 ? e.evs.slice(0, 8) : [e.evs[i]];
            out.push(c);
          }
        }
        return out;
      };
      return {
        nodes: Array.from(nodes.values()).map((t) => ({ type: t.type, key: t.key, attrs: Object.keys(t.attrs).length ? t.attrs : undefined, claims: claims(t) })),
        edges: Array.from(edges.values()).map((t) => ({ type: t.type, from: t.from, to: t.to, attrs: Object.keys(t.attrs).length ? t.attrs : undefined, claims: claims(t) })),
        attrs,
      };
    },
  };
}

// ---------------------------------------------------------------- stats ----
function addStats(S, stats, input) {
  for (const [id, v] of Object.entries(stats || {})) {
    const s = S[id] || (S[id] = { inputs: 0, records: 0, errors: 0, budgetExhausted: 0, frames: 0 });
    if (input === "frames") s.frames += v.frames || 0; else s.inputs++;
    s.records += v.records || 0;
    if (v.error) { s.errors++; if (/budget/.test(String(v.error))) s.budgetExhausted++; }
  }
}

// -------------------------------------------------------------- GraphQL ----
function gqlState() {
  return { ops: new Map(), types: new Map(), endpoints: new Map(), rejected: new Map(), unknownArgs: new Map(), introspectionByPage: 0, persistedNotFound: 0, responsesOnly: 0, truncated: false, parseErrors: {} };
}
function gType(G, name, how) {
  let t = G.types.get(name);
  if (!t) {
    if (G.types.size >= CAP.types) { G.truncated = true; return null; }
    t = { name, how, fields: new Map(), possible: new Set() };
    G.types.set(name, t);
  }
  if (how === "typename" || how === "root" || how === "fragment" || (how === "error" && t.how !== "typename")) t.how = t.how === "root" ? "root" : how;
  return t;
}
function scalarOf(entry, fieldName) {
  if (!entry || !entry.k || !entry.k.length) return null;
  const k = entry.k.filter((x) => x !== "null" && x !== "emptyList");
  if (!k.length) return null;
  if (k.length === 1 && k[0] === "string") return fieldName === "id" ? "ID" : "String";
  if (k.every((x) => x === "int")) return fieldName === "id" ? "ID" : "Int";
  if (k.every((x) => x === "int" || x === "float")) return "Float";
  if (k.length === 1 && k[0] === "boolean") return "Boolean";
  return null;
}
// Placeholder for a type whose name was not observed: Unknown_<Parent>_<field>;
// below another placeholder the path is extended instead of nested.
function ph(parent, field) { return (/^Unknown_/.test(parent) ? parent : "Unknown_" + parent) + "_" + field; }
function litScalar(v) { return { string: "String", int: "Int", float: "Float", boolean: "Boolean" }[v] || null; }

// One operation instance: the document the page sent (opRec, may be null for
// persisted queries) and the response it got (resp, may be null).
function gqlInstance(G, opRec, resp, ctx) {
  const opType = (opRec && opRec.op) || "query";
  const root = ROOT[opType] || "Query";
  const ok = !!(resp && resp.hasData && !resp.hasErrors);
  const respIdx = new Map();
  for (const e of (resp && resp.paths) || []) respIdx.set((e.p || []).join("."), e);
  // Operation identity and endpoint split (B4).
  const name = opRec && isName(opRec.name) ? opRec.name : null;
  if (opRec) {
    const opKey = name ? name : "{anonymous}:" + opType + ":" + ((opRec.roots || []).filter(isName).slice(0, 4).join(",") || "?");
    let o = G.ops.get(ctx.base + "|" + opKey);
    if (!o) {
      if (G.ops.size >= CAP.ops) { G.truncated = true; }
      else {
        o = { name, opKey, op: opRec.op || null, base: ctx.base, endpoint: ctx.opEndpoint(name), channel: ctx.channel || null, sources: new Set(), passes: new Set(), count: 0, persisted: false, apq: new Set(), roots: new Set(), vars: new Map(), varsSent: new Map(), fields: 0, fragments: new Set(), directives: new Set(), outcomes: { data: 0, errors: 0, rejected: 0, persistedNotFound: 0, noResponse: 0 }, errorCodes: new Set(), introspection: false, refs: [] };
        G.ops.set(ctx.base + "|" + opKey, o);
      }
    }
    if (o) {
      o.count++; add(o.sources, opRec.src); add(o.passes, ctx.pass);
      if (o.refs.length < 8) o.refs.push(ctx.ref);
      if (opRec.op && !o.op) o.op = opRec.op;
      if (opRec.persisted) o.persisted = true;
      if (opRec.apq && opRec.apq.fp) add(o.apq, opRec.apq.fp, 20);
      for (const r of opRec.roots || []) if (isName(r)) add(o.roots, r, 40);
      for (const v of opRec.vars || []) if (isName(v.name) && !o.vars.has(v.name)) o.vars.set(v.name, isName(v.ty) ? printType(v.ty, v.w) : "?");
      for (const v of opRec.varsSent || []) if (isName(v.name) && !o.varsSent.has(v.name)) o.varsSent.set(v.name, v.k || "?");
      for (const f of opRec.fragments || []) if (f && isName(f.name)) add(o.fragments, f.name + (isName(f.on) ? " on " + f.on : ""), 60);
      for (const d of opRec.directives || []) if (isName(d)) add(o.directives, d, 20);
      o.fields = Math.max(o.fields, (opRec.fields || []).length);
      if (opRec.introspection) { o.introspection = true; G.introspectionByPage++; }
      if (opRec.parseError) G.parseErrors[opRec.parseError] = (G.parseErrors[opRec.parseError] || 0) + 1;
      if (!resp) o.outcomes.noResponse++;
      else {
        if (resp.hasData) o.outcomes.data++;
        if (resp.hasErrors) o.outcomes.errors++;
        if (resp.rejected) o.outcomes.rejected++;
        if (resp.persistedNotFound) o.outcomes.persistedNotFound++;
        for (const c of resp.errorCodes || []) add(o.errorCodes, c, 10);
      }
      ctx.onOperation(o, opRec);
    }
  }
  if (resp) {
    if (resp.persistedNotFound) G.persistedNotFound++;
    for (const r of resp.rejected || []) if (isName(r.field)) { const k = (isName(r.type) ? r.type : "?") + "." + r.field; G.rejected.set(k, { type: isName(r.type) ? r.type : null, field: r.field, n: ((G.rejected.get(k) || {}).n || 0) + 1 }); }
    for (const a of resp.unknownArgs || []) if (a && isName(a.arg)) { const k = (a.type || "?") + "." + (a.field || "?") + "(" + a.arg + ")"; G.unknownArgs.set(k, a); }
  }
  if (opRec && opRec.introspection) return; // the page's own introspection: counted, never used for typing
  const fields = (opRec && opRec.fields) || [];
  const conf = ok ? "CONFIRMED" : "INFERRED";
  const pathType = new Map([["", root]]);
  // Validation errors name the parent type of a rejected field: when the
  // field is selected exactly once, that names the parent's type too.
  const rejected = new Set(), named = new Map();
  for (const r of (resp && resp.rejected) || []) {
    if (!isName(r.field)) continue;
    const hits = fields.filter((e) => e.f === r.field && Array.isArray(e.p));
    for (const h of hits) rejected.add(h.p.join("."));
    if (hits.length === 1 && isName(r.type)) named.set(hits[0].p.slice(0, -1).join("."), r.type);
  }
  const badArgs = new Set(((resp && resp.unknownArgs) || []).filter((a) => a && isName(a.arg) && isName(a.field)).map((a) => a.field + "(" + a.arg + ")"));
  if (fields.length) {
    gType(G, root, "root");
    for (const e of fields) {
      if (!Array.isArray(e.p) || !isName(e.f) || e.f.startsWith("__") || rejected.has(e.p.join("."))) continue;
      const parentKey = e.p.slice(0, -1).join(".");
      const parentEntry = respIdx.get(parentKey);
      let parent = isName(e.on) ? e.on : pathType.get(parentKey);
      if (!parent) continue;
      const pt = gType(G, parent, isName(e.on) ? "fragment" : undefined); if (!pt) continue;
      if (isName(e.on) && parentEntry && parentEntry.tn) for (const tn of parentEntry.tn) if (tn !== e.on) add(pt.possible, tn, 20);
      const entry = respIdx.get(e.p.join("."));
      let typeName, how;
      if (e.leaf) {
        typeName = scalarOf(entry, e.f);
        how = typeName ? "response" : null;
        if (!typeName) { typeName = ph(parent, e.f); how = "placeholder"; }
      } else if (entry && entry.tn && entry.tn.length === 1) { typeName = entry.tn[0]; how = "typename"; gType(G, typeName, "typename"); }
      else if (named.has(e.p.join("."))) { typeName = named.get(e.p.join(".")); how = "error"; gType(G, typeName, "error"); }
      else {
        typeName = ph(parent, e.f); how = "placeholder";
        const t = gType(G, typeName, "placeholder");
        if (t && entry && entry.tn) for (const tn of entry.tn) add(t.possible, tn, 20);
      }
      if (!e.leaf) pathType.set(e.p.join("."), typeName);
      gField(G, pt, e.f, { typeName, how, list: entry ? entry.arr || 0 : 0, nullSeen: !!(entry && entry.k && entry.k.includes("null")), conf, args: (e.a || []).filter((a) => !badArgs.has(e.f + "(" + a.n + ")")), vars: opRec.vars, op: opRec.name, ctx });
    }
  } else if (resp && resp.paths && resp.paths.length) {
    // No document (persisted / APQ hash only): response keys may be aliases,
    // so everything here is INFERRED and typed from __typename where present.
    G.responsesOnly++;
    gType(G, root, "root");
    const sorted = resp.paths.slice().sort((a, b) => (a.p || []).length - (b.p || []).length);
    for (const e of sorted) {
      const p = e.p || []; if (!p.length) continue;
      const f = p[p.length - 1]; if (!isName(f)) continue;
      const parentKey = p.slice(0, -1).join(".");
      const parent = pathType.get(parentKey); if (!parent) continue;
      const pt = gType(G, parent); if (!pt) continue;
      const isObj = e.k && (e.k.includes("object") || e.k.includes("map"));
      let typeName, how;
      if (isObj) {
        if (e.tn && e.tn.length === 1) { typeName = e.tn[0]; how = "typename"; gType(G, typeName, "typename"); }
        else { typeName = ph(parent, f); how = "placeholder"; gType(G, typeName, "placeholder"); }
        pathType.set(p.join("."), typeName);
      } else { typeName = scalarOf(e, f) || ph(parent, f); how = scalarOf(e, f) ? "response" : "placeholder"; }
      gField(G, pt, f, { typeName, how, list: e.arr || 0, nullSeen: !!(e.k && e.k.includes("null")), conf: "INFERRED", responseOnly: true, ctx });
    }
  }
}
function gField(G, t, name, o) {
  let f = t.fields.get(name);
  if (!f) {
    if (t.fields.size >= CAP.fieldsPerType) { G.truncated = true; return; }
    f = { name, type: o.typeName, how: o.how, list: o.list, nullSeen: false, conf: o.conf, args: new Map(), ops: new Set(), n: 0, responseOnly: !!o.responseOnly, refs: [] };
    t.fields.set(name, f);
  }
  f.n++;
  if (o.conf === "CONFIRMED") f.conf = "CONFIRMED";
  if (!o.responseOnly) f.responseOnly = false;
  // A concrete type beats a placeholder; a typed scalar beats an unknown one.
  if ((f.how === "placeholder" || !f.how || (f.how === "error" && o.how === "typename")) && o.how && o.how !== "placeholder") { f.type = o.typeName; f.how = o.how; }
  if (o.list > f.list) f.list = o.list;
  if (o.nullSeen) f.nullSeen = true;
  if (o.op) add(f.ops, o.op, 20);
  if (f.refs.length < 6) f.refs.push(o.ctx.ref);
  for (const a of o.args || []) {
    if (!isName(a.n)) continue;
    let ty = null, how = null;
    if (a.k === "var") { const v = (o.vars || []).find((x) => x.name === a.v); if (v && isName(v.ty)) { ty = printType(v.ty, v.w); how = "variable"; } }
    else if (a.k === "lit") { ty = litScalar(a.v); how = ty ? "literal" : null; }
    else if (a.k === "enum") { ty = ph(ph(t.name, name), a.n); how = "enum"; }
    else if (a.k === "obj") { ty = ph(ph(t.name, name), a.n); how = "input"; }
    else if (a.k === "list") { const inner = a.of === "lit" ? litScalar(a.v) : null; ty = inner ? "[" + inner + "]" : "[Unknown_" + t.name + "_" + name + "_" + a.n + "]"; how = inner ? "literal" : "list"; }
    const prev = f.args.get(a.n);
    if (!prev || (prev.how !== "variable" && how === "variable") || (!prev.ty && ty)) f.args.set(a.n, { name: a.n, ty, how, conf: o.conf, keys: Array.isArray(a.keys) ? a.keys.filter((k) => /^[_A-Za-z][\w.]{0,80}$/.test(k)).slice(0, 20) : prev ? prev.keys : undefined });
    else if (o.conf === "CONFIRMED") prev.conf = "CONFIRMED";
  }
}
function gqlSdl(G) {
  const lines = [];
  lines.push("# schema.partial.graphql - PARTIAL GraphQL schema reconstructed by reverse-scanner");
  lines.push("# from observed traffic only (no introspection was sent; nothing was replayed).");
  lines.push("# Per-field confidence in comments: CONFIRMED = the page sent a document selecting");
  lines.push("# the field and the server answered data without errors; INFERRED = selected but the");
  lines.push("# response had errors / was not captured, or seen only in a response (keys may be");
  lines.push("# aliases). Unknown_<Parent>_<field> are placeholders for types whose name was not");
  lines.push("# observed (no __typename). Non-null (!) is never inferred from responses; only");
  lines.push("# variable declarations carry it. Root type names are the conventional ones.");
  const placeholders = new Set();
  const typeRef = (n) => { if (/^Unknown_/.test(n)) placeholders.add(n); return n; };
  const types = Array.from(G.types.values()).filter((t) => t.fields.size).sort((a, b) => (a.how === "root" ? 0 : 1) - (b.how === "root" ? 0 : 1) || a.name.localeCompare(b.name));
  for (const t of types) {
    lines.push("");
    const note = t.how === "placeholder" ? "  # name not observed" + (t.possible.size ? "; __typename seen: " + arr(t.possible, 8).join(" | ") : "") : t.how === "typename" ? "  # name from __typename" : t.how === "fragment" ? "  # name from a fragment type condition" : t.how === "error" ? "  # name from a server validation error" : t.how === "root" ? "  # root operation type" : "";
    lines.push("type " + t.name + " {" + note);
    for (const f of Array.from(t.fields.values()).sort((a, b) => a.name.localeCompare(b.name))) {
      let ty = typeRef(f.type);
      for (let i = 0; i < Math.min(f.list, 4); i++) ty = "[" + ty + "]";
      const args = Array.from(f.args.values()).map((a) => a.name + ": " + (a.ty ? (a.ty.replace(/[A-Za-z_]\w*/g, (m) => (/^Unknown_/.test(m) ? typeRef(m) : m))) : typeRef(ph(ph(t.name, f.name), a.name))));
      const why = f.conf + (f.responseOnly ? " (response only)" : "") + (f.how === "placeholder" ? ", type not observed" : f.how === "response" ? ", scalar from response values" : "") + (f.nullSeen ? ", null observed" : "");
      lines.push("  " + f.name + (args.length ? "(" + args.join(", ") + ")" : "") + ": " + ty + "  # " + why);
    }
    for (const r of G.rejected.values()) if (r.type === t.name) lines.push("  # rejected by the server: " + r.field + " (\"Cannot query field\")");
    lines.push("}");
  }
  const orphanRejected = Array.from(G.rejected.values()).filter((r) => !r.type || !G.types.has(r.type) || !G.types.get(r.type).fields.size);
  if (orphanRejected.length) { lines.push(""); for (const r of orphanRejected.slice(0, 40)) lines.push("# rejected by the server: " + (r.type || "?") + "." + r.field); }
  if (placeholders.size) {
    lines.push("");
    lines.push("# Placeholders (type name not observed):");
    for (const p of arr(placeholders, 400).sort()) if (!(G.types.get(p) && G.types.get(p).fields.size)) lines.push("scalar " + p);
  }
  let out = lines.join("\n") + "\n";
  if (out.length > CAP.sdlBytes) { out = out.slice(0, CAP.sdlBytes) + "\n# ... truncated at " + CAP.sdlBytes + " bytes\n"; G.truncated = true; }
  return out;
}

// ------------------------------------------------------------- realtime ----
const URL_CONVENTION = [
  [/^(socket\.io|engine\.io)$/, (u) => /\/(socket|engine)\.io\/?$/.test(u.pathname)],
  [/^supabase-realtime$/, (u) => /\/realtime\/v1\/websocket\/?$/.test(u.pathname)],
  [/^phoenix(-liveview)?$/, (u) => /\/(socket|live)(\/websocket)?\/?$/.test(u.pathname) || u.searchParams.has("vsn")],
  [/^actioncable$/, (u) => /\/cable\/?$/.test(u.pathname)],
  [/^(graphql-transport-ws|subscriptions-transport-ws|graphql-ws)$/, (u) => /graphql|subscriptions/i.test(u.pathname)],
  [/^signalr$/, (u) => /\/hubs?\//i.test(u.pathname) || /hub\/?$/i.test(u.pathname)],
  [/^sockjs$/, (u) => /\/websocket\/?$/.test(u.pathname) && /\/\d{3}\/[^/]+\/websocket/.test(u.pathname)],
  [/^pusher$/, (u) => /\/app\/[^/]+$/.test(u.pathname)],
];
const SUBPROTO = [
  [/^(graphql-transport-ws)$/, /^graphql-transport-ws$/i], [/^(subscriptions-transport-ws|graphql-ws)$/, /^graphql-ws$/i],
  [/^stomp$/, /stomp/i], [/^mqtt$/, /^mqtt/i], [/^actioncable$/, /actioncable/i], [/^signalr$/, /signalr|json|messagepack/i],
];
function rtSocket(R, key, base) {
  let s = R.sockets.get(key);
  if (!s) {
    if (R.sockets.size >= CAP.sockets) { R.truncated = true; return null; }
    s = Object.assign({ key, protos: new Map(), sigs: new Map(), handshake: false, frames: 0, sent: 0, received: 0, passes: new Set(), subprotocol: null, tables: new Map(), models: new Set(), overflow: 0, refs: [] }, base);
    R.sockets.set(key, s);
  }
  return s;
}
function rtAdd(s, rec, pass, ref) {
  if (!rec || rec.kind !== "rt.message") return;
  add(s.passes, pass);
  if (ref && s.refs.length < 8 && !s.refs.some((x) => x.pass === ref.pass && x.id === ref.id)) s.refs.push(ref);
  s.protos.set(rec.proto, (s.protos.get(rec.proto) || 0) + 1);
  if (rec.handshake) s.handshake = true;
  if (rec.overflow) s.overflow++;
  const topic = tplString(rec.topic) || null, ns = tplString(rec.ns) || null;
  const key = [rec.proto, rec.dir, rec.type, rec.name || "", topic || "", ns || ""].join("|");
  let m = s.sigs.get(key);
  if (!m) {
    if (s.sigs.size >= CAP.sigs) { s.overflow++; return; }
    m = { proto: rec.proto, dir: rec.dir, type: rec.type, name: rec.name || null, topic, ns, n: 0, fields: new Map(), keys: new Set(), handler: !!rec.handler, action: rec.action || null, opType: rec.opType || null, params: rec.params || null, features: rec.features || null, status: new Set() };
    s.sigs.set(key, m);
  }
  m.n = Math.max(m.n, rec.n || 1);
  for (const f of rec.fields || []) { const fk = (f.p || []).join("."); if (!m.fields.has(fk) && m.fields.size < 80) m.fields.set(fk, f); }
  for (const k of rec.keys || []) add(m.keys, k, 40);
  if (rec.status) add(m.status, rec.status);
  if (rec.model && rec.model.class) add(s.models, (rec.model.app ? rec.model.app + "/" : "") + rec.model.class, 20);
  for (const t of rec.tables || []) {
    if (!t || !isName(t.table)) continue;
    const tk = (isName(t.schema) ? t.schema : "public") + "." + t.table;
    const e = s.tables.get(tk) || { schema: isName(t.schema) ? t.schema : "public", table: t.table, events: new Set(), filters: new Set(), columns: new Map() };
    if (t.event) add(e.events, t.event);
    if (t.filterColumn) add(e.filters, t.filterColumn + (t.filterOp ? "=" + t.filterOp : ""), 20);
    for (const c of rec.columns || []) if (c && c.name && !e.columns.has(c.name) && e.columns.size < 120) e.columns.set(c.name, c.type || null);
    if (s.tables.size < 60) s.tables.set(tk, e);
  }
}
function rtFinish(s) {
  for (const spec of ["graphql-transport-ws", "subscriptions-transport-ws"]) if (s.protos.has(spec) && s.protos.has("graphql-ws")) { s.protos.set(spec, s.protos.get(spec) + s.protos.get("graphql-ws")); s.protos.delete("graphql-ws"); }
  const protos = Array.from(s.protos.entries()).filter(([p]) => !/^(unclassified|binary)$/.test(p)).sort((a, b) => b[1] - a[1]);
  s.protocol = protos.length ? protos[0][0] : s.protos.size ? Array.from(s.protos.keys())[0] : null;
  const u = parseUrl(s.url || "");
  const conv = !!(u && s.protocol && URL_CONVENTION.some(([re, fn]) => re.test(s.protocol) && fn(u)));
  const sub = !!(s.subprotocol && s.protocol && SUBPROTO.some(([re, sp]) => re.test(s.protocol) && sp.test(s.subprotocol)));
  const frames = Math.max(s.sent + s.received, Array.from(s.sigs.values()).reduce((a, m) => a + m.n, 0));
  s.frames = frames;
  s.evidence = [sub && "subprotocol", conv && "url-convention", s.handshake && "handshake", frames >= 2 && "2+ frames"].filter(Boolean);
  if (!s.protocol || /^(unclassified|binary)$/.test(s.protocol)) s.confidence = "NOT DETERMINED";
  else if ((sub || conv || s.handshake) && frames >= 2) s.confidence = "CONFIRMED";
  else s.confidence = "INFERRED";
}

// JSON Schema (draft 2020-12 subset, as AsyncAPI 3 accepts) from a field list.
function fieldsToSchema(fields) {
  const rootS = { type: "object", properties: {} };
  const T = { string: "string", integer: "integer", number: "number", boolean: "boolean", null: "null", object: "object", array: "array" };
  const FMT = { email: "email", uuid: "uuid", url: "uri", uri: "uri", "date-time": "date-time", "iso-datetime": "date-time", date: "date", "iso-date": "date", ipv4: "ipv4", ipv6: "ipv6" };
  const ensure = (path) => {
    let cur = rootS;
    for (const k of path) {
      if (k === "{items}") { cur.type = "array"; delete cur.properties; cur.items = cur.items || { }; cur = cur.items; continue; }
      if (k === "{map}") { cur.type = "object"; cur.additionalProperties = cur.additionalProperties && typeof cur.additionalProperties === "object" ? cur.additionalProperties : {}; cur = cur.additionalProperties; continue; }
      if (cur.type !== "object") cur.type = "object";
      cur.properties = cur.properties || {};
      cur = cur.properties[k] = cur.properties[k] || {};
    }
    return cur;
  };
  for (const f of (fields || []).slice(0, 80)) {
    if (!Array.isArray(f.p)) continue;
    const node = f.p.length ? ensure(f.p) : rootS;
    const t = T[f.t];
    if (t && !(t === "object" && node.type === "array")) { if (!(node.type === "array" && t === "array")) node.type = f.n && t !== "null" ? [t, "null"] : t; }
    else if (!t && f.t && !node.type) node["x-rs-type"] = String(f.t);
    if (f.f) { if (FMT[f.f]) node.format = FMT[f.f]; else node["x-rs-format"] = String(f.f); }
  }
  return rootS;
}
function asyncApi(R, target) {
  const doc = { asyncapi: "3.0.0", info: { title: (target || "target") + " real-time API (observed)", version: "observed", description: "Generated by reverse-scanner from observed WebSocket / EventSource / SSE / long-polling traffic. Value-free: payload schemas are reconstructed from key names and value types only. Operations are written from the SERVER's point of view: 'receive' = the page sent the message, 'send' = the page received it. Message counts are lower bounds (the decoder dedupes signatures)." }, servers: {}, channels: {}, operations: {}, components: { messages: {} } };
  const used = new Set();
  const uid = (base) => { let s = String(base).replace(/[^A-Za-z0-9_.-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 60) || "x"; let k = s, i = 2; while (used.has(k)) k = s + "_" + i++; used.add(k); return k; };
  let si = 0;
  for (const s of R.sockets.values()) {
    const u = parseUrl(s.url || ""); if (!u) continue;
    const sid = "s" + ++si;
    const proto = u.protocol.replace(/:$/, "");
    doc.servers[sid] = { host: u.host.toLowerCase(), protocol: s.kind === "websocket" ? (proto === "https" || proto === "wss" ? "wss" : "ws") : proto === "https" ? "https" : "http", pathname: templatePath(u.pathname), description: [s.protocol || "unknown framing", s.kind, s.confidence].filter(Boolean).join(", ") };
    if (s.subprotocol) doc.servers[sid]["x-rs-subprotocol"] = s.subprotocol;
    const byTopic = new Map();
    for (const m of s.sigs.values()) { const t = m.topic || m.ns || "(socket)"; if (!byTopic.has(t)) byTopic.set(t, []); byTopic.get(t).push(m); }
    for (const [topic, msgs] of byTopic) {
      const cid = uid(sid + "_" + (topic === "(socket)" ? "socket" : topic));
      const ch = doc.channels[cid] = { address: topic === "(socket)" ? null : topic, servers: [{ $ref: "#/servers/" + sid }], messages: {} };
      if (topic === "(socket)") ch.description = "Messages on the socket itself (no topic / namespace)";
      const ops = { send: [], receive: [] };
      for (const m of msgs.slice(0, 120)) {
        const mid = uid([m.proto, m.dir, m.name || m.type].join("_"));
        const msg = { name: m.name || m.type, title: [m.proto, m.type, m.name].filter(Boolean).join(" "), payload: m.fields.size ? fieldsToSchema(Array.from(m.fields.values())) : m.keys.size ? { type: "object", properties: Object.fromEntries(arr(m.keys, 40).filter((k) => k !== "{map}").map((k) => [k, {}])) } : {}, "x-rs-protocol": m.proto, "x-rs-type": m.type, "x-rs-observed": m.n };
        if (m.action) msg["x-rs-action"] = m.action;
        doc.components.messages[mid] = msg;
        ch.messages[mid] = { $ref: "#/components/messages/" + mid };
        (m.dir === "sent" ? ops.receive : ops.send).push({ $ref: "#/channels/" + cid + "/messages/" + mid });
      }
      for (const action of ["send", "receive"]) if (ops[action].length) doc.operations[uid(cid + "_" + action)] = { action, channel: { $ref: "#/channels/" + cid }, messages: ops[action] };
    }
  }
  return doc;
}

// ------------------------------------------------------------------ run ----
function run(view) {
  const bundle = view.bundle;
  const passes = (bundle.passes || []).filter((p) => !isLeakPass(p, bundle));
  const target = parseUrl(bundle.scan && bundle.scan.target);
  const g = Graph();
  const S = {}; // decoder stats
  const G = gqlState();
  const R = { sockets: new Map(), truncated: false };
  const PG = { tables: new Map(), rpc: new Map(), services: new Map(), hosts: new Set(), errors: new Map() };
  const TR = new Map(), JR = new Map(), FS = new Map(), PBX = new Map();
  const NX = { flight: { responses: 0, rows: 0, errors: 0, serverRefs: 0, textBytes: 0, components: new Map(), routes: new Set(), actionResults: 0, parseErrors: 0, truncated: 0 }, actions: new Map(), routerRoutes: new Set(), rscRequests: 0, prefetches: 0 };
  const AI = new Map();
  const PB = require("../protocols/proto-schema").createAgg();
  let requestsSeen = 0, requestsDecoded = 0, channelsDecoded = 0;
  const caps = [];

  const entity = (name, ev, signal, w, direct) => g.node("Entity", "table:" + name, { source: "postgrest" }, { signal, w, direct, family: "entity" }, ev);
  const tableField = (tbl, col, ev, signal, w, direct) => {
    const fNode = g.node("Field", "table:" + tbl + "." + col, { name: col }, { signal, w, direct, family: "field" }, ev);
    g.edge("partOf", fNode, { type: "Entity", key: "table:" + tbl }, null, { signal, w, direct }, ev);
  };

  for (const p of passes) {
    const ev = p.evidence || {};
    for (const r of ev.requests || []) {
      requestsSeen++;
      const recs = [].concat((r.reqDecoded && r.reqDecoded.records) || [], (r.decoded && r.decoded.records) || []);
      if (r.reqDecoded) addStats(S, r.reqDecoded.stats);
      if (r.decoded) addStats(S, r.decoded.stats);
      const hdr = r.reqHeaders || {};
      const u = parseUrl(r.url);
      if (!u) continue;
      const ref = { t: "req", pass: p.label, id: r.requestId };
      const method = String(r.method || "GET").toUpperCase();
      // A route template the request itself declares (Next router-state tree).
      const hintT = require("../model/ids").routeHintFor(templatePath(u.pathname), require("../model/ids").routeHintsOf(hdr["next-router-state-tree"]));
      const baseKey = hintT ? method + " " + u.host.toLowerCase() + hintT : endpointKey(method, r.url);
      const baseEp = { type: "Endpoint", key: baseKey };
      // Next.js request headers (already reduced at ingest).
      const na = hdr["next-action"];
      if (typeof na === "string" && /^[0-9a-f]{40,42}$/.test(na)) {
        const a = NX.actions.get(na) || { id: na, endpoint: baseKey, calls: 0, statuses: new Set(), revalidated: 0, passes: new Set() };
        a.calls++; if (r.status) add(a.statuses, r.status); add(a.passes, p.label);
        const rv = (r.respHeaders || {})["x-action-revalidated"];
        if (rv != null && !/^\[\[\],\s*0,\s*0\]$|^0$/.test(String(rv))) a.revalidated++;
        if (NX.actions.size < CAP.actions) NX.actions.set(na, a);
        const opEp = g.node("Endpoint", baseKey + "#action:" + na.slice(0, 12), { method, host: u.host.toLowerCase(), template: hintT || templatePath(u.pathname), operation: "action:" + na.slice(0, 12), protocol: "next-server-action" }, { signal: "next-action-header", w: W.direct, direct: true, family: "endpoint" }, ref);
        g.edge("partOf", opEp, baseEp, null, { signal: "next-action-header", w: W.direct, direct: true }, ref);
        const op = g.node("Operation", "next-action:" + na.slice(0, 12), { kind: "server-action", id: na }, { signal: "next-action-header", w: W.direct, direct: true, family: "operation" }, ref);
        g.edge("partOf", op, opEp, null, { signal: "next-action-header", w: W.direct, direct: true }, ref);
        g.node("Technology", "Next.js", { layer: "frontend" }, { signal: "next-action-header", w: W.direct, direct: true }, ref);
      }
      const rst = hdr["next-router-state-tree"];
      if (typeof rst === "string" && /^rs-tree:\//.test(rst)) for (const rt of rst.slice(8).split(" | ")) if (/^\/[\w{}./-]{0,200}$/.test(rt)) add(NX.routerRoutes, rt, CAP.routes);
      if (hdr.rsc === "1") NX.rscRequests++;
      if (hdr["next-router-prefetch"] === "1") NX.prefetches++;
      if (!recs.length) continue;
      requestsDecoded++;

      // ---- Protobuf (gRPC-web / Connect / application/x-protobuf): wire schemas per method.
      if (recs.some((x) => x.kind === "protobuf.message")) {
        const pm = require("../protocols/proto-schema").addRequest(PB, { records: recs, method, host: u.host.toLowerCase(), pathname: u.pathname, template: templatePath(u.pathname), status: r.status || null, pass: p.label });
        if (pm) {
          const proto = pm.framing.has("connect-stream") || pm.framing.has("connect-unary") || (pm.kind === "grpc" && pm.framing.has("protobuf")) ? "connect" : Array.from(pm.framing).some((f) => /grpc/.test(f)) ? "grpc-web" : "protobuf";
          const opEp = g.node("Endpoint", endpointKey(method, r.url, pm.kind === "grpc" ? pm.rpc : undefined), { method, host: u.host.toLowerCase(), template: templatePath(u.pathname), operation: pm.kind === "grpc" ? pm.rpc : undefined, protocol: proto }, { signal: "protobuf-body", w: W.direct, direct: true, family: "endpoint" }, ref);
          if (pm.kind === "grpc") {
            const op = g.node("Operation", "grpc:" + pm.fullService + "/" + pm.rpc, { kind: "grpc", service: pm.fullService }, { signal: "grpc-path", w: W.direct, direct: true, family: "operation" }, ref);
            g.edge("partOf", op, opEp, null, { signal: "grpc-path", w: W.direct, direct: true }, ref);
          }
          g.node("Technology", proto === "connect" ? "Connect RPC" : proto === "grpc-web" ? "gRPC-Web" : "Protocol Buffers", { layer: "backend" }, { signal: "protobuf-body", w: W.direct, direct: true }, ref);
        }
      }

      // ---- GraphQL: pair operations with responses by batch index.
      const gops = recs.filter((x) => x.kind === "graphql.operation");
      const gres = recs.filter((x) => x.kind === "graphql.response");
      if (gops.length || gres.length) {
        const opEndpoint = (name) => (name ? endpointKey(method, r.url, name) : baseKey);
        const ctx = {
          base: baseKey, pass: p.label, ref, opEndpoint,
          onOperation(o, opRec) {
            const opEp = g.node("Endpoint", o.endpoint, { method, host: u.host.toLowerCase(), template: templatePath(u.pathname), operation: o.name || undefined, protocol: "graphql" }, { signal: "graphql-request", w: W.direct, direct: true, family: "endpoint" }, ref);
            if (o.endpoint !== baseKey) g.edge("partOf", opEp, baseEp, null, { signal: "graphql-request", w: W.direct, direct: true }, ref);
            const on = g.node("Operation", "graphql:" + o.opKey, { kind: "graphql", op: o.op || undefined, persisted: o.persisted || undefined }, { signal: "graphql-request", w: W.direct, direct: true, family: "operation" }, ref);
            g.edge("partOf", on, opEp, null, { signal: "graphql-request", w: W.direct, direct: true }, ref);
          },
        };
        const usedRes = new Set();
        for (let i = 0; i < gops.length; i++) {
          const o = gops[i];
          let res = gres.find((x, j) => !usedRes.has(j) && x.index != null && x.index === o.index);
          if (!res && gops.length === 1) res = gres.find((x, j) => !usedRes.has(j));
          if (res) usedRes.add(gres.indexOf(res));
          gqlInstance(G, o, res || null, ctx);
        }
        gres.forEach((x, j) => { if (!usedRes.has(j)) gqlInstance(G, null, x, ctx); });
        G.endpoints.set(baseKey, (G.endpoints.get(baseKey) || 0) + 1);
      }

      // ---- PostgREST / Supabase, tRPC, JSON-RPC, Firestore, Flight, AI, SSE
      const seenCall = new Set();
      for (const x of recs) {
        if (x.kind === "postgrest.query" || x.kind === "postgrest.write") {
          if (!isName(x.table)) continue;
          add(PG.hosts, u.host.toLowerCase(), 20);
          const tk = x.table;
          let t = PG.tables.get(tk);
          if (!t) { if (PG.tables.size >= CAP.tables) { caps.push("postgrest tables"); continue; } t = { table: tk, service: x.service || "rest", methods: new Set(), columns: new Set(), embeds: new Map(), filterOps: new Set(), order: new Set(), total: null, rows: 0, calls: 0, statuses: new Set(), rejected: new Set(), passes: new Set(), aggregates: false }; PG.tables.set(tk, t); }
          t.calls++; add(t.methods, x.method || method); if (x.status || r.status) add(t.statuses, x.status || r.status); add(t.passes, p.label);
          const ent = entity(tk, ref, "postgrest-request", W.direct, true);
          for (const c of x.columns || []) {
            if (c.aggregate) t.aggregates = true;
            if (!isName(c.name)) continue;
            if (!c.rel) { add(t.columns, c.name, 200); tableField(tk, c.name, ref, "postgrest-select", W.direct, true); }
          }
          const relNames = new Set([].concat((x.embeds || []).map((e) => e.alias || e.name), (x.columns || []).map((c) => c.rel), (x.respNested || []).map((n) => n.rel)).filter(Boolean));
          for (const c of x.respColumns || []) if (isName(c) && !relNames.has(c)) add(t.columns, c, 200);
          for (const e of x.embeds || []) {
            if (!isName(e.name)) continue;
            const em = t.embeds.get(e.name) || { name: e.name, hints: new Set(), aliases: new Set(), join: new Set() };
            if (e.hint) add(em.hints, e.hint, 10); if (e.alias) add(em.aliases, e.alias, 10); if (e.join) add(em.join, e.join);
            if (t.embeds.size < 60) t.embeds.set(e.name, em);
            entity(e.name, ref, "postgrest-embed", W.direct, true);
            g.edge("refersTo", ent, { type: "Entity", key: "table:" + e.name }, { via: e.hint || undefined, kind: "postgrest-embed" }, { signal: "postgrest-embed", w: W.direct, direct: true, family: "relation" }, ref);
          }
          for (const f of x.filters || []) if (isName(f.col)) add(t.filterOps, f.col + "." + (f.not ? "not." : "") + f.op, 100);
          for (const o of x.order || []) if (isName(o.col)) add(t.order, o.col, 40);
          if (typeof x.total === "number") t.total = Math.max(t.total || 0, x.total);
          if (typeof x.rows === "number") t.rows += x.rows;
          if (x.rejectedColumn && isName(x.rejectedColumn.column)) { add(t.rejected, x.rejectedColumn.column, 40); g.node("Field", "table:" + tk + "." + x.rejectedColumn.column, { name: x.rejectedColumn.column }, { signal: "postgrest-undefined-column", w: W.direct, direct: true, against: true, family: "field" }, ref); }
          if (x.sqlstate) PG.errors.set(x.sqlstate, (PG.errors.get(x.sqlstate) || 0) + 1);
          if (x.errorCode) PG.errors.set(x.errorCode, (PG.errors.get(x.errorCode) || 0) + 1);
          for (const c of x.columns || []) if (c.rel && isName(c.name) && isName(c.rel)) { const em = Array.from(t.embeds.values()).find((e) => e.aliases.has(c.rel) || e.name === c.rel); if (em) tableField(em.name, c.name, ref, "postgrest-select", W.direct, true); }
        } else if (x.kind === "postgrest.rpc") {
          if (!isName(x.fn)) continue;
          const f = PG.rpc.get(x.fn) || { fn: x.fn, calls: 0, args: new Set(), passes: new Set() };
          if (!seenCall.has("rpc:" + x.fn)) { seenCall.add("rpc:" + x.fn); f.calls++; } for (const a of x.args || []) add(f.args, a, 40); add(f.passes, p.label);
          if (PG.rpc.size < CAP.procs) PG.rpc.set(x.fn, f);
          const opEp = g.node("Endpoint", endpointKey(method, r.url), { protocol: "postgrest-rpc" }, { signal: "postgrest-rpc", w: W.direct, direct: true, family: "endpoint" }, ref);
          const op = g.node("Operation", "postgrest-rpc:" + x.fn, { kind: "rpc" }, { signal: "postgrest-rpc", w: W.direct, direct: true, family: "operation" }, ref);
          g.edge("partOf", op, opEp, null, { signal: "postgrest-rpc", w: W.direct, direct: true }, ref);
        } else if (x.kind === "pocketbase.request") {
          if (!isName(x.collection)) continue;
          const c = PBX.get(x.collection) || { collection: x.collection, calls: 0, lists: 0, actions: new Set(), fields: new Set(), expand: new Set(), query: new Set(), structural: false, statuses: new Set(), passes: new Set() };
          c.calls++; if (x.list) c.lists++; add(c.actions, x.action); for (const f of x.fields || []) add(c.fields, f, 120); for (const f of x.expand || []) add(c.expand, f, 30); for (const q of x.query || []) add(c.query, q, 10);
          if (x.structural) c.structural = true; if (x.status || r.status) add(c.statuses, x.status || r.status); add(c.passes, p.label);
          if (PBX.size < CAP.collections || PBX.has(x.collection)) PBX.set(x.collection, c);
          g.node("Endpoint", baseKey, { method, host: u.host.toLowerCase(), template: templatePath(u.pathname), protocol: "pocketbase" }, { signal: "pocketbase-path", w: W.direct, direct: true, family: "endpoint" }, ref);
          if (x.structural) g.node("Technology", "PocketBase", { layer: "backend" }, { signal: "pocketbase-path+record-envelope", w: W.direct, direct: true }, ref);
          else g.node("Technology", "PocketBase", { layer: "backend" }, { signal: "pocketbase-path", w: W.heuristic }, ref);
        } else if (x.kind === "supabase.service") {
          const k = (x.service || "?") + (x.name ? ":" + x.name : "");
          PG.services.set(k, (PG.services.get(k) || 0) + 1);
        } else if (x.kind === "trpc.call") {
          if (!/^[\w.-]{1,120}$/.test(x.proc || "")) continue;
          const t = TR.get(x.proc) || { proc: x.proc, type: x.type || null, calls: 0, ok: 0, errors: new Set(), input: new Map(), output: new Map(), batch: false, superjson: false, passes: new Set(), endpoint: null };
          t.calls++; if (x.ok) t.ok++; if (x.errorCode) add(t.errors, x.errorCode, 10); if (x.batch) t.batch = true; if (x.superjson) t.superjson = true; add(t.passes, p.label);
          if (x.type && !t.type) t.type = x.type;
          for (const f of x.inputFields || []) { const k = (f.p || []).join("."); if (!t.input.has(k) && t.input.size < 60) t.input.set(k, f.t); }
          for (const f of x.outputFields || []) { const k = (f.p || []).join("."); if (!t.output.has(k) && t.output.size < 60) t.output.set(k, f.t); }
          const baseUrl = u.origin + u.pathname.replace(/\/[^/]*$/, "");
          t.endpoint = endpointKey(method, baseUrl, x.proc);
          if (TR.size < CAP.procs) TR.set(x.proc, t);
          const opEp = g.node("Endpoint", t.endpoint, { method, host: u.host.toLowerCase(), template: templatePath(new URL(baseUrl).pathname), operation: x.proc, protocol: "trpc" }, { signal: "trpc-request", w: W.direct, direct: true, family: "endpoint" }, ref);
          const op = g.node("Operation", "trpc:" + x.proc, { kind: "trpc", op: x.type || undefined }, { signal: "trpc-request", w: W.direct, direct: true, family: "operation" }, ref);
          g.edge("partOf", op, opEp, null, { signal: "trpc-request", w: W.direct, direct: true }, ref);
        } else if (x.kind === "jsonrpc.call") {
          if (!/^[\w.:/-]{1,120}$/.test(x.method || "")) continue;
          const k = x.method + (x.odoo && x.odoo.model ? "@" + x.odoo.model + "." + (x.odoo.method || "?") : "");
          const m = JR.get(k) || { method: x.method, odoo: x.odoo || null, calls: 0, notifications: 0, params: new Set(), paramKeys: new Set(), endpoint: endpointKey(method, r.url, x.method), errors: new Set(), passes: new Set() };
          m.calls++; if (x.notification) m.notifications++; if (x.params) add(m.params, x.params); for (const pk of x.paramKeys || []) add(m.paramKeys, pk, 40); add(m.passes, p.label);
          if (JR.size < CAP.methods) JR.set(k, m);
          const opEp = g.node("Endpoint", m.endpoint, { method, host: u.host.toLowerCase(), template: templatePath(u.pathname), operation: x.method, protocol: "json-rpc" }, { signal: "jsonrpc-request", w: W.direct, direct: true, family: "endpoint" }, ref);
          if (m.endpoint !== baseKey) g.edge("partOf", opEp, baseEp, null, { signal: "jsonrpc-request", w: W.direct, direct: true }, ref);
          const op = g.node("Operation", "jsonrpc:" + k, { kind: "json-rpc" }, { signal: "jsonrpc-request", w: W.direct, direct: true, family: "operation" }, ref);
          g.edge("partOf", op, opEp, null, { signal: "jsonrpc-request", w: W.direct, direct: true }, ref);
        } else if (x.kind === "jsonrpc.result") {
          if (x.errorCode != null) { const anyM = Array.from(JR.values()).find((m) => m.endpoint.startsWith(baseKey)); if (anyM) add(anyM.errors, String(x.errorCode), 10); }
        } else if (x.kind === "firestore.query" || x.kind === "firestore.docs" || x.kind === "firestore.write" || x.kind === "firestore.path") {
          const colls = x.kind === "firestore.query" ? (x.collections || []).map((c) => c.id) : x.kind === "firestore.write" ? x.collections || [] : [x.collection];
          for (const cid of colls) {
            if (!/^[\w.{}-]{1,120}$/.test(cid || "") || cid === "{x}") continue;
            const c = FS.get(cid) || { collection: cid, fields: new Map(), refs: new Set(), filters: new Set(), orderBy: new Set(), queries: 0, docs: 0, writes: 0, passes: new Set() };
            add(c.passes, p.label);
            if (x.kind === "firestore.query") { c.queries++; for (const f of x.filters || []) add(c.filters, f.field + (f.op ? " " + f.op : ""), 60); for (const o of x.orderBy || []) add(c.orderBy, o, 20); }
            if (x.kind === "firestore.docs") { c.docs += x.count || 0; for (const f of x.fields || []) { if (!c.fields.has(f.name) && c.fields.size < 150) c.fields.set(f.name, f.type); if (f.ref) { add(c.refs, f.name + "->" + f.ref, 40); g.edge("refersTo", { type: "Entity", key: "firestore:" + cid }, g.node("Entity", "firestore:" + f.ref, { source: "firestore" }, { signal: "firestore-reference", w: W.direct, direct: true, family: "entity" }, ref), { via: f.name, kind: "firestore-reference" }, { signal: "firestore-reference", w: W.direct, direct: true, family: "relation" }, ref); } } }
            if (x.kind === "firestore.write") c.writes += x.writes || 1;
            if (FS.size < CAP.collections || FS.has(cid)) FS.set(cid, c);
            g.node("Entity", "firestore:" + cid, { source: "firestore" }, { signal: "firestore-" + x.kind.split(".")[1], w: W.direct, direct: true, family: "entity" }, ref);
          }
        } else if (x.kind === "rsc.flight") {
          const F = NX.flight;
          F.responses++; F.rows += x.rows || 0; F.errors += x.errors || 0; F.serverRefs += x.serverRefs || 0; F.textBytes += x.textBytes || 0;
          if (x.actionResult) F.actionResults++; if (x.parseErrors) F.parseErrors += x.parseErrors; if (x.truncated) F.truncated++;
          for (const c of x.components || []) {
            if (!c || typeof c.name !== "string") continue;
            const e = F.components.get(c.name) || { name: c.name, routes: new Set(), props: new Set(), rendered: 0, seen: 0 };
            e.seen++; if (c.rendered) e.rendered++;
            for (const rt of c.routes || []) add(e.routes, "/" + (tplString(rt.route) || "").replace(/^\/+/, "") + (rt.file && rt.file !== "page" ? " (" + rt.file + ")" : ""), 6);
            for (const pk of c.props || []) add(e.props, pk, 60);
            if (F.components.size < CAP.components || F.components.has(c.name)) F.components.set(c.name, e);
          }
          for (const rt of x.routes || []) add(F.routes, "/" + (tplString(rt) || "").replace(/^\/+/, ""), CAP.routes);
          g.node("Technology", "React Server Components", { layer: "frontend" }, { signal: "rsc-flight-payload", w: W.direct, direct: true }, ref);
        } else if (x.kind === "ai.stream") {
          aiAdd(AI, baseKey, x, p.label, ref, g, baseEp);
        } else if (x.kind === "rt.message") {
          const s = rtSocket(R, "http:" + hostTpl(u), { url: u.origin + u.pathname, kind: /event-stream/i.test(r.mimeType || "") ? "sse (fetch)" : /\/(socket|engine)\.io/.test(u.pathname) ? "long-polling" : "http-stream" });
          if (s) { rtAdd(s, x, p.label, ref); s.httpBodies = (s.httpBodies || 0) + (x.first ? 1 : 0); }
        }
      }
    }
    // ---- Channels (WebSocket / EventSource frames)
    for (const c of ev.channels || []) {
      const u = parseUrl(c.url); if (!u) continue;
      const dec = c.decoded;
      if (dec) addStats(S, dec.stats, "frames");
      if (!dec || !(dec.records || []).length) continue;
      channelsDecoded++;
      const ref = { t: "step", pass: p.label, id: "network" };
      const s = rtSocket(R, "ws:" + hostTpl(u), { url: u.protocol + "//" + u.host + u.pathname, kind: c.kind || "websocket" });
      if (!s) continue;
      s.sent += c.sent || 0; s.received += c.received || 0;
      const sp = c.respHeaders && (c.respHeaders["sec-websocket-protocol"] || null);
      if (sp && /^[\w.,\s-]{1,80}$/.test(String(sp))) s.subprotocol = String(sp);
      const wsOps = new Map(); // sid -> op record
      for (const x of dec.records) {
        if (x.kind === "rt.message") rtAdd(s, x, p.label, ref);
        else if (x.kind === "graphql.operation") { if (x.sid) wsOps.set(x.sid, x); }
        else if (x.kind === "ai.stream") aiAdd(AI, "WS " + hostTpl(u), x, p.label, ref, g, null);
      }
      // GraphQL over WebSocket: operations partOf the Channel node.
      const chanKey = u.host + templatePath(u.pathname);
      const ctx = {
        base: "WS " + hostTpl(u), pass: p.label, ref, channel: chanKey, opEndpoint: () => null,
        onOperation(o) {
          const on = g.node("Operation", "graphql:" + o.opKey, { kind: "graphql", op: o.op || undefined }, { signal: "graphql-ws-subscribe", w: W.direct, direct: true, family: "operation" }, ref);
          g.edge("partOf", on, { type: "Channel", key: chanKey }, null, { signal: "graphql-ws-subscribe", w: W.direct, direct: true }, ref);
        },
      };
      const used = new Set();
      for (const [sid, o] of wsOps) {
        const res = dec.records.find((x) => x.kind === "graphql.response" && x.sid === sid);
        if (res) used.add(res);
        gqlInstance(G, o, res || null, ctx);
      }
    }
  }

  // ---- finish realtime
  for (const s of R.sockets.values()) {
    rtFinish(s);
    const u = parseUrl(s.url || "");
    if (!u) continue;
    const chan = g.node("Channel", u.host + templatePath(u.pathname), { protocol: s.protocol || undefined, subprotocol: s.subprotocol || undefined }, { signal: "decoded-frames", w: s.confidence === "CONFIRMED" ? W.direct : W.heuristic, direct: s.confidence === "CONFIRMED", family: "channel" }, s.refs[0]);
    if (s.protocol && !/^(unclassified|binary|sse|json-event|json-tuple)$/.test(s.protocol)) g.node("Technology", s.protocol, { layer: "realtime" }, { signal: "decoded-frames", w: s.confidence === "CONFIRMED" ? W.direct : W.heuristic, direct: s.confidence === "CONFIRMED" }, s.refs[0]);
    for (const m of s.sigs.values()) {
      if (!m.name || /^\{/.test(m.name)) continue;
      const evKey = (m.topic ? m.topic + "#" : "") + m.name;
      if (m.dir === "sent") g.edge("subscribes", chan, g.node("Flow", "rt:" + u.host + templatePath(u.pathname) + ":" + evKey, { kind: "realtime-event", proto: m.proto }), null, { signal: "decoded-frame", w: W.direct, direct: true }, s.refs[0]);
      else g.edge("emits", chan, g.node("Flow", "rt:" + u.host + templatePath(u.pathname) + ":" + evKey, { kind: "realtime-event", proto: m.proto }), null, { signal: "decoded-frame", w: W.direct, direct: true }, s.refs[0]);
    }
    for (const t of s.tables.values()) {
      const ent = g.node("Entity", "table:" + t.table, { source: "supabase-realtime", schema: t.schema }, { signal: "supabase-postgres-changes", w: W.direct, direct: true, family: "entity" }, s.refs[0]);
      g.edge("subscribes", chan, ent, null, { signal: "supabase-postgres-changes", w: W.direct, direct: true }, s.refs[0]);
      for (const [col] of t.columns) tableField(t.table, col, s.refs[0], "supabase-postgres-changes", W.direct, true);
    }
  }

  // ---- GraphQL graph: types and fields
  for (const t of G.types.values()) {
    if (!t.fields.size) continue;
    const tn = g.node("Schema", "graphql:" + t.name, { kind: "graphql-type", how: t.how }, { signal: t.how === "placeholder" ? "graphql-placeholder" : "graphql-" + (t.how || "type"), w: t.how === "placeholder" ? W.heuristic : W.direct, direct: t.how !== "placeholder", family: "schema" }, null);
    for (const f of t.fields.values()) {
      const fn = g.node("Field", "graphql:" + t.name + "." + f.name, { name: f.name, type: f.type, list: f.list || undefined }, { signal: f.conf === "CONFIRMED" ? "graphql-executed-without-errors" : f.responseOnly ? "graphql-response-key" : "graphql-selected", w: f.conf === "CONFIRMED" ? W.direct : W.heuristic, direct: f.conf === "CONFIRMED", family: "field" }, f.refs[0]);
      for (const ev of f.refs.slice(1)) g.node("Field", "graphql:" + t.name + "." + f.name, null, { signal: f.conf === "CONFIRMED" ? "graphql-executed-without-errors" : f.responseOnly ? "graphql-response-key" : "graphql-selected", w: f.conf === "CONFIRMED" ? W.direct : W.heuristic, direct: f.conf === "CONFIRMED", family: "field" }, ev);
      g.edge("partOf", fn, tn, null, { signal: "graphql-selection", w: f.conf === "CONFIRMED" ? W.direct : W.heuristic, direct: f.conf === "CONFIRMED" }, f.refs[0]);
      if (f.how === "typename" || f.how === "error") g.edge("returns", fn, { type: "Schema", key: "graphql:" + f.type }, null, { signal: "graphql-typename", w: W.direct, direct: true }, f.refs[0]);
    }
  }
  for (const r of G.rejected.values()) if (r.type) g.node("Field", "graphql:" + r.type + "." + r.field, { name: r.field }, { signal: "graphql-cannot-query-field", w: W.direct, direct: true, against: true, family: "field" }, null);

  // ---- PostgREST / Supabase technology
  if (PG.tables.size || PG.rpc.size) g.node("Technology", "PostgREST", { layer: "backend" }, { signal: "postgrest-request", w: W.direct, direct: true }, null);
  if (TR.size) g.node("Technology", "tRPC", { layer: "backend" }, { signal: "trpc-request", w: W.direct, direct: true }, null);
  if (FS.size) g.node("Technology", "Cloud Firestore", { layer: "backend" }, { signal: "firestore-request", w: W.direct, direct: true }, null);

  // ---- outputs
  const gqlOps = Array.from(G.ops.values()).map((o) => ({
    name: o.name, key: o.opKey, op: o.op, endpoint: o.endpoint, channel: o.channel, base: o.base, sources: arr(o.sources), count: o.count, passes: arr(o.passes),
    persisted: o.persisted, apqHashes: o.apq.size, roots: arr(o.roots, 40), vars: Array.from(o.vars, ([n, t]) => ({ name: n, type: t })), varsSent: Array.from(o.varsSent, ([n, k]) => ({ name: n, kind: k })),
    fields: o.fields, fragments: arr(o.fragments, 40), directives: arr(o.directives, 20), outcomes: o.outcomes, errorCodes: arr(o.errorCodes, 10), introspection: o.introspection, refs: o.refs,
    confidence: "CONFIRMED",
  })).sort((a, b) => b.count - a.count);
  const gqlTypes = Array.from(G.types.values()).filter((t) => t.fields.size).map((t) => ({ name: t.name, how: t.how, possible: arr(t.possible, 20), fields: Array.from(t.fields.values()).map((f) => ({ name: f.name, type: f.type, list: f.list, how: f.how, confidence: f.conf, responseOnly: f.responseOnly || undefined, nullSeen: f.nullSeen || undefined, args: Array.from(f.args.values()).map((a) => ({ name: a.name, type: a.ty, how: a.how })), ops: arr(f.ops, 10) })) }));
  const graphql = (gqlOps.length || gqlTypes.length || G.rejected.size) ? {
    endpoints: Array.from(G.endpoints, ([k, n]) => ({ endpoint: k, requests: n })),
    operations: gqlOps, types: gqlTypes,
    counts: { operations: gqlOps.length, types: gqlTypes.length, fields: gqlTypes.reduce((a, t) => a + t.fields.length, 0), confirmedFields: gqlTypes.reduce((a, t) => a + t.fields.filter((f) => f.confidence === "CONFIRMED").length, 0), placeholders: gqlTypes.filter((t) => t.how === "placeholder").length },
    rejected: Array.from(G.rejected.values()).slice(0, 100), unknownArgs: Array.from(G.unknownArgs.values()).slice(0, 50),
    persistedNotFound: G.persistedNotFound, responsesOnly: G.responsesOnly, introspectionByPage: G.introspectionByPage, parseErrors: G.parseErrors,
    truncated: G.truncated, sdlFile: "schema.partial.graphql", sdl: gqlSdl(G),
  } : null;
  if (G.truncated) caps.push("graphql (" + CAP.ops + " operations, " + CAP.types + " types, " + CAP.fieldsPerType + " fields per type)");

  const sockets = Array.from(R.sockets.values()).map((s) => ({
    key: s.key, url: (() => { const u = parseUrl(s.url); return u ? u.protocol + "//" + u.host.toLowerCase() + templatePath(u.pathname) : null; })(), kind: s.kind, protocol: s.protocol, protocols: Object.fromEntries(s.protos), subprotocol: s.subprotocol, confidence: s.confidence, evidence: s.evidence, frames: s.frames, sent: s.sent, received: s.received, passes: arr(s.passes), overflow: s.overflow || undefined,
    namespaces: arr(new Set(Array.from(s.sigs.values()).map((m) => m.ns).filter(Boolean)), 20), topics: arr(new Set(Array.from(s.sigs.values()).map((m) => m.topic).filter(Boolean)), 60),
    messages: Array.from(s.sigs.values()).map((m) => ({ proto: m.proto, dir: m.dir, type: m.type, name: m.name, topic: m.topic, ns: m.ns, n: m.n, keys: arr(m.keys, 40), fields: Array.from(m.fields.values()).slice(0, 60), handler: m.handler || undefined, action: m.action || undefined, opType: m.opType || undefined, params: m.params || undefined, features: m.features || undefined, status: m.status.size ? arr(m.status) : undefined })),
    tables: Array.from(s.tables.values()).map((t) => ({ schema: t.schema, table: t.table, events: arr(t.events), filters: arr(t.filters), columns: Array.from(t.columns, ([name, type]) => ({ name, type })) })),
    models: arr(s.models, 20),
  }));
  if (R.truncated) caps.push("realtime sockets (" + CAP.sockets + ")");
  const realtime = sockets.length ? { sockets, asyncapi: asyncApi(R, target ? target.host : null), asyncapiFile: "asyncapi.json" } : null;

  const baas = (PG.tables.size || PG.rpc.size || PG.services.size || TR.size || JR.size || FS.size || PBX.size) ? {
    pocketbase: PBX.size ? Array.from(PBX.values()).map((c) => ({ collection: c.collection, calls: c.calls, lists: c.lists, actions: arr(c.actions), fields: arr(c.fields, 120), expand: arr(c.expand), query: arr(c.query), structural: c.structural, statuses: arr(c.statuses), passes: arr(c.passes) })) : null,
    postgrest: PG.tables.size || PG.rpc.size || PG.services.size ? {
      hosts: arr(PG.hosts),
      tables: Array.from(PG.tables.values()).map((t) => ({ table: t.table, service: t.service, calls: t.calls, methods: arr(t.methods), columns: arr(t.columns, 200), embeds: Array.from(t.embeds.values()).map((e) => ({ name: e.name, hints: arr(e.hints), aliases: arr(e.aliases), join: arr(e.join) })), filters: arr(t.filterOps, 100), order: arr(t.order), total: t.total, rows: t.rows, statuses: arr(t.statuses), rejectedColumns: arr(t.rejected), aggregates: t.aggregates || undefined, passes: arr(t.passes) })),
      rpc: Array.from(PG.rpc.values()).map((f) => ({ fn: f.fn, calls: f.calls, args: arr(f.args), passes: arr(f.passes) })),
      services: Array.from(PG.services, ([k, n]) => ({ service: k, requests: n })),
      errors: Array.from(PG.errors, ([k, n]) => ({ code: k, n })),
    } : null,
    trpc: TR.size ? Array.from(TR.values()).map((t) => ({ proc: t.proc, type: t.type, calls: t.calls, ok: t.ok, errors: arr(t.errors), batch: t.batch, superjson: t.superjson, endpoint: t.endpoint, input: Array.from(t.input, ([k, ty]) => k + ":" + ty), output: Array.from(t.output, ([k, ty]) => k + ":" + ty), passes: arr(t.passes) })) : null,
    jsonrpc: JR.size ? Array.from(JR.values()).map((m) => ({ method: m.method, odoo: m.odoo, calls: m.calls, notifications: m.notifications, params: arr(m.params), paramKeys: arr(m.paramKeys), endpoint: m.endpoint, errors: arr(m.errors), passes: arr(m.passes) })) : null,
    firestore: FS.size ? Array.from(FS.values()).map((c) => ({ collection: c.collection, queries: c.queries, docs: c.docs, writes: c.writes, fields: Array.from(c.fields, ([name, type]) => ({ name, type })), refs: arr(c.refs), filters: arr(c.filters), orderBy: arr(c.orderBy), passes: arr(c.passes) })) : null,
  } : null;

  const F = NX.flight;
  const next = (F.responses || NX.actions.size || NX.routerRoutes.size || NX.rscRequests) ? {
    flight: F.responses ? { responses: F.responses, rows: F.rows, errorRows: F.errors, serverRefs: F.serverRefs, textBytes: F.textBytes, actionResults: F.actionResults, parseErrors: F.parseErrors, truncated: F.truncated, routes: arr(F.routes, CAP.routes), components: Array.from(F.components.values()).map((c) => ({ name: c.name, routes: arr(c.routes), props: arr(c.props), rendered: c.rendered, seen: c.seen })) } : null,
    actions: Array.from(NX.actions.values()).map((a) => ({ id: a.id, endpoint: a.endpoint, calls: a.calls, statuses: arr(a.statuses), revalidated: a.revalidated, passes: arr(a.passes) })),
    routerRoutes: arr(NX.routerRoutes, CAP.routes), rscRequests: NX.rscRequests, prefetches: NX.prefetches,
  } : null;

  const ai = AI.size ? Array.from(AI.values()).map((a) => ({ endpoint: a.endpoint, providers: arr(a.providers), streams: a.streams, frames: a.frames, models: arr(a.models, 20), tools: Array.from(a.tools.values()).map((t) => ({ name: t.name, calls: t.calls, argKeys: arr(t.argKeys, 30) })), text: { deltas: a.deltas, chars: a.chars }, reasoning: a.reasoning || undefined, finish: arr(a.finish), structural: a.structural, sdkHeader: a.sdkHeader || undefined, passes: arr(a.passes) })) : null;

  const PS = require("../protocols/proto-schema");
  const pbMethods = PS.finish(PB);
  if (PB.truncated) caps.push("protobuf methods (300)");
  // Join to the schema the client code ships (protobuf-es / connect-es / protobuf.js).
  const pbDesc = PS.joinDescriptors(pbMethods, view.facts && view.facts.static && view.facts.static.protobuf);
  if (pbDesc.summary) {
    // Every declared rpc is a code-declared operation (called ones also carry the grpc-path claim).
    for (const v of pbDesc.idx.svcs.values()) for (const dm of v.methods) g.node("Operation", "grpc:" + v.name + "/" + dm.name, { kind: "grpc", service: v.name }, { signal: "proto-descriptor", w: W.code, direct: false, family: "code-endpoint" }, null);
    for (const m of pbMethods.filter((x) => x.descriptor)) {
      const joinClaims = (j) => {
        if (!j) return;
        const sn = g.node("Schema", "proto:" + j.message, { kind: "protobuf-message" }, { signal: "proto-descriptor", w: W.code, direct: false, family: "schema" }, null);
        for (const f of j.fields.filter((x) => x.name).slice(0, 200)) {
          const fn = g.node("Field", "proto:" + j.message + "." + f.name, { name: f.name, number: f.no, type: f.declared }, f.status === "seen" && !f.contradicted ? { signal: "proto-descriptor+wire", w: W.direct, direct: true, family: "field" } : { signal: "proto-descriptor", w: W.code, direct: false, family: "field" }, null);
          g.edge("partOf", fn, sn, null, { signal: "proto-descriptor", w: W.code }, null);
          if (f.contradicted) g.node("Field", "proto:" + j.message + "." + f.name, null, { signal: "proto-wire-type-mismatch", w: W.direct, direct: true, against: true, family: "field" }, null);
          if (f.nested) joinClaims(f.nested);
        }
      };
      joinClaims(m.requestJoin); joinClaims(m.responseJoin);
    }
  }
  const protobuf = pbMethods.length || pbDesc.summary ? { methods: pbMethods, descriptors: pbDesc.summary, protoFile: "schema.partial.proto", proto: PS.renderProto(pbMethods, { target: target ? target.host : null, descriptors: pbDesc.idx }) } : null;

  for (const [id, s] of Object.entries(S)) if (s.budgetExhausted) caps.push("decoder " + id + ": work budget exhausted on " + s.budgetExhausted + " input(s)");
  const out = {
    version: 1,
    stats: { requests: requestsSeen, requestsDecoded, channelsDecoded, decoders: S },
    caps: Array.from(new Set(caps)),
    graphql, realtime, baas, next, ai, protobuf,
    graph: g.toJSON(),
  };
  return { findings: [], facts: { protocols: out } };
}

function aiAdd(AI, endpoint, x, pass, ref, g, baseEp) {
  let a = AI.get(endpoint);
  if (!a) { if (AI.size >= CAP.ai) return; a = { endpoint, providers: new Set(), streams: 0, frames: 0, models: new Set(), tools: new Map(), deltas: 0, chars: 0, reasoning: 0, finish: new Set(), structural: false, sdkHeader: null, passes: new Set() }; AI.set(endpoint, a); }
  a.streams++; a.frames += x.frames || 0; add(a.providers, x.provider); add(a.passes, pass);
  for (const m of x.models || []) add(a.models, modelString(m), 20);
  for (const t of x.tools || []) { if (!t || typeof t.name !== "string") continue; const e = a.tools.get(t.name) || { name: t.name, calls: 0, argKeys: new Set() }; e.calls += t.calls || 0; for (const k of t.argKeys || []) add(e.argKeys, k, 30); if (a.tools.size < 60) a.tools.set(t.name, e); }
  if (x.text) { a.deltas += x.text.deltas || 0; a.chars += x.text.chars || 0; }
  if (x.reasoning) a.reasoning += (x.reasoning.deltas || x.reasoning.chars || 1);
  for (const f of x.finish || []) add(a.finish, f, 10);
  if (x.structural) a.structural = true;
  if (x.sdkHeader) a.sdkHeader = x.sdkHeader;
  if (!baseEp) return;
  const w = x.structural ? W.direct : W.heuristic;
  for (const t of x.tools || []) if (t && typeof t.name === "string" && !/^\{/.test(t.name)) {
    const op = g.node("Operation", "ai-tool:" + t.name, { kind: "ai-tool" }, { signal: "ai-stream-tool-call", w, direct: !!x.structural, family: "operation" }, ref);
    g.edge("partOf", op, baseEp, null, { signal: "ai-stream-tool-call", w, direct: !!x.structural }, ref);
  }
  const VENDOR = { "openai-chat": "OpenAI", "openai-responses": "OpenAI", anthropic: "Anthropic", gemini: "Google Gemini" };
  const vendor = VENDOR[x.provider];
  if (vendor) {
    const v = g.node("Vendor", vendor, { category: "ai" }, { signal: "ai-stream-format", w: W.heuristic }, ref);
    g.edge("uses", baseEp, v, null, { signal: "ai-stream-format", w: W.heuristic }, ref);
  }
  if (/^vercel-ai/.test(x.provider || "")) g.node("Technology", "Vercel AI SDK", { layer: "backend" }, { signal: "ai-stream-format", w, direct: !!x.structural }, ref);
}

// GraphQL operation identity of one request (B4): the operation name(s) the
// page sent, for derive.apiEndpoints() to split the /graphql row. Batches
// join up to 4 names with "+".
function operationOf(r) {
  const recs = [].concat((r && r.reqDecoded && r.reqDecoded.records) || [], (r && r.decoded && r.decoded.records) || []);
  const names = [];
  for (const x of recs) if (x && x.kind === "graphql.operation" && isName(x.name) && !names.includes(x.name)) names.push(x.name);
  if (!names.length) return null;
  return names.length > 4 ? names.slice(0, 4).join("+") + "+" + (names.length - 4) + "more" : names.join("+");
}

module.exports = { run, operationOf, fieldsToSchema, asyncApi, CAP };
