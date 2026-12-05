"use strict";

// Data model inference (v3 M6, research 03 C2) over VALUE-FREE shapes: the
// records the server returned (objects with an identity field), their type
// names, the same entity merged across endpoints, foreign keys from keyed
// ID-fingerprint inclusion plus name / format, and cardinality from how
// often a referenced ID repeats. Nothing here sees a raw value: the inputs
// are shapes (src/protocols/shapes.js) with ID summaries (id-shape.js).
//
//   build(samples, opts) -> { entities, relations, notes, stats }
//   samples: [{ ep, method, host, template, pass, state, status, shape }]
//
// Entity typing, by evidence weight (research 03 C2):
//   10 __typename / JSON:API type / @type / Stripe-style object (server-stated)
//    8 type embedded in the ID (Relay, GID, TypeID prefix, vendor catalog)
//    3 collection key ("users": [...]) or the endpoint resource segment
//    2 foreign-key votes (user_id values match these IDs) - for /me aliases
//    1 role key of a nested object ("author": {...})
// Merging: same server-stated name; shared identity (a common fingerprint of
// a globally unique ID kind); the same inferred name; key-set Jaccard >= 0.7
// with the same ID family and no conflicting name. Small integers never
// merge by identity (every table has a row 1).

const { mergeShapes } = require("../protocols/shapes");
const { IDENT_KEYS, SKETCH } = require("./id-shape");
const D = require("./id-decode");
const N = require("./names");

const CAP = { groups: 600, recordsPerBody: 200, relations: 600 };
const W = { typename: 10, embedded: 8, top: 3, path: 3, vote: 2, role: 1 };
const PATH_ENVELOPE = new Set(Array.from(N.ENVELOPE).filter((x) => x !== "included"));

function leaf(node) {
  if (!node) return null;
  if (node.t === "string" || node.t === "number") return node;
  if (node.t === "union") return (node.of || []).find((x) => (x.t === "string" || x.t === "number") && x.id) || (node.of || []).find((x) => x.t === "string" || x.t === "number") || null;
  return null;
}
const idOf = (node) => { const l = leaf(node); return l && l.id ? l.id : null; };
function objectOf(node) { if (!node) return null; if (node.t === "object") return node; if (node.t === "union") return (node.of || []).find((x) => x.t === "object") || null; return null; }
function arrayOf(node) { if (!node) return null; if (node.t === "array") return node; if (node.t === "union") return (node.of || []).find((x) => x.t === "array") || null; return null; }

// ---------------------------------------------------------------- records of one body
function recordsOf(shape) {
  const out = [];
  const visit = (node, path, parentKey, parentIdx, inArray, depth) => {
    if (!node || depth > 24 || out.length >= CAP.recordsPerBody) return;
    if (node.t === "union") { for (const m of node.of || []) if (/^(object|array|map)$/.test(m.t)) visit(m, path, parentKey, parentIdx, inArray, depth); return; }
    if (node.t === "array") { visit(node.of, path + "[]", parentKey, parentIdx, true, depth + 1); return; }
    if (node.t === "map") { visit(node.of, path + "{}", parentKey, parentIdx, true, depth + 1); return; }
    if (node.t !== "object" || !node.k) return;
    const idKey = IDENT_KEYS.find((k) => node.k[k] && idOf(node.k[k]));
    let me = parentIdx;
    if (idKey) {
      const attrs = objectOf(node.k.attributes);
      const fieldsNode = attrs && node.tn ? { t: "object", n: node.n, k: Object.assign({}, Object.fromEntries(Object.entries(node.k).filter(([k]) => !/^(type|attributes|relationships|links|meta)$/.test(k))), attrs.k) } : node;
      const keys = Object.keys(node.k);
      const stub = keys.every((k) => /^(id|_id|type|__typename|__ref|_ref|_type|meta)$/.test(k));
      out.push({ path, parentKey, parentIdx, inArray, depth, node, fieldsNode, idKey, pk: idOf(node.k[idKey]), tn: node.tn || null, stub, declared: stub && /\.relationships\.[^.]+\.data(\[\])?$/.test(path) });
      me = out.length - 1;
    }
    for (const [k, child] of Object.entries(node.k)) {
      if (!child || !/^(object|array|map|union)$/.test(child.t)) continue;
      visit(child, path + "." + k, k, me, false, depth + 1);
    }
  };
  visit(shape, "$", null, -1, false, 0);
  return out;
}

// Per-body reference statistics of one record node (occurrences vs distinct).
function bodyStats(rec) {
  const fields = {};
  for (const [k, child] of Object.entries((rec.fieldsNode || rec.node).k || {})) {
    if (k === rec.idKey) continue;
    let id = idOf(child), list = false;
    if (!id) { const a = arrayOf(child); if (a && a.of) { id = idOf(a.of); list = !!id; } }
    if (id) fields[k] = { n: id.n, d: id.d, list };
  }
  return { pkN: rec.pk ? rec.pk.n : 0, pkD: rec.pk ? rec.pk.d : 0, fp: rec.pk && rec.pk.fp ? rec.pk.fp : null, m: rec.pk && rec.pk.m ? rec.pk.m : null, fields };
}

// Bottom-k containment |A n B| / |A| on comparable sketch elements.
function containment(fa, fb) {
  if (!fa || !fb || !fa.length || !fb.length) return { inc: null, n: 0 };
  const tau = fb.length >= SKETCH ? fb[fb.length - 1] : null;
  const comparable = tau ? fa.filter((x) => x <= tau) : fa;
  if (!comparable.length) return { inc: null, n: 0 };
  const setB = new Set(fb);
  let hit = 0; for (const x of comparable) if (setB.has(x)) hit++;
  return { inc: Math.round((hit / comparable.length) * 1000) / 1000, n: comparable.length };
}
function sameTypes(x, y) { const a = Object.keys((x && x.ty) || {}), b = Object.keys((y && y.ty) || {}); return !a.length || !b.length || a.some((t) => b.includes(t)); }
const intersects = (a, b) => { if (!a || !b) return false; const s = new Set(a); return b.some((x) => s.has(x)); };
function jaccard(a, b) { const A = new Set(a), B = new Set(b); let i = 0; for (const x of A) if (B.has(x)) i++; return i / (A.size + B.size - i || 1); }

// ---------------------------------------------------------------- build
function build(samples, opts) {
  const o = opts || {};
  const groups = new Map();
  const notes = [];
  let droppedGroups = 0, bodies = 0;
  for (const s of samples || []) {
    if (!s.shape || !(s.status >= 200 && s.status < 300)) continue;
    bodies++;
    const recs = recordsOf(s.shape);
    const res = N.resourceOf(s.template);
    const tops = recs.filter((r) => r.parentIdx === -1);
    for (const rec of recs) {
      const key = s.ep + "\u0000" + rec.path;
      let g = groups.get(key);
      if (!g) {
        if (groups.size >= CAP.groups) { droppedGroups++; continue; }
        g = { key, ep: s.ep, endpoints: new Set(), path: rec.path, node: null, idKeys: {}, names: new Map(), parentKey: rec.parentKey, parentGroup: rec.parentIdx >= 0 ? s.ep + "\u0000" + recs[rec.parentIdx].path : null, nest: rec.inArray ? "array" : "object", top: rec.parentIdx === -1, own: false, stub: rec.stub, declared: rec.declared, bodies: [], states: new Set(), refs: [] };
        groups.set(key, g);
      }
      g.endpoints.add(s.ep); g.states.add(s.state || "?"); if (s.ref && g.refs.length < 4) g.refs.push(s.ref);
      g.node = g.node ? mergeShapes(g.node, rec.fieldsNode) : rec.fieldsNode;
      g.idKeys[rec.idKey] = (g.idKeys[rec.idKey] || 0) + 1;
      g.bodies.push(bodyStats(rec));
      const name = (raw, score, source) => { const n = N.entityName(raw); if (!n || !/^[A-Za-z][A-Za-z0-9]{0,63}$/.test(n)) return; const c = n.toLowerCase(); const e = g.names.get(c) || { name: n, score: 0, sources: new Set() }; e.score = Math.max(e.score, score); e.sources.add(source); g.names.set(c, e); };
      for (const t of Object.keys(rec.tn || {})) name(t, W.typename, "server type name");
      for (const t of Object.keys((rec.pk && rec.pk.ty) || {})) name(t, W.embedded, "type embedded in the ID");
      const pkey = rec.parentKey;
      const aliasKey = pkey && N.ALIAS.test(pkey);
      if (pkey && !N.ENVELOPE.has(pkey) && !aliasKey) name(pkey, rec.parentIdx === -1 ? W.top : W.role, rec.parentIdx === -1 ? "collection key" : "role key");
      if (rec.parentIdx === -1 && res && !res.alias && (!pkey || PATH_ENVELOPE.has(pkey) || tops.length === 1)) name(res.name, W.path, "endpoint path");
      if (rec.parentIdx === -1 && ((res && res.alias) || aliasKey)) g.own = true;
    }
  }

  // Groups -> entities (union-find).
  const G = Array.from(groups.values()).filter((g) => !g.stub || g.names.size || g.declared);
  const stubs = Array.from(groups.values()).filter((g) => !G.includes(g));
  const parent = G.map((_, i) => i);
  const find = (i) => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
  const union = (a, b) => { const x = find(a), y = find(b); if (x !== y) parent[y] = x; };
  const best = (g) => { let b = null; for (const e of g.names.values()) if (!b || e.score > b.score || (e.score === b.score && e.name < b.name)) b = e; return b; };
  const info = G.map((g) => {
    const idKey = Object.entries(g.idKeys).sort((a, b) => b[1] - a[1])[0][0];
    const pk = idOf(objectOf(g.node).k[idKey]);
    const b = best(g);
    return { idKey, pk, best: b, bestC: b ? b.name.toLowerCase() : null, explicit: b && b.score >= W.embedded ? b.name.toLowerCase() : null, fam: D.kindFamily(pk && pk.kind), unique: !!(pk && D.UNIQUE_KIND.test(pk.kind)), keys: Object.keys(objectOf(g.node).k) };
  });
  for (let i = 0; i < G.length; i++) for (let j = i + 1; j < G.length; j++) {
    const a = info[i], b = info[j];
    if (a.explicit && b.explicit && a.explicit !== b.explicit) continue; // server-stated names differ
    if (a.explicit && a.explicit === b.explicit) { union(i, j); continue; }
    // Shared identity: a common fingerprint of a globally unique kind. Typed
    // global IDs (Relay, GID) are compared by their inner IDs, so their
    // embedded types must agree as well ("Post:1" is not "Tag:1").
    if (a.unique && b.unique && a.fam === b.fam && sameTypes(a.pk, b.pk) && intersects(a.pk.fp, b.pk.fp)) { union(i, j); continue; }
    const conflict = a.bestC && b.bestC && a.bestC !== b.bestC && a.best.score >= W.top && b.best.score >= W.top;
    if (!conflict && a.bestC && a.bestC === b.bestC && a.best.score >= W.top && b.best.score >= W.top && (a.fam === b.fam || a.fam === "unknown" || b.fam === "unknown")) { union(i, j); continue; }
    if (!conflict && a.fam === b.fam && a.keys.length >= 3 && b.keys.length >= 3 && jaccard(a.keys, b.keys) >= 0.7 && (a.explicit === b.explicit || !a.explicit || !b.explicit)) union(i, j);
  }
  const byRoot = new Map();
  G.forEach((g, i) => { const r = find(i); if (!byRoot.has(r)) byRoot.set(r, []); byRoot.get(r).push(i); });
  let entities = Array.from(byRoot.values()).map((idx) => makeEntity(idx.map((i) => G[i])));

  // Unnamed entities (typically "/me"): named by foreign-key votes.
  const fieldIndex = [];
  for (const e of entities) for (const f of e.refFields) fieldIndex.push({ e, f });
  for (const e of entities) {
    if (e.name) continue;
    const votes = new Map();
    for (const { e: other, f } of fieldIndex) {
      if (other === e || !f.stem || !e.pk || !intersects(f.id.fp, e.pk.fp)) continue;
      const n = N.entityName(f.stem); if (!n) continue;
      votes.set(n, (votes.get(n) || 0) + W.vote);
    }
    const v = Array.from(votes.entries()).sort((a, b) => b[1] - a[1])[0];
    if (v) { e.name = v[0]; e.nameEvidence.push({ source: "foreign-key votes", name: v[0], score: v[1] }); }
  }
  // An alias entity named by votes merges into the observed entity of that name.
  for (const e of entities.slice()) {
    if (!e.own || e.explicit) continue;
    const twin = entities.find((x) => x !== e && x.name && e.name && x.name.toLowerCase() === e.name.toLowerCase() && D.kindFamily(x.pk && x.pk.kind) === D.kindFamily(e.pk && e.pk.kind));
    if (twin) { absorb(twin, e); entities = entities.filter((x) => x !== e); }
  }
  // Same final name, same ID family -> one entity.
  for (const e of entities.slice()) {
    if (!entities.includes(e) || !e.name) continue;
    for (const x of entities.slice()) if (x !== e && entities.includes(x) && x.name && x.name.toLowerCase() === e.name.toLowerCase() && D.kindFamily(x.pk && x.pk.kind) === D.kindFamily(e.pk && e.pk.kind)) { absorb(e, x); entities = entities.filter((y) => y !== x); }
  }
  // Unnamed nested collections ("items": [...] inside Order) -> "OrderItem".
  const ge = new Map();
  for (const e of entities) for (const g of e.groups) ge.set(g.key, e);
  for (const e of entities) {
    if (e.name) continue;
    const g = e.groups.find((x) => x.parentGroup && x.parentKey);
    const P = g && ge.get(g.parentGroup);
    const n = P && P.name ? N.entityName(P.name + "_" + g.parentKey) : null;
    if (n) { e.name = n; e.nameEvidence.push({ source: "parent + collection key", name: n, score: W.role }); }
  }
  let unnamed = 0;
  for (const e of entities) if (!e.name) { e.name = "Entity" + (++unnamed); e.nameEvidence.push({ source: "no name evidence", name: e.name, score: 0 }); }
  // Disambiguate equal names with different ID families.
  const seen = new Map();
  for (const e of entities) { const c = e.name.toLowerCase(); if (seen.has(c)) { seen.set(c, seen.get(c) + 1); e.name = e.name + seen.get(c); } else seen.set(c, 1); }

  const groupEntity = new Map();
  for (const e of entities) for (const g of e.groups) groupEntity.set(g.key, e);
  const relations = inferRelations(entities, groupEntity, stubs, groups, o);
  return { entities, relations, notes, stats: { bodies, groups: groups.size, droppedGroups, entities: entities.length, relations: relations.length, caps: CAP } };
}

function makeEntity(gs) {
  const names = new Map();
  for (const g of gs) for (const [c, e] of g.names) { const x = names.get(c) || { name: e.name, score: 0, sources: new Set() }; x.score += e.score; for (const s of e.sources) x.sources.add(s); names.set(c, x); }
  const ranked = Array.from(names.values()).sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  const e = {
    name: ranked.length ? ranked[0].name : null,
    nameEvidence: ranked.slice(0, 5).map((x) => ({ source: Array.from(x.sources).join(" + "), name: x.name, score: x.score })),
    explicit: ranked.length && ranked[0].sources.has("server type name") ? "server type name" : ranked.length && ranked[0].sources.has("type embedded in the ID") ? "type embedded in the ID" : null,
    groups: gs.slice(), own: gs.some((g) => g.own),
  };
  refresh(e);
  return e;
}
function refresh(e) {
  let node = null; const idKeys = {};
  for (const g of e.groups) { node = node ? mergeShapes(node, g.node) : g.node; for (const [k, n] of Object.entries(g.idKeys)) idKeys[k] = (idKeys[k] || 0) + n; }
  e.node = objectOf(node) || node;
  e.idKey = Object.entries(idKeys).sort((a, b) => b[1] - a[1])[0][0];
  e.pk = idOf(e.node.k[e.idKey]);
  e.endpoints = Array.from(new Set(e.groups.flatMap((g) => Array.from(g.endpoints)))).sort();
  e.states = Array.from(new Set(e.groups.flatMap((g) => Array.from(g.states)))).sort();
  e.roles = new Set(e.groups.filter((g) => !g.top && g.parentKey).map((g) => N.canon(g.parentKey)));
  e.bodies = e.groups.flatMap((g) => g.bodies);
  e.refFields = [];
  for (const [k, child] of Object.entries(e.node.k)) {
    if (k === e.idKey) continue;
    let id = idOf(child), list = false;
    if (!id) { const a = arrayOf(child); if (a && a.of) { id = idOf(a.of); list = !!id; } }
    if (!id || !id.kind) continue;
    e.refFields.push({ name: k, id, list, stem: N.fieldStem(k) });
  }
}
function absorb(into, from) {
  into.groups.push(...from.groups);
  into.own = into.own || from.own;
  for (const ev of from.nameEvidence) if (!into.nameEvidence.some((x) => x.name === ev.name && x.source === ev.source)) into.nameEvidence.push(ev);
  refresh(into);
}

// ---------------------------------------------------------------- relations
function inferRelations(entities, groupEntity, stubs, groups, o) {
  const rels = new Map();
  const add = (r, signal) => {
    const k = r.from.name + "|" + r.to.name + "|" + r.role;
    let x = rels.get(k);
    if (!x) { if (rels.size >= CAP.relations) return null; x = Object.assign({ signals: [], kinds: [] }, r); rels.set(k, x); }
    else {
      if (!x.via && r.via) x.via = r.via;
      if (r.card && (!x.card || /\|/.test(x.card))) x.card = r.card;
      if (r.inclusion != null) { x.inclusion = r.inclusion; x.distinct = r.distinct; }
      if (r.nestedAs && !x.nestedAs) x.nestedAs = r.nestedAs;
    }
    if (!x.kinds.includes(r.kind)) x.kinds.push(r.kind);
    if (signal && !x.signals.some((s) => s.signal === signal.signal)) x.signals.push(signal);
    return x;
  };
  const anyRepeat = (bodies, f) => bodies.some((b) => f(b));

  // (a) Nesting: a record embedded in another record.
  for (const e of entities) for (const g of e.groups) {
    if (!g.parentGroup) continue;
    let P = groupEntity.get(g.parentGroup);
    if (!P) continue;
    const repeats = anyRepeat(g.bodies, (b) => b.pkN > b.pkD);
    if (g.nest === "array") add({ from: e, to: P, role: P.name.toLowerCase(), via: null, nestedAs: P.name + "." + g.parentKey + "[]", kind: "nested-array", card: repeats ? "N:M" : "N:1" }, { signal: "observed-nesting", w: 3, why: "records of " + e.name + " returned inside " + P.name + "." + g.parentKey + "[]" + (repeats ? " (the same child under several parents)" : "") });
    else add({ from: P, to: e, role: N.canon(g.parentKey), via: g.parentKey, kind: "nested-object", card: repeats ? "N:1" : "N:1|1:1" }, { signal: "observed-nesting", w: 3, why: P.name + "." + g.parentKey + " embeds " + e.name + (repeats ? " (one " + e.name + " under several " + P.name + " records)" : "") });
  }
  // JSON:API relationship stubs ({type, id} under relationships.x.data): the
  // server itself declares the relation.
  for (const g of stubs) {
    if (!g.declared || !g.parentGroup) continue;
    const P = groupEntity.get(g.parentGroup); if (!P) continue;
    const tn = Array.from(g.names.values()).sort((a, b) => b.score - a.score)[0];
    const T = tn && entities.find((x) => x.name.toLowerCase() === tn.name.toLowerCase());
    const m = /\.relationships\.([^.]+)\.data(\[\])?$/.exec(g.path);
    if (!T || !m) continue;
    add({ from: m[2] ? T : P, to: m[2] ? P : T, role: m[2] ? P.name.toLowerCase() : N.canon(m[1]), via: m[2] ? null : m[1], kind: "declared", card: m[2] ? "N:1" : "N:1|1:1" }, { signal: "server-declared-relationship", w: 8, direct: true, why: "JSON:API relationships." + m[1] + " declares it" });
  }
  // (b) Reference fields: fingerprint inclusion + name + format.
  for (const A of entities) for (const f of A.refFields) {
    const fFam = D.kindFamily(f.id.kind);
    let bestT = null;
    for (const B of entities) {
      if (!B.pk || !B.pk.kind) continue;
      // A plain field name holding IDs ("post", "author": PocketBase,
      // Directus) names its target like a stem does.
      const nm = f.stem || f.name;
      const nameM = !!nm && (N.canon(nm) === B.name.toLowerCase() || B.roles.has(N.canon(nm)) || (B === A && /^parent$/i.test(nm)));
      if (B === A && !nameM) continue;
      const fmtEq = fFam === D.kindFamily(B.pk.kind) && fFam !== "unknown";
      if (!fmtEq && !nameM) continue;
      const c = containment(f.id.fp, B.pk.fp);
      if (!nameM && (fFam === "int" || !D.UNIQUE_KIND.test(f.id.kind) || c.inc == null || c.inc < 0.9 || c.n < 2)) continue;
      const distinct = f.id.fp ? f.id.fp.length : f.id.d || 0;
      const score = 0.45 * (c.inc || 0) + 0.3 * (nameM ? 1 : 0) + 0.1 * (fmtEq ? 1 : 0) + 0.1 * Math.min(1, distinct / 5) + 0.05;
      if (!bestT || score > bestT.score) bestT = { B, score, c, nameM, fmtEq, distinct };
    }
    const many = anyRepeat(A.bodies, (b) => b.fields[f.name] && b.fields[f.name].n > b.fields[f.name].d && b.pkN === b.pkD);
    if (bestT && bestT.score >= 0.5) {
      const { B, c, nameM } = bestT;
      const refuted = nameM && c.inc != null && c.inc < 0.5 && c.n >= 10;
      const card = f.list ? (many ? "N:M" : "N:M|1:N") : many ? "N:1" : "N:1|1:1";
      const r = add({ from: A, to: B, role: f.stem ? N.canon(f.stem) : N.canon(f.name), via: f.name, kind: f.list ? "id-list" : "fk", card, inclusion: c.inc, distinct: c.n }, null);
      if (!r) continue;
      if (c.inc != null && c.inc >= 0.5) r.signals.push({ signal: "fk-inclusion", w: c.inc >= 0.9 && c.n >= 3 ? 3 : 1.5, why: "fingerprint inclusion " + c.inc + " over " + c.n + " distinct value(s)" });
      if (nameM) r.signals.push({ signal: "fk-name", w: refuted ? 3 : 1.5, why: "name " + f.name + " -> " + B.name });
      if (bestT.fmtEq && c.inc != null && c.inc >= 0.5) r.signals.push({ signal: "fk-format", w: 1, why: "same ID format (" + D.kindFamily(B.pk.kind) + ")" });
      if (refuted) r.signals.push({ signal: "fk-inclusion-refutes", w: 3, against: true, why: "only " + c.inc + " of " + c.n + " distinct values are IDs of " + B.name });
    } else if (f.stem && !f.list && /_id$|Id$/.test(f.name) && !entities.some((B) => B.name.toLowerCase() === N.canon(f.stem))) {
      // Name-only reference to an entity never observed: UNKNOWN, dangling.
      const target = N.entityName(f.stem);
      if (target) add({ from: A, to: { name: "UNOBSERVED_" + target, unobserved: true }, role: N.canon(f.stem), via: f.name, kind: "dangling", card: many ? "N:1" : "N:1|1:1" }, { signal: "fk-name-only", w: 1, why: "reference name only; no " + target + " records were observed" });
    }
  }
  return Array.from(rels.values());
}

// Months of creation of an entity's records, deduplicated across bodies by
// fingerprint (a record seen in two responses counts once; partial overlap is
// scaled, rounded down - never more support than observed).
function entityMonths(e) {
  const seen = new Set(); const months = {}; let any = false;
  for (const b of e.bodies) {
    if (!b.m) continue;
    any = true;
    let frac = 1;
    if (b.fp && b.fp.length) { const fresh = b.fp.filter((x) => !seen.has(x)).length; frac = fresh / b.fp.length; for (const x of b.fp) seen.add(x); }
    for (const [k, n] of Object.entries(b.m)) months[k] = (months[k] || 0) + n * frac;
  }
  if (!any) return null;
  for (const k of Object.keys(months)) months[k] = Math.floor(months[k] + 1e-9);
  return months;
}

module.exports = { build, recordsOf, containment, entityMonths, jaccard, leaf, idOf, objectOf, CAP };
