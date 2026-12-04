"use strict";

// Backend Knowledge Graph "rs.bkg/1" (v3 M2.7). Every decoder writes CLAIMS
// into one graph; labels are computed here, the same way for every decoder.
//
//   g.node(type, key, attrs)            -> node id "type:key" (idempotent)
//   g.edge(type, from, to, attrs)       -> edge id "type|from|to"
//   g.claim(id, { signal, w, against?, direct?, ev?, by })
//   g.attr(id, name, value, { signal, w, ev, by })   attribute claims; two
//                                        values backed by strong evidence each
//                                        make the attribute CONTRADICTED
//   g.fuse(calibration?)                 -> computes b / d / u and the label
//   g.toJSON() / BKG.fromJSON(j) / diffGraphs(a, b)
//
// Fusion (subjective logic, Josang): r = support weight, s = refuting weight
//   b = r / (r + s + 2),  d = s / (r + s + 2),  u = 2 / (r + s + 2)
// Repeated observations of the SAME signal class add with diminishing
// weight (they are not independent): w_class = w * (1 + 0.25 * min(n-1, 4)).
// Labels:
//   CONTRADICTED  b >= 0.35 and d >= 0.35, or conflicting attribute values
//   CONFIRMED     b >= 0.8, at least one DIRECT claim, and the claim family is
//                 allowed CONFIRMED by the calibration table (M11): by its bench
//                 precision, or by corroboration (>= N independent signal
//                 classes) where the table allows that for the family
//   INFERRED      b >= 0.4
//   UNKNOWN       otherwise (never printed as "absent")

const SCHEMA = "rs.bkg/1";
const NODE_TYPES = new Set(["Host", "Service", "Endpoint", "Operation", "Schema", "Field", "Entity", "Relation", "AuthScheme", "Cookie", "State", "Plan", "Flag", "Flow", "Step", "Vendor", "Technology", "Region", "Release", "Script", "Library", "Channel", "Finding"]);
const EDGE_TYPES = new Set(["servedBy", "partOf", "calls", "returns", "accepts", "has", "refersTo", "authBy", "sets", "reads", "allows", "denies", "gatedBy", "transitions", "uses", "runsOn", "locatedIn", "implements", "emits", "subscribes", "produces", "consumes", "contradicts", "dependsOn"]);

class BKG {
  constructor() { this.nodes = new Map(); this.edges = new Map(); }

  node(type, key, attrs) {
    if (!NODE_TYPES.has(type)) throw new Error("unknown node type " + type);
    const id = type + ":" + String(key);
    let n = this.nodes.get(id);
    if (!n) { n = { id, type, key: String(key), attrs: {}, claims: [], attrClaims: {} }; this.nodes.set(id, n); }
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined) n.attrs[k] = v;
    return id;
  }

  edge(type, from, to, attrs) {
    if (!EDGE_TYPES.has(type)) throw new Error("unknown edge type " + type);
    const id = type + "|" + from + "|" + to;
    let e = this.edges.get(id);
    if (!e) { e = { id, type, from, to, attrs: {}, claims: [], attrClaims: {} }; this.edges.set(id, e); }
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined) e.attrs[k] = v;
    return id;
  }

  get(id) { return this.nodes.get(id) || this.edges.get(id) || null; }

  claim(id, c) {
    const t = this.get(id);
    if (!t) throw new Error("claim on unknown id " + id);
    t.claims.push({ signal: String(c.signal || "?"), w: Number(c.w) || 1, against: !!c.against, direct: !!c.direct, ev: (c.ev || []).slice(0, 8), by: c.by || null, family: c.family || null });
    return this;
  }

  attr(id, name, value, c) {
    const t = this.get(id);
    if (!t) throw new Error("attr on unknown id " + id);
    const list = t.attrClaims[name] || (t.attrClaims[name] = []);
    list.push({ value, signal: String((c && c.signal) || "?"), w: Number(c && c.w) || 1, ev: ((c && c.ev) || []).slice(0, 8), by: (c && c.by) || null, family: (c && c.family) || null, direct: !!(c && c.direct) });
    return this;
  }

  fuse(calibration) {
    const cal = calibration || {};
    for (const t of [...this.nodes.values(), ...this.edges.values()]) fuseOne(t, cal);
    return this;
  }

  toJSON() {
    const strip = (t) => ({ id: t.id, type: t.type, key: t.key, from: t.from, to: t.to, attrs: t.attrs, label: t.label, b: t.b, d: t.d, u: t.u, signals: Array.from(new Set(t.claims.map((c) => c.signal))).slice(0, 12), ev: t.claims.flatMap((c) => c.ev).slice(0, 8), attrLabels: t.attrLabels || undefined });
    const nodes = Array.from(this.nodes.values()).map(strip).sort((a, b) => a.id.localeCompare(b.id));
    const edges = Array.from(this.edges.values()).map(strip).sort((a, b) => a.id.localeCompare(b.id));
    const count = (arr, f) => arr.reduce((m, x) => { const k = f(x); m[k] = (m[k] || 0) + 1; return m; }, {});
    return { schema: SCHEMA, nodes, edges, stats: { nodes: nodes.length, edges: edges.length, byType: count(nodes, (x) => x.type), byLabel: count(nodes.concat(edges), (x) => x.label || "UNFUSED") } };
  }
}

function classWeight(claims) {
  const by = new Map();
  for (const c of claims) { const k = c.signal; const e = by.get(k) || { w: 0, n: 0, direct: false }; e.w = Math.max(e.w, c.w); e.n++; e.direct = e.direct || c.direct; by.set(k, e); }
  let total = 0, direct = false;
  for (const e of by.values()) { total += e.w * (1 + 0.25 * Math.min(e.n - 1, 4)); direct = direct || e.direct; }
  return { total, direct };
}

function fuseOne(t, cal) {
  const pos = classWeight(t.claims.filter((c) => !c.against));
  const neg = classWeight(t.claims.filter((c) => c.against));
  const r = pos.total, s = neg.total, k = r + s + 2;
  t.b = round(r / k); t.d = round(s / k); t.u = round(2 / k);
  const families = new Set(t.claims.map((c) => c.family || t.type));
  // A gated family is allowed CONFIRMED by its bench precision, or - when
  // the calibration table says so - by corroboration: at least N distinct
  // signal classes supporting the claim, one of them a direct observation.
  const supportClasses = new Set(t.claims.filter((c) => !c.against).map((c) => c.signal)).size;
  const allowConfirmed = Array.from(families).every((f) => !cal[f] || cal[f].allowConfirmed !== false || (cal[f].corroboration && supportClasses >= cal[f].corroboration && pos.direct));
  if (t.b >= 0.35 && t.d >= 0.35) t.label = "CONTRADICTED";
  else if (t.b >= 0.8 && pos.direct && allowConfirmed) t.label = "CONFIRMED";
  else if (t.b >= 0.4) t.label = "INFERRED";
  else t.label = "UNKNOWN";
  if (!allowConfirmed && t.b >= 0.8 && pos.direct) t.capped = "calibration";
  // Attributes: one value -> its own fused label; several strongly backed
  // values -> CONTRADICTED (both kept, with evidence).
  const names = Object.keys(t.attrClaims);
  if (names.length) {
    t.attrLabels = {};
    for (const name of names) {
      const byVal = new Map();
      for (const c of t.attrClaims[name]) { const key = JSON.stringify(c.value); const arr = byVal.get(key) || []; arr.push(c); byVal.set(key, arr); }
      const scored = Array.from(byVal.entries()).map(([v, cs]) => { const w = classWeight(cs).total; return { value: JSON.parse(v), b: round(w / (w + 2)) }; }).sort((a, b) => b.b - a.b);
      const strong = scored.filter((x) => x.b >= 0.35);
      if (strong.length >= 2) t.attrLabels[name] = { label: "CONTRADICTED", values: strong.slice(0, 4) };
      else {
        const top = scored[0]; t.attrs[name] = top.value;
        // The calibration gate applies to attribute claims of a benchmarked
        // inference family too (auth-enforcement, pagination, api-style...).
        const fam = (t.attrClaims[name].find((c) => c.family) || {}).family || null;
        const gated = fam && cal[fam] && cal[fam].allowConfirmed === false && !(cal[fam].corroboration && new Set(t.attrClaims[name].map((c) => c.signal)).size >= cal[fam].corroboration && t.attrClaims[name].some((c) => c.direct));
        const label = top.b >= 0.8 ? (gated ? "INFERRED" : "CONFIRMED") : top.b >= 0.4 ? "INFERRED" : "UNKNOWN";
        t.attrLabels[name] = Object.assign({ label, b: top.b }, fam ? { family: fam } : {}, gated && top.b >= 0.8 ? { capped: "calibration" } : {});
      }
    }
  }
}
const round = (x) => Math.round(x * 1000) / 1000;

// Semantic diff of two serialized graphs ("the backend changed").
function diffGraphs(a, b) {
  const ida = new Map(((a && a.nodes) || []).map((n) => [n.id, n])), idb = new Map(((b && b.nodes) || []).map((n) => [n.id, n]));
  const ea = new Set(((a && a.edges) || []).map((e) => e.id)), eb = new Set(((b && b.edges) || []).map((e) => e.id));
  const added = [], removed = [], relabeled = [];
  for (const [id, n] of idb) if (!ida.has(id)) added.push({ id, type: n.type, label: n.label });
  for (const [id, n] of ida) if (!idb.has(id)) removed.push({ id, type: n.type, label: n.label });
  for (const [id, n] of idb) { const o = ida.get(id); if (o && o.label !== n.label) relabeled.push({ id, type: n.type, from: o.label, to: n.label }); }
  return { nodes: { added, removed, relabeled }, edges: { added: Array.from(eb).filter((x) => !ea.has(x)).length, removed: Array.from(ea).filter((x) => !eb.has(x)).length } };
}

module.exports = { BKG, diffGraphs, SCHEMA, NODE_TYPES, EDGE_TYPES };
