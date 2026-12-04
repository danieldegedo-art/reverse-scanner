"use strict";

// Feature flags and experiments (v3 M8): what the flag / experiment services
// told the page in each state, value-free. Statsig's hashed names are mapped
// back to flag names the site's own code mentions (djb2). Per-state diffs
// show flags that switch with the session (plan, login). Pure.

const { passRole, isLeakPass } = require("../model/evidence");
const { djb2, hexHash } = require("../protocols/flags");

function run(view) {
  const bundle = view.bundle, facts = view.facts || {};
  const st = facts.static || {};
  // Candidate names from first-party code (flags, config keys, GraphQL / API names are not flags).
  const cand = new Map();
  for (const f of st.flags || []) if (f && f.name) cand.set(hexHash(djb2(f.name)), f.name);
  for (const k of ((st.config && st.config.keys) || []).slice(0, 500)) { const n = typeof k === "string" ? k : k && k.key; if (n) cand.set(hexHash(djb2(n)), n); }
  const vendors = new Map();
  const V = (v) => vendors.get(v) || vendors.set(v, { vendor: v, flags: new Map(), experiments: new Map(), attributes: new Set(), states: new Set(), ev: [], hashed: 0, mapped: 0 }).get(v);
  for (const p of bundle.passes || []) {
    if (isLeakPass(p, bundle)) continue;
    const state = passRole(p, bundle).state === "session" ? (p.label || "session") : "guest";
    const recs = [];
    for (const r of p.evidence.requests || []) for (const x of (r.decoded && r.decoded.records) || []) if (x.kind === "flags") recs.push([x, { t: "req", pass: p.label, id: r.requestId }]);
    for (const c of p.evidence.channels || []) for (const x of (c.decoded && c.decoded.records) || []) if (x.kind === "flags") recs.push([x, { t: "step", pass: p.label, id: "network" }]);
    for (const [x, ref] of recs) {
      const v = V(x.vendor);
      v.states.add(state); if (v.ev.length < 4) v.ev.push(ref);
      for (const a of x.attributes || []) v.attributes.add(a);
      const putFlag = (nm, hash, value, extra) => {
        let n = nm;
        if (!n && hash) { v.hashed++; n = cand.get(hash) || null; if (n) v.mapped++; }
        const key = n || hash || null;
        if (!key) return;
        const f = v.flags.get(key) || { name: n, hash: n ? null : hash, byState: {}, type: null, variants: new Set() };
        if (value !== undefined && value !== null) { f.byState[state] = value; f.type = typeof value === "boolean" ? "boolean" : String(value); }
        if (extra && extra.variant) f.variants.add(extra.variant);
        v.flags.set(key, f);
      };
      for (const f of x.flags || []) putFlag(f.name, null, f.variant != null ? f.variant : f.value, { variant: f.variant });
      for (const g of x.gates || []) putFlag(g.name, g.hash, g.value);
      for (const e of x.experiments || []) {
        let n = e.name || e.key || null;
        if (!n && e.hash) { v.hashed++; n = cand.get(e.hash) || null; if (n) v.mapped++; }
        const key = n || e.hash; if (!key) continue;
        const ex = v.experiments.get(key) || { name: n, hash: n ? null : e.hash, variations: e.variations || null, split: e.split || e.weights || null, status: e.status || null, groupByState: {}, activeIn: new Set(), audiences: e.audiences || 0 };
        if (e.group) ex.groupByState[state] = e.group;
        if (e.experiment || e.status === "Running") ex.activeIn.add(state);
        v.experiments.set(key, ex);
      }
    }
  }
  const out = Array.from(vendors.values()).map((v) => {
    const flags = Array.from(v.flags.values()).map((f) => {
      const vals = Object.values(f.byState).map((x) => JSON.stringify(x));
      return { name: f.name, hash: f.hash, type: f.type, byState: f.byState, variants: Array.from(f.variants).slice(0, 10), differsByState: new Set(vals).size > 1 };
    });
    return {
      vendor: v.vendor, states: Array.from(v.states), flags: flags.slice(0, 300), flagCount: flags.length,
      experiments: Array.from(v.experiments.values()).map((e) => ({ name: e.name, hash: e.hash, variations: e.variations, split: e.split, status: e.status, groupByState: e.groupByState, activeIn: Array.from(e.activeIn) })).slice(0, 200),
      attributes: Array.from(v.attributes).slice(0, 40), hashedNames: v.hashed, mappedNames: v.mapped, evidence: v.ev,
    };
  });
  const differing = out.flatMap((v) => v.flags.filter((f) => f.differsByState).map((f) => ({ vendor: v.vendor, name: f.name || f.hash, byState: f.byState })));
  const graph = { nodes: [], edges: [], attrs: [] };
  for (const v of out) {
    graph.nodes.push({ type: "Vendor", key: v.vendor, attrs: { name: v.vendor, category: "experimentation" }, claims: [{ signal: "flag-payload", w: 8, direct: true, ev: v.evidence.slice(0, 2) }] });
    for (const f of v.flags.filter((x) => x.name).slice(0, 200)) graph.nodes.push({ type: "Flag", key: v.vendor + ":" + f.name, attrs: { vendor: v.vendor, type: f.type, differsByState: f.differsByState }, claims: [{ signal: "flag-payload", w: 8, direct: true, ev: v.evidence.slice(0, 1) }] });
  }
  return { findings: [], facts: { experiments: out.length ? { vendors: out, differing: differing.slice(0, 100), graph } : null } };
}

module.exports = { run };
