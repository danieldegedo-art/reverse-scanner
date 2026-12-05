"use strict";

// Flow miner (v3 M8 extension) over recorded traces (each trace = the step
// signatures of one Record Flow pass, in order). Pure.
//   heuristics miner   dependency a => b = (|a>b| - |b>a|) / (|a>b| + |b>a| + 1),
//                      self-loops |a>a| / (|a>a| + 1); kept at >= 0.5
//   k-tails (k = 2)    positions whose next-k futures are equal merge into one
//                      state: a compact automaton of the flow
//   invariants         (Synoptic) "a is always followed by b", "a is never
//                      followed by b", "b is always preceded by a", with the
//                      number of traces that support them - INFERRED, never
//                      CONFIRMED (a few recordings are not proof)

const MAX_ACTS = 60;

function heuristics(traces) {
  const f = new Map();
  const key = (a, b) => a + "\u0000" + b;
  for (const t of traces) for (let i = 1; i < t.length; i++) f.set(key(t[i - 1], t[i]), (f.get(key(t[i - 1], t[i])) || 0) + 1);
  const out = [];
  for (const [k, ab] of f) {
    const [a, b] = k.split("\u0000");
    const ba = f.get(key(b, a)) || 0;
    const dep = a === b ? ab / (ab + 1) : (ab - ba) / (ab + ba + 1);
    if (dep >= 0.5) out.push({ from: a, to: b, count: ab, dependency: Math.round(dep * 1000) / 1000 });
  }
  return out.sort((x, y) => y.dependency - x.dependency || y.count - x.count);
}

function ktails(traces, k) {
  const K = k || 2;
  const tail = (t, i) => t.slice(i + 1, i + 1 + K).join("\u0001") + (i + 1 + K >= t.length ? "\u0001$" : "");
  const stateOf = new Map(); // tail string -> state id
  const sid = (t, i) => { const s = tail(t, i); if (!stateOf.has(s)) stateOf.set(s, "q" + stateOf.size); return stateOf.get(s); };
  const trans = new Map();
  const label = new Map();
  for (const t of traces) {
    let prev = "q_start";
    for (let i = 0; i < t.length; i++) {
      const s = sid(t, i);
      if (!label.has(s)) label.set(s, t[i]);
      const k2 = prev + "\u0000" + s + "\u0000" + t[i];
      trans.set(k2, (trans.get(k2) || 0) + 1);
      prev = s;
    }
    const kEnd = prev + "\u0000q_end\u0000(end)";
    trans.set(kEnd, (trans.get(kEnd) || 0) + 1);
  }
  const transitions = Array.from(trans.entries()).map(([k2, n]) => { const [from, to, on] = k2.split("\u0000"); return { from, to, on, count: n }; });
  return { states: stateOf.size, labels: Object.fromEntries(label), transitions };
}

function invariants(traces) {
  const acts = Array.from(new Set(traces.flat())).slice(0, MAX_ACTS);
  const out = [];
  for (const a of acts) for (const b of acts) {
    if (a === b) continue;
    let withA = 0, afby = 0, nfby = 0, withB = 0, apby = 0;
    for (const t of traces) {
      const ia = t.map((x, i) => (x === a ? i : -1)).filter((i) => i >= 0);
      const ib = t.map((x, i) => (x === b ? i : -1)).filter((i) => i >= 0);
      if (ia.length) {
        withA++;
        if (ia.every((i) => ib.some((j) => j > i))) afby++;
        if (!ia.some((i) => ib.some((j) => j > i))) nfby++;
      }
      if (ib.length) { withB++; if (ib.every((j) => ia.some((i) => i < j))) apby++; }
    }
    if (withA >= 1 && afby === withA && withB) out.push({ kind: "always-followed-by", a, b, support: withA });
    if (withA >= 1 && nfby === withA && withB) out.push({ kind: "never-followed-by", a, b, support: withA });
    if (withB >= 1 && apby === withB && withA) out.push({ kind: "always-preceded-by", a, b, support: withB });
  }
  // Keep the informative ones: most support first; "never" only between
  // activities that both occur in the same trace somewhere.
  const together = (a, b) => traces.some((t) => t.includes(a) && t.includes(b));
  return out.filter((x) => x.kind !== "never-followed-by" || together(x.a, x.b)).sort((x, y) => y.support - x.support || x.kind.localeCompare(y.kind)).slice(0, 40).map((x) => Object.assign(x, { status: "INFERRED" }));
}

function mermaidOf(kt) {
  const esc = (s) => String(s).replace(/["\\]/g, "'").replace(/[{}]/g, (c) => (c === "{" ? "(" : ")")).slice(0, 60);
  const L = ["stateDiagram-v2"];
  for (const [q, lab] of Object.entries(kt.labels)) L.push("  state \"" + esc(lab) + "\" as " + q);
  for (const t of kt.transitions) L.push("  " + (t.from === "q_start" ? "[*]" : t.from) + " --> " + (t.to === "q_end" ? "[*]" : t.to) + (t.to === "q_end" ? "" : " : x" + t.count));
  return L.join("\n");
}

function mine(traces) {
  const T = (traces || []).filter((t) => t.length).map((t) => t.slice(0, 300));
  if (!T.length) return null;
  const kt = ktails(T, 2);
  return { traces: T.length, activities: new Set(T.flat()).size, dependencies: heuristics(T).slice(0, 100), automaton: { states: kt.states, transitions: kt.transitions.length, mermaid: mermaidOf(kt) }, invariants: invariants(T) };
}

module.exports = { mine, heuristics, ktails, invariants };
