"use strict";

// Multi-session flow alignment (v3 M10), rendered after the recorded steps.

function renderMined(push, m) {
  if (!m) return;
  push("  Flow model (mined from " + m.traces + " recording(s), " + m.activities + " distinct step(s); k-tails automaton " + m.automaton.states + " state(s), " + m.automaton.transitions + " transition(s); Mermaid in facts.flows.mined):");
  for (const d of m.dependencies.slice(0, 12)) push("    " + d.from + "  =>  " + d.to + "  (dependency " + d.dependency + ", x" + d.count + ")");
  const inv = m.invariants.filter((x) => x.support >= 2 || m.traces === 1).slice(0, 10);
  for (const x of inv) push("    [INFERRED] " + x.a + " " + x.kind.replace(/-/g, " ") + " " + x.b + "  (" + x.support + " recording(s))");
}

function renderFlowsSection(push, f) {
  if (f && f.passes && f.passes.length === 1) { renderMined(push, f.mined); return; }
  if (!f || !f.passes || f.passes.length < 2) return;
  push("  Flow alignment across " + f.passes.length + " recordings (" + f.passes.map((p) => p.label + ": " + p.steps + " step(s)").join(", ") + "; reference " + f.reference + "):");
  for (const [i, r] of f.rows.entries()) {
    push("    " + (i + 1) + ". " + r.signature + "   reached by " + (r.reachedBy.join(", ") || "none") + (r.reachedBy.length < f.passes.length ? "  (not reached by " + f.passes.map((p) => p.label).filter((l) => !r.reachedBy.includes(l)).join(", ") + ")" : ""));
    for (const d of r.differences.slice(0, 6)) push("         " + d.op + ": " + Object.entries(d.outcomes).map(([k, v]) => k + "=" + v).join(", "));
  }
  for (const [label, sigs] of Object.entries(f.extra || {})) push("    Steps only in " + label + ": " + sigs.slice(0, 10).join(", "));
  push("  " + f.differences + " step-level API difference(s) between the states. Flow diagram (Mermaid stateDiagram-v2) in bundle.json facts.flows.mermaid.");
  renderMined(push, f.mined);
}

module.exports = { renderFlowsSection };
