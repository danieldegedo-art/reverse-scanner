"use strict";

// Multi-session flow alignment (v3 M10), rendered after the recorded steps.

function renderFlowsSection(push, f) {
  if (!f || !f.passes || f.passes.length < 2) return;
  push("  Flow alignment across " + f.passes.length + " recordings (" + f.passes.map((p) => p.label + ": " + p.steps + " step(s)").join(", ") + "; reference " + f.reference + "):");
  for (const [i, r] of f.rows.entries()) {
    push("    " + (i + 1) + ". " + r.signature + "   reached by " + (r.reachedBy.join(", ") || "none") + (r.reachedBy.length < f.passes.length ? "  (not reached by " + f.passes.map((p) => p.label).filter((l) => !r.reachedBy.includes(l)).join(", ") + ")" : ""));
    for (const d of r.differences.slice(0, 6)) push("         " + d.op + ": " + Object.entries(d.outcomes).map(([k, v]) => k + "=" + v).join(", "));
  }
  for (const [label, sigs] of Object.entries(f.extra || {})) push("    Steps only in " + label + ": " + sigs.slice(0, 10).join(", "));
  push("  " + f.differences + " step-level API difference(s) between the states. Flow diagram (Mermaid stateDiagram-v2) in bundle.json facts.flows.mermaid.");
}

module.exports = { renderFlowsSection };
