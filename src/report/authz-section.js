"use strict";

// Authorization matrix and gate types (v3 M8), rendered inside section 7.

const { GATE_NAMES } = require("../analyzers/authz");

function renderAuthzSection(push, a) {
  if (!a || !a.rows || !a.rows.length) return;
  push("");
  push("  AUTHORIZATION MATRIX (first-party operations x states; never replayed - each cell is what the page itself got)");
  push("  States: " + a.states.join(", ") + ". Comparable core: " + a.coverage.comparable + " of " + a.coverage.operations + " operations (" + a.coverage.percent + "%) were seen in two or more states; other cells print n/r = NOT DETERMINED.");
  const g = Object.entries(a.gates || {}).sort((x, y) => x[0].localeCompare(y[0]));
  if (g.length) push("  Gate types: " + g.map(([k, v]) => k + " " + GATE_NAMES[k] + " (" + v + ")").join(", ") + ".");
  const w = Math.min(48, Math.max(12, ...a.rows.map((r) => (r.method + " " + r.template).length)));
  push("    " + "operation".padEnd(w) + "  " + a.states.map((s) => s.slice(0, 14).padEnd(14)).join(" ") + " gate");
  for (const r of a.rows.slice(0, 40)) {
    push("    " + (r.method + " " + r.template).slice(0, w).padEnd(w) + "  " + a.states.map((s) => String(r.cells[s]).padEnd(14)).join(" ") + " " + (r.gate ? r.gate + " [" + r.label + "]" : "UNKNOWN"));
    const notes = [r.why, r.keyedBy ? "access likely keyed by " + r.keyedBy + " (INFERRED, not replayed)" : null, r.fields ? "fields: " + r.fields.join(", ") : null].filter(Boolean);
    if (notes.length && r.gate) push("      " + notes.join("; "));
  }
  if (a.rows.length > 40) push("    ... and " + (a.rows.length - 40) + " more (bundle.json facts.authz).");
}

module.exports = { renderAuthzSection };
