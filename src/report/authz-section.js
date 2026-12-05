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

// Plan tiers (concept lattice over states x allowed operations).
function renderTiers(push, t) {
  if (!t) return;
  push("");
  push("  ACCESS MODEL / PLAN TIERS (states ordered by the operations they may use; comparable core " + t.comparableCore + " of " + t.operations + "):");
  for (const m of t.models) push("    [" + m.status + "] " + m.model + ": " + m.detail);
  if (!t.models.length) push("    NOT DETERMINED: no tier structure in the comparable core.");
  for (const s of t.steps) if (s.unlocks.length || s.loses.length) push("    " + s.from + " -> " + s.to + ": unlocks " + (s.unlocks.join(", ") || "-") + (s.loses.length ? "; loses " + s.loses.join(", ") : ""));
  if (t.note) push("    " + t.note);
}

// Client validation mirror.
function renderValidation(push, v) {
  if (!v || !v.mirror || !v.mirror.length) return;
  push("");
  push("  CLIENT VALIDATION MIRROR (client rules from code / form markup vs fields the server was seen rejecting with 400 / 422):");
  push("    " + Object.entries(v.counts).map(([k, n]) => n + " " + k).join(", ") + ".");
  for (const m of v.mirror.slice(0, 25)) {
    const r = m.client ? Object.entries(m.client.rules).map(([k, x]) => (x === true ? k : k + "=" + x)).join(" ") : "";
    push("    [" + m.label + "] " + m.field + "  " + m.status + (m.client ? "  client(" + m.client.sources.join("+") + "): " + (r || "-") : "") + (m.server ? "  server: " + m.server.slice(0, 2).join(", ") : ""));
  }
  if (v.mirror.some((m) => m.status === "client only")) push("    'client only' means NOT DETERMINED for the server: the tool never sends invalid input to test it.");
}

module.exports = { renderAuthzSection, renderTiers, renderValidation };
