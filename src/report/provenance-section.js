"use strict";

// Value provenance (v3 M8), rendered inside section 7.

function renderProvenanceSection(push, v) {
  if (!v) return;
  push("");
  push("  VALUE FLOWS (which response produced the value a later request sent; joined on per-run keyed fingerprints, never values):");
  if (!v.edges.length) { push("    No value flow traced: " + v.stats.consumers + " consumed and " + v.stats.producers + " produced value(s) did not join" + (v.stats.droppedLowEntropy ? " (" + v.stats.droppedLowEntropy + " low-entropy coincidence(s) dropped)" : "") + "."); return; }
  for (const e of v.edges.slice(0, 25)) push("    [" + e.label + "] " + e.from.op + "  " + e.from.at + "  ->  " + e.to.op + "  " + e.to.at + "  x" + e.count);
  if (v.edges.length > 25) push("    ... and " + (v.edges.length - 25) + " more (bundle.json facts.provenance).");
  for (const p of v.patterns.slice(0, 10)) push("    Pattern " + p.kind + " [" + p.label + "]: " + p.detail);
  for (const m of v.sessionMints.slice(0, 5)) push("    Session cookie " + m.cookie + " is set by " + m.setBy.join(", "));
  push("    CONFIRMED = the value carried >= 64 bits (a coincidence is implausible); INFERRED = lower entropy but the names agree; " + v.stats.droppedLowEntropy + " coincidence(s) dropped. Mermaid flowchart in facts.provenance.mermaid; OpenAPI links in openapi.json.");
}

module.exports = { renderProvenanceSection };
