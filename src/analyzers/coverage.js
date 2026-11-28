"use strict";

// Coverage honesty: every capture step that did not complete, every collector
// that failed, every journal that was truncated and every leak-guard hit
// becomes an explicit finding. Analyzers and report sections must never turn
// "not captured" into "none found".

const { makeFinding } = require("../model/finding");

const ANALYZER = "coverage@1";
const OK_STATES = new Set(["ok", "not applicable", "skipped"]);

function run(view) {
  const b = view.bundle;
  const findings = [];
  for (const p of b.passes) {
    const steps = (p.coverage && p.coverage.steps) || {};
    for (const [name, st] of Object.entries(steps)) {
      if (!st || OK_STATES.has(st.status)) continue;
      findings.push(makeFinding({
        analyzer: ANALYZER, rule: "coverage.step." + name, category: "coverage",
        severity: /^(debugger|network|navigation|domscan)$/.test(name) ? "medium" : "low",
        confidence: "unknown", passes: [p.label],
        title: "Capture step '" + name + "' in pass \"" + p.label + "\" was " + st.status + " - evidence depending on it is NOT DETERMINED.",
        evidence: [{ t: "step", pass: p.label, id: name }],
        fingerprint: "step|" + p.label + "|" + name + "|" + String(st.status).split(":")[0],
      }));
    }
    for (const [name, c] of Object.entries(p.collectors || {})) {
      if (c.status === "ok") continue;
      findings.push(makeFinding({
        analyzer: ANALYZER, rule: "coverage.collector", category: "coverage", severity: "medium", confidence: "unknown", passes: [p.label],
        title: "Collector '" + name + "' in pass \"" + p.label + "\" finished as " + c.status + (c.error ? " (" + c.error + ")" : "") + ".",
        fingerprint: "collector|" + p.label + "|" + name,
      }));
    }
    if (p.journal && (p.journal.truncated || p.journal.dropped)) {
      findings.push(makeFinding({
        analyzer: ANALYZER, rule: "coverage.journal-truncated", category: "coverage", severity: "medium", confidence: "unknown", passes: [p.label],
        title: "Event journal of pass \"" + p.label + "\" hit its size cap; " + (p.journal.dropped || 0) + " later event(s) were not recorded.",
        fingerprint: "journal|" + p.label,
      }));
    }
  }
  if (b.guard && b.guard.hits > 0) {
    findings.push(makeFinding({
      analyzer: ANALYZER, rule: "coverage.leak-guard", category: "coverage", severity: "high", confidence: "confirmed",
      title: "Leak guard masked " + b.guard.hits + " secret-shaped value(s) at write time (" + Object.keys(b.guard.byPattern || {}).join(", ") + ") - an upstream redaction gap; outputs remain masked.",
      evidence: [{ t: "step", id: "guard" }],
      fingerprint: "guard",
    }));
  }
  return { findings, facts: {} };
}

module.exports = { run, ANALYZER };
