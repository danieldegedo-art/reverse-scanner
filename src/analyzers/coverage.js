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
      // A page that never goes quiet (continuous background requests, open
      // live connections) is not a failed capture: it was watched for the
      // full settle time and analysed as it stood.
      if (/^settle(#\d+)?$/.test(name) && st.status === "timeout") {
        const d = st.detail || st;
        findings.push(makeFinding({
          analyzer: ANALYZER, rule: "coverage.busy-page", category: "coverage", severity: "info", confidence: "confirmed", passes: [p.label],
          title: "Pass \"" + p.label + "\" (" + name + "): the page kept loading in the background" + (d.pendingAtEnd != null ? " (" + d.pendingAtEnd + " request(s) still open" + (d.longLived ? ", " + d.longLived + " long-lived" : "") + ")" : "") + "; it was watched for the full " + Math.round((d.waitedMs || 0) / 1000) + " s and analysed as it stood (not a failure).",
          evidence: [{ t: "step", pass: p.label, id: name }],
          fingerprint: "busy|" + p.label + "|" + name,
        }));
        continue;
      }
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
  // Caps that dropped data, passes that ended early, backstop overflow.
  for (const p of b.passes) {
    const e = p.evidence || {};
    if (e.passError) findings.push(makeFinding({
      analyzer: ANALYZER, rule: "coverage.pass-partial", category: "coverage", severity: "medium", confidence: "unknown", passes: [p.label],
      title: "Pass \"" + p.label + "\" ended early (" + String(e.passError).slice(0, 160) + "): everything after that point is NOT DETERMINED.",
      fingerprint: "pass-partial|" + p.label,
    }));
    const caps = (e.capLedger || []).filter((c) => c && c.dropped > 0);
    if (caps.length) findings.push(makeFinding({
      analyzer: ANALYZER, rule: "coverage.caps", category: "coverage", severity: "info", confidence: "unknown", passes: [p.label],
      title: "Limits that dropped data in pass \"" + p.label + "\": " + caps.slice(0, 8).map((c) => c.name + " (" + c.dropped + " dropped" + (c.limit != null ? ", limit " + c.limit : "") + ")").join("; ") + (caps.length > 8 ? "; +" + (caps.length - 8) + " more" : "") + " - what was dropped is NOT DETERMINED.",
      fingerprint: "caps|" + p.label + "|" + caps.map((c) => c.name).sort().join(","),
    }));
    if (e.backstop && e.backstop.webRequestDropped) findings.push(makeFinding({
      analyzer: ANALYZER, rule: "coverage.backstop-cap", category: "coverage", severity: "low", confidence: "unknown", passes: [p.label],
      title: "Network-layer backstop of pass \"" + p.label + "\" stopped recording after " + e.backstop.webRequestCap + " requests (" + e.backstop.webRequestDropped + " more not reconciled): the CDP coverage figure covers the first " + e.backstop.webRequestCap + " only.",
      fingerprint: "backstop-cap|" + p.label,
    }));
  }
  let vi = null; try { vi = require("../shared/vendor-data").integrity(); } catch (e) { vi = null; }
  if (vi && !vi.ok) findings.push(makeFinding({
    analyzer: ANALYZER, rule: "coverage.vendor-integrity", category: "coverage", severity: "high", confidence: "confirmed",
    title: "Vendored data failed its integrity check and was NOT used: " + vi.failures.map((f) => f.file + " (" + f.reason + ")").join("; ") + " - results depending on it are NOT DETERMINED.",
    evidence: [{ t: "step", id: "vendor" }], fingerprint: "vendor-integrity",
  }));
  for (const d of b.diagnostics || []) if (/after their journal was closed|Journal of pass .* failed/.test(String(d))) findings.push(makeFinding({
    analyzer: ANALYZER, rule: "coverage.journal-loss", category: "coverage", severity: "medium", confidence: "unknown",
    title: String(d).slice(0, 240), evidence: [{ t: "step", id: "journal" }], fingerprint: "journal-loss|" + String(d).replace(/\d+/g, "#").slice(0, 80),
  }));
  if (b.guard && b.guard.piiHits > 0) {
    findings.push(makeFinding({
      analyzer: ANALYZER, rule: "coverage.pii-guard", category: "coverage", severity: "high", confidence: "confirmed",
      title: "PII guard masked " + b.guard.piiHits + " personal value(s) at write time (" + Object.entries(b.guard.piiByKind || {}).map(([k, v]) => k + "=" + v).join(", ") + ") - an upstream redaction gap; outputs remain masked.",
      evidence: [{ t: "step", id: "guard" }], fingerprint: "pii-guard",
    }));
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
