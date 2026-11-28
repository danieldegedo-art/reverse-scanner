"use strict";

// bundle.json schema ("rs.bundle/1"). validateBundle() is used by tests and by
// the replay tool; it checks structure, not content.

const { CONFIDENCES, SEVERITIES } = require("./finding");

const BUNDLE_SCHEMA = "rs.bundle/1";

function validateBundle(b) {
  const errs = [];
  const need = (cond, msg) => { if (!cond) errs.push(msg); };
  need(b && b.schema === BUNDLE_SCHEMA, "schema must be " + BUNDLE_SCHEMA);
  if (!b) return errs;
  need(b.tool && b.tool.name && b.tool.version, "tool.name/version");
  need(b.scan && b.scan.id && b.scan.target && b.scan.startedAt, "scan.id/target/startedAt");
  need(Array.isArray(b.passes) && b.passes.length >= 1, "passes[]");
  for (const p of b.passes || []) {
    need(p.label && p.evidence && p.coverage, "pass " + (p && p.label) + " label/evidence/coverage");
    need(p.journal && typeof p.journal.events === "number", "pass " + (p && p.label) + " journal summary");
  }
  need(Array.isArray(b.findings), "findings[]");
  for (const f of b.findings || []) {
    need(f.id && f.rule && SEVERITIES.includes(f.severity) && CONFIDENCES.includes(f.confidence), "finding " + (f && f.id) + " fields");
    need(f.confidence === "unknown" || (f.evidence && f.evidence.length) || (f.tags || []).includes("no-evidence-ref"), "finding " + (f && f.id) + " evidence");
  }
  need(b.runs && Array.isArray(b.runs.analyzers), "runs.analyzers[]");
  need(b.guard && typeof b.guard.hits === "number", "guard.hits");
  return errs;
}

module.exports = { BUNDLE_SCHEMA, validateBundle };
