"use strict";

// bundle.json schema. "rs.bundle/2" (v3) adds explicit pass roles, the
// capability probe, the backend knowledge graph (bundle.graph, rs.bkg/1) and
// the "contradicted" confidence. Older "rs.bundle/1" bundles (baselines,
// history) are upgraded in memory by migrate1to2(). validateBundle() checks
// structure, not content.

const { CONFIDENCES, SEVERITIES } = require("./finding");

const BUNDLE_SCHEMA = "rs.bundle/2";
const SUPPORTED = ["rs.bundle/1", "rs.bundle/2"];

function validateBundle(b) {
  const errs = [];
  const need = (cond, msg) => { if (!cond) errs.push(msg); };
  need(b && SUPPORTED.includes(b.schema), "schema must be one of " + SUPPORTED.join(", "));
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
  if (b.schema === "rs.bundle/2") {
    need(b.graph === null || (b.graph && b.graph.schema === "rs.bkg/1" && Array.isArray(b.graph.nodes) && Array.isArray(b.graph.edges)), "graph (rs.bkg/1 or null)");
    for (const p of b.passes || []) need(p.evidence && p.evidence.role && p.evidence.role.state, "pass " + (p && p.label) + " role");
  }
  return errs;
}

// Upgrade an rs.bundle/1 object in memory (never rewrites the file):
// pass roles from the label convention, no graph, provenance recorded.
function migrate1to2(b) {
  if (!b || b.schema !== "rs.bundle/1") return b;
  const { passRole } = require("./evidence");
  const out = Object.assign({}, b, { schema: "rs.bundle/2", migratedFrom: "rs.bundle/1", graph: null });
  out.passes = (b.passes || []).map((p) => Object.assign({}, p, { evidence: Object.assign({}, p.evidence, { role: (p.evidence && p.evidence.role) || passRole(p, b) }) }));
  return out;
}

module.exports = { BUNDLE_SCHEMA, SUPPORTED, validateBundle, migrate1to2 };
