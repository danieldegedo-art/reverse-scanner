"use strict";

// Evidence -> bundle -> report. Shared by the live runner and the offline
// replay tool, so a replayed journal yields the same bundle and report.

const { assembleBundle, sessionApplied } = require("./evidence");
const { runAnalyzers } = require("../analyzers");
const { buildReport, buildReportModel } = require("../report/txt");

function finishBundle(scanReduced, passEvidences, extra) {
  const bundle = assembleBundle(scanReduced, passEvidences, extra);
  bundle.scan.sessionApplied = sessionApplied(bundle);
  // Every pass carries its role (explicit since v3; inferred for old journals).
  const { passRole } = require("./evidence");
  for (const p of bundle.passes) if (!p.evidence.role) p.evidence.role = passRole(p, bundle);
  const r = runAnalyzers(bundle);
  bundle.findings = r.findings;
  // The knowledge graph lives at bundle.graph (not duplicated in facts).
  bundle.facts = Object.assign({}, r.facts);
  bundle.graph = bundle.facts.bkg || null;
  delete bundle.facts.bkg;
  bundle.runs.analyzers = r.runs;
  return bundle;
}

// The report is a template over the bundle and its facts (no adapter).
function renderReport(bundle, opts) { return buildReport(bundle, { diff: (opts && opts.diff) || null }); }
function reportModel(bundle, opts) { return buildReportModel(bundle, { diff: (opts && opts.diff) || null }); }

module.exports = { finishBundle, renderReport, reportModel };
