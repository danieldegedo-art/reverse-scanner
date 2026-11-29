"use strict";

// Evidence -> bundle -> report. Shared by the live runner and the offline
// replay tool, so a replayed journal yields the same bundle and report.

const { assembleBundle, sessionApplied, toLegacyData } = require("./evidence");
const { runAnalyzers } = require("../analyzers");
const { buildReport, buildReportModel } = require("../report/txt");

function finishBundle(scanReduced, passEvidences, extra) {
  const bundle = assembleBundle(scanReduced, passEvidences, extra);
  bundle.scan.sessionApplied = sessionApplied(bundle);
  const r = runAnalyzers(bundle);
  bundle.findings = r.findings;
  bundle.facts = r.facts;
  bundle.runs.analyzers = r.runs;
  return bundle;
}

function reportData(bundle) {
  const data = toLegacyData(bundle, bundle.facts);
  data.summary = bundle.facts && bundle.facts.summary;
  data.findings = bundle.findings || [];
  return data;
}

function renderReport(bundle) { return buildReport(reportData(bundle)); }
function reportModel(bundle) { return buildReportModel(reportData(bundle)); }

module.exports = { finishBundle, renderReport, reportModel, reportData };
