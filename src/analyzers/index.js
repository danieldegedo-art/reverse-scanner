"use strict";

// Analyzer registry and runner. Analyzers are PURE: run(view, facts) ->
// { findings, facts }. They never touch Electron, the filesystem or the
// network. A failing analyzer never takes the scan down: it is recorded in
// runs.analyzers and surfaces as an `unknown` coverage finding.
//
// view = { bundle, data } where `data` is the report data shape
// (src/model/evidence.js toLegacyData) built from the bundle.

const { makeFinding, sortFindings } = require("../model/finding");
const { toLegacyData } = require("../model/evidence");
const secrets = require("./secrets");
const auth = require("./auth-context");
const summary = require("./summary");
const coverage = require("./coverage");
const sessionVerdict = require("./session-verdict");
const paywall = require("./paywall");
const staticJs = require("./static");
const posture = require("./posture");

// Static, ordered list. `after` documents dependencies on other analyzers' facts.
const ANALYZERS = [
  { id: "auth-context", version: 1, after: [], run: auth.run },
  { id: "secrets", version: 3, after: [], run: secrets.run },
  { id: "static", version: 1, after: [], run: staticJs.run },
  { id: "summary", version: 1, after: ["auth-context", "secrets"], run: (view) => { const s = summary.buildSummary(view.data); return { findings: s.findings, facts: { summary: { lists: s.lists } } }; } },
  { id: "session-verdict", version: 1, after: [], run: sessionVerdict.run },
  { id: "paywall", version: 1, after: [], run: paywall.run },
  { id: "posture", version: 1, after: ["secrets", "static", "paywall"], run: posture.run },
  { id: "coverage", version: 1, after: [], run: coverage.run },
];

function runAnalyzers(bundle) {
  const facts = {};
  const findings = [];
  const runs = [];
  for (const a of ANALYZERS) {
    const t0 = Date.now();
    try {
      const view = { bundle, facts, findingsSoFar: findings.slice(), data: Object.assign(toLegacyData(bundle, facts), { summary: facts.summary }) };
      const r = a.run(view, facts) || {};
      Object.assign(facts, r.facts || {});
      findings.push(...(r.findings || []));
      runs.push({ id: a.id, version: a.version, status: "ok", durationMs: Date.now() - t0, findings: (r.findings || []).length });
    } catch (e) {
      runs.push({ id: a.id, version: a.version, status: "failed", error: String(e && e.message || e), durationMs: Date.now() - t0 });
      findings.push(makeFinding({
        analyzer: "coverage@1", rule: "coverage.analyzer-failed", category: "coverage", severity: "medium", confidence: "unknown",
        title: "Analyzer '" + a.id + "' FAILED (" + String(e && e.message || e).slice(0, 160) + ") - its findings are NOT DETERMINED.",
        fingerprint: "analyzer-failed|" + a.id,
      }));
    }
  }
  // De-duplicate by id (the summary restates secrets): keep the most specific
  // one - the stronger confidence, then the one with more evidence refs.
  const CONF_RANK = { confirmed: 3, contradicted: 3, inferred: 2, unverified: 1, unknown: 0 };
  const better = (a, b) => (CONF_RANK[a.confidence] || 0) - (CONF_RANK[b.confidence] || 0) || (a.evidence || []).length - (b.evidence || []).length;
  const byId = new Map();
  for (const f of findings) { const prev = byId.get(f.id); if (!prev || better(f, prev) > 0) byId.set(f.id, f); }
  return { findings: sortFindings(Array.from(byId.values())), facts, runs };
}

module.exports = { ANALYZERS, runAnalyzers };
