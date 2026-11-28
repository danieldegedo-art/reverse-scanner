"use strict";

// Secret findings: every masked hit recorded at ingest (bodies, inline
// scripts, storage values, request URLs/bodies, source maps), deduplicated by
// pattern + keyed fingerprint across passes and locations.

const patterns = require("./secrets/patterns");
const { makeFinding } = require("../model/finding");

const ANALYZER = "secrets.patterns@2";

function collectHits(bundle) {
  const hits = [];
  for (const p of bundle.passes) for (const h of p.evidence.secretHits || []) hits.push(Object.assign({ pass: p.label }, h));
  for (const h of (bundle.sourceMaps && bundle.sourceMaps.hits) || []) hits.push(Object.assign({ pass: (bundle.passes[0] || {}).label }, h));
  return hits;
}

function run(view) {
  const merged = patterns.sortFindings(patterns.dedupe(collectHits(view.bundle)));
  const findings = merged.map((f) => makeFinding({
    analyzer: ANALYZER,
    rule: "secret." + f.patternId,
    category: "secrets",
    severity: f.severity,
    confidence: f.confidence === "confirmed" ? "confirmed" : f.confidence === "suspected" ? "unverified" : "confirmed",
    title: f.label + " in " + f.source,
    detail: f.note || null,
    passes: f.passes || (f.pass ? [f.pass] : []),
    evidence: [{ t: f.scanLevel ? "map" : "evt", pass: f.pass, id: f.evt != null ? f.evt : f.fp }],
    data: { masked: f.masked, keyName: f.keyName || null, locations: f.locations || [f.source], occurrences: f.occurrences || 1, context: f.context || null },
    tags: f.publicByDesign || f.confidence === "informational" ? ["publicByDesign"] : [],
    refs: ["CWE-798"],
    fingerprint: f.patternId + "|" + f.fp,
  }));
  return { findings, facts: { secrets: merged } };
}

module.exports = { run, collectHits, ANALYZER };
