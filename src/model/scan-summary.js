"use strict";

// summary.json (v3 M2.9): what the history view needs about one scan, ~2 KB,
// written next to bundle.json so listing history never parses full bundles
// (it used to parse up to 50 bundles on the main thread per refresh).

function scanSummary(bundle, diff) {
  const b = bundle || {};
  const sev = {};
  for (const f of b.findings || []) if (f.confidence !== "unknown") sev[f.severity] = (sev[f.severity] || 0) + 1;
  const P = b.facts && b.facts.posture;
  const g = b.graph && b.graph.stats;
  return {
    schema: "rs.summary/1",
    bundleSchema: b.schema || null,
    id: b.scan && b.scan.id, target: b.scan && b.scan.target, startedAt: b.scan && b.scan.startedAt, finishedAt: b.scan && b.scan.finishedAt,
    profile: b.scan && b.scan.profile, mode: b.scan && b.scan.mode, cancelled: !!(b.scan && b.scan.cancelled),
    passes: (b.passes || []).map((p) => p.label),
    severities: sev, unknown: (b.findings || []).filter((f) => f.confidence === "unknown").length,
    grade: P && P.grade ? P.grade.grade : null, risk: P && P.risk ? P.risk.rating : null,
    release: require("./radar").releaseFingerprint(b),
    graph: g ? { nodes: g.nodes, edges: g.edges, byType: g.byType, byLabel: g.byLabel } : null,
    tool: b.tool ? { version: b.tool.version, electron: b.tool.electron || null, chromium: b.tool.chromium || null } : null,
    diff: diff ? { newFindings: diff.findings.new.length, resolved: diff.findings.resolved.length, scriptsChanged: diff.scripts.added.length + diff.scripts.changed.length, pci1161: (diff.pci1161 || []).length, graphAdded: diff.graph && diff.graph.nodes ? diff.graph.nodes.added.length : null, graphRemoved: diff.graph && diff.graph.nodes ? diff.graph.nodes.removed.length : null, radar: diff.radar ? diff.radar.counts : null } : null,
  };
}

module.exports = { scanSummary };
