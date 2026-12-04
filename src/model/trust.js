"use strict";

// "How much to trust this decode" (v3 M11): per claim family, how many
// claims of this scan carry which label, and the family's measured bench
// precision (Wilson-95% lower bound) from the vendored calibration file.

function wilsonLower(s, n) {
  if (!n) return 0;
  const z = 1.96, p = s / n, den = 1 + z * z / n;
  return (p + z * z / (2 * n) - z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / den;
}

// Graph node / edge types and attributes -> claim families.
const FAMILY_OF_TYPE = { Endpoint: "observation", Host: "observation", Schema: "observation", Channel: "observation", Cookie: "observation", State: "observation", Library: "observation", Entity: "entity", Relation: "relation", Service: "service", Technology: "technology", Vendor: "technology", Region: "service" };

function trustTable(graph, calibration) {
  const cal = (calibration && calibration.families) || {};
  const rows = new Map();
  const bump = (fam, label) => { const r = rows.get(fam) || { family: fam, CONFIRMED: 0, INFERRED: 0, CONTRADICTED: 0, UNKNOWN: 0 }; r[label || "UNKNOWN"] = (r[label || "UNKNOWN"] || 0) + 1; rows.set(fam, r); };
  for (const n of (graph && graph.nodes) || []) {
    bump(FAMILY_OF_TYPE[n.type] || n.type.toLowerCase(), n.label);
    // Attribute claims of a benchmarked family (auth-enforcement, api-style...).
    for (const a of Object.values(n.attrLabels || {})) if (a && a.family) bump(a.family, a.label);
  }
  for (const e of (graph && graph.edges) || []) bump(/^(allows|denies)$/.test(e.type) ? "access" : "observation", e.label);
  const out = [];
  for (const r of rows.values()) {
    const c = cal[r.family];
    const n = c ? (c.tp || 0) + (c.fp || 0) : null;
    out.push(Object.assign(r, c ? { bench: { tp: c.tp, fp: c.fp, n, wilsonLB: n ? Math.round(wilsonLower(c.tp, n) * 1000) / 1000 : null, allowConfirmed: !!c.allowConfirmed, note: c.note || null, calibration: c.calibration || null } } : { bench: null }));
  }
  return out.sort((a, b) => a.family.localeCompare(b.family));
}

module.exports = { trustTable, wilsonLower, FAMILY_OF_TYPE };
