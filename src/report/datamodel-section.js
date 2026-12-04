"use strict";

// Report section: the decoded data model and ID forensics (v3 M6). Value-free:
// entity, field and type names, ID kinds, cardinalities, confidence labels,
// month buckets that passed the publication policy, counts.

function renderDatamodelSection(push, dm) {
  push("");
  push("  DECODED DATA MODEL & ID FORENSICS (entities, relations, ID formats, DB/ORM fingerprints):");
  if (!dm) { push("  NOT DETERMINED: the data-model decoder did not run."); return; }
  const ents = dm.entities || [], rels = dm.relations || [];
  const st = dm.stats || {};
  push("  Entities: " + ents.length + ", relations: " + rels.length + " (from " + (st.bodies || 0) + " JSON response body/ies). Exports: erd.mmd (Mermaid erDiagram), schema.dbml (DBML). A reconstruction from observed traffic, not the real schema; a relation that was not observed is NOT DETERMINED, not absent.");
  if (!ents.length) { push("  No records with an identity field (id, _id, uuid, ...) were observed in API responses."); }
  for (const e of ents.slice(0, 30)) {
    const ev = (e.nameEvidence || [])[0];
    push("    [" + (e.label || "?") + "] " + e.name + "  pk " + (e.pk.field || "?") + ": " + (e.pk.kindText || e.pk.kind || "?") + "  fields " + (e.fields || []).length + "  endpoints " + (e.endpoints || []).length + (e.ownAccount ? "  (session user's own account entity)" : "") + (e.external ? "  external system: " + e.external.join(", ") : ""));
    push("          named by " + (ev ? ev.source : "?") + "; fields: " + (e.fields || []).slice(0, 12).map((f) => f.name + (f.idKind && f.idKind !== "unknown" ? "(" + f.idKind + ")" : "")).join(", ") + ((e.fields || []).length > 12 ? ", ..." : ""));
    if (e.created) push("          created: " + (e.created.published ? Object.entries(e.created.buckets).map(([k, n]) => k + "=" + n).join(" ") + " (" + e.created.count + " IDs; " + e.created.note + ")" : "NOT PUBLISHED - " + e.created.reason));
    if (e.volume) push("          volume (opt-in): " + (e.volume.estimate != null ? "~" + e.volume.estimate + " rows (95% CI " + e.volume.ci95.join("-") + ", k=" + e.volume.k + ", step " + e.volume.step + ", KS p=" + e.volume.ksP + ") " + e.volume.verdict : e.volume.verdict + ": " + e.volume.reason + (e.volume.atLeast ? " (" + e.volume.fallback + ": >= " + e.volume.atLeast + ")" : "")));
  }
  if (ents.length > 30) push("    ... and " + (ents.length - 30) + " more (bundle.json facts.datamodel).");
  if (rels.length) {
    push("  Relations (from -> to, cardinality, label, evidence):");
    for (const r of rels.slice(0, 40)) push("    [" + (r.label || "?") + "] " + r.from + (r.via ? "." + r.via : r.nestedAs ? " (nested in " + r.nestedAs + ")" : "") + " -> " + r.to + "  " + r.cardinality + (r.unresolved ? " (" + r.unresolved + ")" : "") + "  " + (r.why || []).join("; ").slice(0, 160));
    if (rels.length > 40) push("    ... and " + (rels.length - 40) + " more.");
  }
  const idf = (dm.idFields || []).filter((f) => f.kind && f.kind !== "unknown");
  if (idf.length) {
    push("  ID forensics (formats decoded in memory; raw IDs, exact times and generator nodes are never kept):");
    for (const f of idf.slice(0, 30)) push("    " + f.entity + "." + f.field + ": " + f.kindText + (f.embeddedTypes ? "; types " + f.embeddedTypes.join(",") : "") + (f.vendors ? "; system of record " + f.vendors.join(",") : "") + "; distinct " + f.distinct + (f.generatorNodes ? "; generator nodes " + f.generatorNodes : "") + (f.ambiguousLayouts ? "; layout ambiguous: " + f.ambiguousLayouts.join(" | ") : "") + (f.solver ? "; solver: shift " + f.solver.shift + ", unit " + f.solver.unit + " ms, epoch " + (f.solver.layout === "custom" ? "custom (" + f.solver.epochMonth + ")" : f.solver.layout) + ", MAD " + f.solver.madMs + " ms over " + f.solver.n + " pairs" : ""));
  }
  const unknownIds = (dm.idFields || []).filter((f) => f.kind === "unknown" || f.kind === "mixed").length;
  if (unknownIds) push("  " + unknownIds + " identifier field(s) matched no catalog format: UNKNOWN (opaque or random; nothing is decoded from them).");
  const techs = dm.technologies || [];
  if (techs.length) {
    push("  Database / ORM / framework fingerprints from serialization:");
    for (const t of techs.slice(0, 15)) push("    [" + (t.label || "?") + "] " + t.name + " (" + t.layer + ") - " + t.signals.map((s) => s.class + ": " + s.detail).join("; ").slice(0, 220));
  }
  for (const n of dm.notes || []) push("  " + n);
}

module.exports = { renderDatamodelSection };
