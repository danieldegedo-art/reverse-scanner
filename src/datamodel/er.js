"use strict";

// ER outputs (v3 M6): Mermaid erDiagram and DBML text from facts.datamodel.
// Value-free: entity, field and type names plus confidence labels only. A
// RECONSTRUCTION from observed traffic, never the real schema: absent
// relations are NOT DETERMINED, not absent.

const N = require("./names");

const ident = (s) => String(s || "").replace(/[^A-Za-z0-9_]/g, "_").replace(/^([^A-Za-z_])/, "_$1").slice(0, 64) || "_";
function colType(f) {
  if (!f) return "string";
  if (f.idKind && /^uuid/.test(f.idKind)) return "uuid";
  if (f.type === "integer") return f.format === "int64" ? "bigint" : "int";
  if (f.type === "number") return "float";
  if (f.type === "boolean") return "bool";
  if (f.type === "object" || f.type === "map") return "json";
  if (f.type === "array") return "array";
  if (f.format === "date-time") return "timestamp";
  if (f.format === "date") return "date";
  if (f.format === "decimal-string") return "decimal";
  if (f.format === "uuid") return "uuid";
  if (f.format === "int-string" || f.format === "int-string-long") return "bigint_text";
  return "string";
}

// Mermaid relationship operator for "from -> to" cardinality.
function mermaidOp(r) {
  const line = r.label === "UNKNOWN" ? ".." : "--";
  if (r.cardinality === "N:M") return "}o" + line + "o{";
  if (r.cardinality === "1:1") return "|o" + line + "||";
  return "}o" + line + "||"; // N:1 (or unresolved N:1 / 1:1)
}

function toMermaid(dm, opts) {
  const o = opts || {};
  const lines = ["%% Reconstructed by reverse-scanner from observed traffic (value-free). NOT the real schema.", "%% Labels: CONFIRMED / INFERRED / UNKNOWN (graph fusion). Unobserved relations are NOT DETERMINED.", "erDiagram"];
  if (!dm || !(dm.entities || []).length) { lines.push("  %% NOT DETERMINED: no entities with an identity field were observed."); return lines.join("\n") + "\n"; }
  const max = o.maxFields || 25;
  for (const e of dm.entities) {
    lines.push("  " + ident(e.name) + " {");
    const fields = (e.fields || []).slice(0, max);
    for (const f of fields) {
      const keys = [];
      if (e.pk && f.name === e.pk.field) keys.push("PK");
      if ((dm.relations || []).some((r) => r.from === e.name && r.via === f.name)) keys.push("FK");
      const note = f.idKind && f.idKind !== "unknown" ? f.idKind : f.format && !/^(word|text|code|mixed)/.test(f.format) ? f.format : null;
      lines.push("    " + colType(f) + " " + ident(f.name) + (keys.length ? " " + keys.join(",") : "") + (note ? ' "' + String(note).replace(/"/g, "'").slice(0, 40) + '"' : ""));
    }
    if ((e.fields || []).length > max) lines.push("    string more_fields \"" + ((e.fields || []).length - max) + " more\"");
    lines.push("  }");
  }
  for (const r of dm.relations || []) {
    const label = (r.via || (r.nestedAs ? "nested " + r.nestedAs : r.kind)) + " " + r.cardinality + (r.unresolved ? "?" : "") + " " + (r.label || "INFERRED");
    lines.push("  " + ident(r.from) + " " + mermaidOp(r) + " " + ident(r.to) + ' : "' + label.replace(/"/g, "'").slice(0, 80) + '"');
  }
  return lines.join("\n") + "\n";
}

function dbmlName(s) { const v = String(s || ""); return /^[A-Za-z_][A-Za-z0-9_]*$/.test(v) ? v : '"' + v.replace(/"/g, "'") + '"'; }
function toDbml(dm) {
  const lines = ["// Reconstructed by reverse-scanner from observed traffic (value-free). NOT the real schema.", "// Every Ref carries its confidence label (graph fusion) and the evidence classes behind it.", ""];
  if (!dm || !(dm.entities || []).length) { lines.push("// NOT DETERMINED: no entities with an identity field were observed."); return lines.join("\n") + "\n"; }
  const tableOf = new Map(dm.entities.map((e) => [e.name, N.snake(e.name) || ident(e.name).toLowerCase()]));
  const inferredCols = new Map();
  for (const r of dm.relations || []) if (!r.via && r.inferredColumn) { const t = tableOf.get(r.from); if (t) { if (!inferredCols.has(r.from)) inferredCols.set(r.from, new Set()); inferredCols.get(r.from).add(r.inferredColumn); } }
  for (const e of dm.entities) {
    lines.push("Table " + dbmlName(tableOf.get(e.name)) + " {");
    for (const f of (e.fields || []).slice(0, 60)) {
      const st = [];
      if (e.pk && f.name === e.pk.field) st.push("pk");
      const note = [f.idKind && f.idKind !== "unknown" ? "id: " + f.idKind : null, f.optional ? "optional (observed)" : null, f.nullable ? "nullable" : null].filter(Boolean).join("; ");
      if (note) st.push("note: '" + note.replace(/'/g, "") + "'");
      lines.push("  " + dbmlName(f.name) + " " + colType(f) + (st.length ? " [" + st.join(", ") + "]" : ""));
    }
    for (const c of inferredCols.get(e.name) || []) lines.push("  " + dbmlName(c) + " " + "string [note: 'inferred from nesting (column never observed)']");
    lines.push("  Note: '" + ("entity " + e.name + " (" + (e.label || "INFERRED") + "); endpoints: " + (e.endpoints || []).length).replace(/'/g, "") + "'");
    lines.push("}", "");
  }
  for (const r of dm.relations || []) {
    const from = tableOf.get(r.from), to = r.unobserved ? null : tableOf.get(r.to);
    const toEntity = dm.entities.find((x) => x.name === r.to);
    lines.push("// " + (r.label || "INFERRED") + " " + r.cardinality + (r.unresolved ? " (" + r.unresolved + ")" : "") + ": " + (r.why || []).join("; ").slice(0, 200));
    if (!from || !to || !toEntity) { lines.push("// " + r.from + "." + (r.via || "?") + " -> " + r.to + " (target never observed; NOT DETERMINED)", ""); continue; }
    const fromCol = r.via || r.inferredColumn || "id";
    const toCol = (toEntity.pk && toEntity.pk.field) || "id";
    const op = r.cardinality === "N:M" ? "<>" : r.cardinality === "1:1" ? "-" : ">";
    lines.push("Ref: " + dbmlName(from) + "." + dbmlName(fromCol) + " " + op + " " + dbmlName(to) + "." + dbmlName(toCol), "");
  }
  return lines.join("\n") + "\n";
}

module.exports = { toMermaid, toDbml, colType, ident };
