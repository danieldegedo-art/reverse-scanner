"use strict";

// Value-publication policy (v3 M2.6). The ONE module that decides whether a
// value may appear in a decoder artifact (OpenAPI, SDL, ERD, AsyncAPI, the
// knowledge graph, reports). The default is: no value.
//
//   exampleFor(field)               synthesized example from type/format only
//   mayPublishEnum(value, ctx)      enum literal rule (code-attested or k-supported)
//   mayPublishIdentifier(name)      schema identifiers (field / type / event names)
//   idTimeBuckets(times, ctx)       ID-decoded creation times -> month buckets
//   publishTemplateSegment(seg,...) literal path segments
//
// Rationale (docs/research/v3/09 C4): k-anonymity applied to vocabulary - no
// literal seen once, for one person, is ever published; observed values are
// never copied into examples.

const PERSONAL_KEY = /(^|[_.-])(name|first_?name|last_?name|full_?name|display_?name|email|e_?mail|phone|mobile|tel|address|street|city|zip|postcode|postal|dob|birth|gender|title|bio|about|comment|message|body|text|description|note|notes|search|query|q|username|user_?name|login|handle|nickname|avatar|ip|location|lat|lng|lon|latitude|longitude|ssn|iban|card|token|secret|password|passwd)$/i;
const SAFE_LITERAL = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$/;

// Synthesized examples (never observed values). RFC 2606 domains, zero UUIDs.
const EXAMPLE_BY_FORMAT = {
  "date-time": "2000-01-01T00:00:00Z", date: "2000-01-01", uuid: "00000000-0000-4000-8000-000000000000",
  ulid: "00000000000000000000000000", objectid: "000000000000000000000000", email: "user@example.com",
  uri: "https://example.com/", "uri-reference": "/path", jwt: "eyJhbGciOiJub25lIn0.e30.", phone: "+10000000000",
  "int-string": "0", "int-string-long": "0000000000000", "decimal-string": "0.00", code3: "XXX", code2: "XX",
  locale: "en-US", color: "#000000", "prefixed-id": "obj_0000000000", hex: "0000000000000000", token: "token",
  html: "<p></p>", code: "value", word: "string", text: "string", empty: "",
};
function exampleFor(field) {
  const f = field || {};
  if (f.type === "integer") return 0;
  if (f.type === "number") return 0;
  if (f.type === "boolean") return true;
  if (f.type === "null") return null;
  if (f.type === "array") return [];
  if (f.type === "object" || f.type === "map") return {};
  return EXAMPLE_BY_FORMAT[f.format] != null ? EXAMPLE_BY_FORMAT[f.format] : "string";
}

function looksPersonalOrSecret(v) {
  const s = String(v);
  if (/@|\s|\+\d/.test(s)) return true;
  if (/^\d{5,}$/.test(s)) return true;
  if (/^[0-9a-f]{16,}$/i.test(s) || /^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(s) && /\d/.test(s)) return true;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(s) || /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(s)) return true;
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return true;
  if (/^eyJ/.test(s)) return true;
  return false;
}
function entropyPerChar(s) {
  const m = new Map(); for (const c of s) m.set(c, (m.get(c) || 0) + 1);
  let h = 0; for (const n of m.values()) { const p = n / s.length; h -= p * Math.log2(p); } return h;
}

// ctx: { field: field name, codeAttested: bool (the literal appears as a
//   string literal in first-party JS), records: distinct records seen with
//   it, contexts: distinct states/sessions/loads, cardinality: distinct values
//   of the field, observations: total observations of the field }
// Returns { ok, reason }.
function mayPublishEnum(value, ctx) {
  const c = ctx || {};
  const v = String(value);
  if (!SAFE_LITERAL.test(v)) return { ok: false, reason: "not a safe literal" };
  if (looksPersonalOrSecret(v)) return { ok: false, reason: "personal / secret / ID shaped" };
  if (v.length >= 12 && entropyPerChar(v) >= 3.0) return { ok: false, reason: "high entropy" };
  if (c.field && PERSONAL_KEY.test(String(c.field))) return { ok: false, reason: "personal field name" };
  if (c.cardinality != null && c.cardinality > 12) return { ok: false, reason: "field cardinality > 12" };
  if (c.cardinality != null && c.observations && c.cardinality / c.observations > 0.5) return { ok: false, reason: "too many distinct values per observation" };
  if (c.codeAttested) return { ok: true, reason: "code-attested literal" };
  if ((c.records || 0) >= 3 && (c.contexts || 0) >= 2) return { ok: true, reason: "k-supported (>= 3 records, >= 2 contexts)" };
  return { ok: false, reason: "insufficient support (needs code attestation or >= 3 records in >= 2 contexts)" };
}

// Schema identifiers (field / type / table / event / operation names) are
// public code facts and are published verbatim unless they look like data.
function mayPublishIdentifier(name) {
  const s = String(name || "");
  if (!/^[A-Za-z_$][\w$.:\-/ ]{0,79}$/.test(s)) return false;
  if (/@/.test(s) || /\d{6,}/.test(s)) return false;
  if (s.length >= 20 && /\d/.test(s) && /[a-z]/i.test(s) && !/[_.-]/.test(s)) return false;
  return true;
}

// ID-decoded creation times are personal data about a record's owner:
// month buckets only, only with >= 5 IDs, never the session user's own.
//   times: [ms], ctx: { ownAccount: bool }
function idTimeBuckets(times, ctx) {
  if ((ctx && ctx.ownAccount)) return { published: false, reason: "the session user's own account ID is never decoded" };
  const ts = (times || []).filter((t) => Number.isFinite(t));
  if (ts.length < 5) return { published: false, reason: "fewer than 5 IDs (" + ts.length + ")" };
  const buckets = {};
  for (const t of ts) { const d = new Date(t); const k = d.getUTCFullYear() + "-" + String(d.getUTCMonth() + 1).padStart(2, "0"); buckets[k] = (buckets[k] || 0) + 1; }
  // Buckets with fewer than 3 IDs are merged into "other" (no singling out).
  const out = {}; let other = 0;
  for (const [k, n] of Object.entries(buckets)) if (n >= 3) out[k] = n; else other += n;
  if (other) out.other = other;
  const sorted = Object.keys(buckets).sort();
  return { published: true, count: ts.length, range: [sorted[0], sorted[sorted.length - 1]], buckets: out };
}

// A literal path segment is published only when code-attested or constant
// across >= 2 distinct parents; otherwise it is a parameter.
function publishTemplateSegment(seg, ctx) {
  const c = ctx || {};
  if (c.codeAttested) return true;
  if ((c.parents || 0) >= 2 && SAFE_LITERAL.test(String(seg)) && !looksPersonalOrSecret(seg)) return true;
  return false;
}

module.exports = { exampleFor, mayPublishEnum, mayPublishIdentifier, idTimeBuckets, publishTemplateSegment, looksPersonalOrSecret, PERSONAL_KEY };
