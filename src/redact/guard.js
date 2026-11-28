"use strict";

// Leak guard: the last line of defence. Runs the high-signal secret patterns
// (plus JWTs) over every string that is about to be written anywhere -
// journal lines, report files, bundle.json, HAR, HTML - and masks any match.
// Redaction is supposed to have happened earlier; a guard hit therefore means
// a redaction bug, so hits are counted and surfaced (tests require zero).

const { PATTERNS, maskValue } = require("../analyzers/secrets/patterns");

const GUARD_PATTERNS = PATTERNS.filter((p) => !p.publicByDesign && !p.wholeLineOnly && (p.confidence === "confirmed" || p.id === "jwt"))
  .map((p) => ({ id: p.id, regex: new RegExp(p.regex.source, p.regex.flags.includes("g") ? p.regex.flags : p.regex.flags + "g"), group: p.group }));
const PEM_RE = /-----BEGIN[ A-Z0-9_-]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,16384}?-----END[ A-Z0-9_-]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;

const stats = { hits: 0, byPattern: {} };

function guardValue(text) {
  if (text == null) return text;
  let s = String(text);
  if (s.length < 16) return s;
  PEM_RE.lastIndex = 0;
  if (PEM_RE.test(s)) {
    PEM_RE.lastIndex = 0;
    s = s.replace(PEM_RE, () => { stats.hits++; stats.byPattern.private_key_block = (stats.byPattern.private_key_block || 0) + 1; return "[RS-GUARD:private_key_block]"; });
  }
  for (const p of GUARD_PATTERNS) {
    p.regex.lastIndex = 0;
    if (!p.regex.test(s)) continue;
    p.regex.lastIndex = 0;
    s = s.replace(p.regex, (m, ...groups) => {
      const value = p.group ? groups[p.group - 1] : m;
      if (!value || String(value).indexOf("RS-GUARD") !== -1) return m;
      stats.hits++; stats.byPattern[p.id] = (stats.byPattern[p.id] || 0) + 1;
      return m.replace(value, "[RS-GUARD:" + p.id + ":" + maskValue(value) + "]");
    });
  }
  return s;
}

function guardStats() { return { hits: stats.hits, byPattern: Object.assign({}, stats.byPattern) }; }
function resetGuardStats() { stats.hits = 0; stats.byPattern = {}; }

module.exports = { guardValue, guardStats, resetGuardStats };
