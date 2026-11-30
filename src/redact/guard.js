"use strict";

// Leak guard: the last line of defence. Runs the high-signal secret patterns
// (plus JWTs) over every string that is about to be written anywhere -
// journal lines, report files, bundle.json, HAR, HTML - and masks any match.
// Redaction is supposed to have happened earlier; a guard hit therefore means
// a redaction bug, so hits are counted and surfaced (tests require zero).

const { PATTERNS, maskValue } = require("../analyzers/secrets/patterns");

const GUARD_PATTERNS = PATTERNS.map((p) => ({ id: p.id, regex: new RegExp(p.regex.source, p.regex.flags.includes("g") ? p.regex.flags : p.regex.flags + "g"), group: p.group, kw: p.kw || [] }));
const PEM_RE = /-----BEGIN[ A-Z0-9_-]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,16384}?-----END[ A-Z0-9_-]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;

const stats = { hits: 0, byPattern: {}, piiHits: 0, piiByKind: {} };

// PII tier: personal data that survived upstream redaction is masked too and
// counted separately (a hit is a redaction bug; tests require zero). Role
// addresses (security@, privacy@ ...) are public contacts and stay; so do
// documented test card numbers.
const PII_EMAIL = /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24})\b/g;
const ROLE_LOCAL = /^(security|abuse|privacy|support|info|contact|hello|noreply|no-reply|dpo|legal|webmaster|postmaster|admin|press|sales|help|team|jobs|careers|billing|feedback|hostmaster|psirt|cert|csirt|report|disclosure|bounty|bugbounty)$/i;
const PII_PHONE = /(^|[^\d+\w])(\+[1-9]\d{7,14})(?!\d)/g;
const PII_CARD = /(^|[^\d\w])((?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){2}[ -]?\d{1,4}\d{0,3})(?!\d)/g;
const PII_IBAN = /\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b/g;
const TEST_CARDS = new Set(["4242424242424242", "4000056655665556", "5555555555554444", "2223003122003222", "5200828282828210", "378282246310005", "371449635398431", "6011111111111117", "4111111111111111", "5105105105105100"]);
function luhn(d) { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = d.charCodeAt(i) - 48; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; }
function ibanOk(v) { const s = v.replace(/ /g, ""); if (s.length < 15 || s.length > 34) return false; const r = s.slice(4) + s.slice(0, 4); let m = 0; for (const ch of r) { const c = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch; for (const dg of c) m = (m * 10 + (dg.charCodeAt(0) - 48)) % 97; } return m === 1; }
function piiHit(kind) { stats.piiHits++; stats.piiByKind[kind] = (stats.piiByKind[kind] || 0) + 1; }
function guardPii(text) {
  if (text == null) return text;
  let s = String(text);
  if (s.length < 7) return s;
  if (s.indexOf("@") !== -1) s = s.replace(PII_EMAIL, (m, local, domain) => { if (ROLE_LOCAL.test(local) || /^(example|test|invalid|localhost)\b/i.test(domain) || /\.(png|jpe?g|gif|svg|webp|js|css)$/i.test(m)) return m; piiHit("email"); return "[RS-PII:email:len=" + m.length + "]"; });
  if (s.indexOf("+") !== -1) s = s.replace(PII_PHONE, (m, pre, num) => { piiHit("phone"); return pre + "[RS-PII:phone:len=" + num.length + "]"; });
  if (/\d{4}/.test(s)) {
    s = s.replace(PII_IBAN, (m, v) => { if (!ibanOk(v)) return m; piiHit("iban"); return "[RS-PII:iban:len=" + v.length + "]"; });
    s = s.replace(PII_CARD, (m, pre, v) => { const d = v.replace(/[ -]/g, ""); if (d.length < 13 || d.length > 19 || !luhn(d) || TEST_CARDS.has(d)) return m; piiHit("card"); return pre + "[RS-PII:card:len=" + d.length + "]"; });
  }
  return s;
}

function guardValue(text) {
  if (text == null) return text;
  let s = guardPii(String(text));
  if (s.length < 16) return s;
  PEM_RE.lastIndex = 0;
  if (PEM_RE.test(s)) {
    PEM_RE.lastIndex = 0;
    s = s.replace(PEM_RE, () => { stats.hits++; stats.byPattern.private_key_block = (stats.byPattern.private_key_block || 0) + 1; return "[RS-GUARD:private_key_block]"; });
  }
  for (const p of GUARD_PATTERNS) {
    if (p.kw.length && !p.kw.some((k) => s.indexOf(k) !== -1)) continue;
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

function guardStats() { return { hits: stats.hits, byPattern: Object.assign({}, stats.byPattern), piiHits: stats.piiHits, piiByKind: Object.assign({}, stats.piiByKind) }; }
function resetGuardStats() { stats.hits = 0; stats.byPattern = {}; stats.piiHits = 0; stats.piiByKind = {}; }

module.exports = { guardValue, guardPii, guardStats, resetGuardStats };
