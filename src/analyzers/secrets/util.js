"use strict";

// Shared helpers for secret findings: keyed fingerprints, masking, context
// scrubbing. (Split out of patterns.js so the M7 engine can use them.)

// Sensitive credential & secret exposure detection.
//
// This module is pure (no Electron / no I/O) so it can be unit tested in Node.
// It scans arbitrary text (JS bundles, JSON, HTML, inline scripts, source maps,
// storage values, URLs) for exposed secrets.
//
// Design rules that match the spec:
//  - Never emit the raw secret value. Always redact; keep enough context to
//    verify and assess (pattern type, nearby key name, location, masked preview).
//  - Classify confidence: "confirmed" (specific, high-signal pattern),
//    "suspected" (generic keyword assignment), "informational"
//    (public-by-design values such as Stripe publishable keys).

const crypto = require("crypto");

// ---- Fingerprints ----------------------------------------------------------
// Keyed fingerprint of a raw value (HMAC-SHA256, per-process random salt held
// only in memory). Used for deduplication so two different secrets that share
// a mask (same head, tail and length) are never merged, and so the same secret
// found in several places collapses into one finding. Never reversible: the
// salt is never written anywhere.
let FP_SALT = crypto.randomBytes(32);
// A per-install salt (stored encrypted, see src/sessions/store.js) makes
// fingerprints comparable across scans ("same key in scan A and B").
function setFingerprintSalt(buf) { if (buf && buf.length >= 16) FP_SALT = Buffer.from(buf); }
function fingerprint(value) {
  return crypto.createHmac("sha256", FP_SALT).update(String(value)).digest("hex").slice(0, 20);
}

// ---- Redaction -------------------------------------------------------------

// A masked value shows only what is structural and public: the documented
// prefix of a known token type ("sk_live_", "ghp_", "AKIA", "eyJ") and the
// length. Anything else (passwords, generic secrets) shows the length only:
// even 4 leading characters of a short secret narrow it down too much.
const STRUCT_PREFIX = /^(sk_(?:live|test)_|pk_(?:live|test)_|rk_(?:live|test)_|whsec_|sk-(?:proj-|ant-(?:api\d\d-)?|svcacct-)?|AKIA|ASIA|AGPA|AIDA|AROA|gh[pousr]_|github_pat_|glpat-|xox[baprse]-|xapp-|SG\.|sq0(?:atp|csp)-|npm_|pypi-|AIza|eyJ|key-|shp(?:at|ss|ca|pa)_|dop_v1_|hf_|gsk_|r8_|pplx-|nvapi-|sntrys_|lin_api_|ATATT|xai-)/;
function maskValue(value) {
  if (value == null) return "(none)";
  const v = String(value);
  const len = v.length;
  const m = len >= 12 ? STRUCT_PREFIX.exec(v) : null;
  if (m) return m[1] + "… (len=" + len + ")";
  return "•••• (len=" + len + ")";
}

const KNOWN_PREFIX = /^(sk_|pk_|rk_|sk-|AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|SG\.|sq0(atp|csp)-|npm_|AIza|eyJ|key-|whsec_)/;

// Mask ANY secret-looking content left in a context snippet, so a neighbouring
// secret can never bleed into another finding's context window:
//  1) quoted string literals that are not plain lowercase identifiers/words
//     (e.g. "CorrectHorseBatteryStaple", "s3cr3tP@ssw0rd!")
//  2) unquoted values assigned to secret-ish names (password=..., apiKey: ...)
//  3) long high-entropy runs and anything with a known secret prefix
function charClassCount(v) {
  return (/[a-z]/.test(v) ? 1 : 0) + (/[A-Z]/.test(v) ? 1 : 0) + (/[0-9]/.test(v) ? 1 : 0) + (/[^A-Za-z0-9]/.test(v) ? 1 : 0);
}
function isPlainLiteral(body) {
  if (body.length < 8) return true;
  if (/^[a-z0-9]+(?:[-_/.:+ ][a-z0-9]+)*$/.test(body)) return true; // content-type, text/html, kebab-case, words
  if (/^[A-Z0-9_]+$/.test(body) && !/[0-9]/.test(body)) return true; // CONSTANT_NAMES
  return false;
}
function scrubSecrets(snippet) {
  let out = snippet.replace(/(["'`])((?:\\.|(?!\1)[^\\\n]){6,400}?)\1/g, (m, q, body) => {
    if (body.indexOf("REDACTED") !== -1) return m;
    if (isPlainLiteral(body) && !KNOWN_PREFIX.test(body)) return m;
    if (charClassCount(body) < 2 && body.length < 24 && !KNOWN_PREFIX.test(body)) return m;
    return q + "[REDACTED:" + maskValue(body) + "]" + q;
  });
  out = out.replace(/([A-Za-z_$][\w$.-]*(?:pass(?:word|wd)?|pwd|secret|token|key|auth|credential|cred|session|sid)[\w$-]*)(\s*[:=]\s*)([^\s"'`,;&)}\]]{4,})/gi, (m, k, sep, v) => {
    if (v.indexOf("REDACTED") !== -1) return m;
    return k + sep + "[REDACTED:" + maskValue(v) + "]";
  });
  out = out.replace(/[A-Za-z0-9_\-/+=.]{16,}/g, (tok) => {
    if (tok.indexOf("REDACTED") !== -1) return tok;
    const hasDigit = /[0-9]/.test(tok);
    const hasAlpha = /[A-Za-z]/.test(tok);
    if (KNOWN_PREFIX.test(tok) || (hasDigit && hasAlpha && tok.length >= 20)) {
      return "[REDACTED:" + maskValue(tok) + "]";
    }
    return tok;
  });
  return out;
}

// Build a short, safe context snippet with the secret itself masked out.
function safeContext(text, matchIndex, matchValue, keyName) {
  const start = Math.max(0, matchIndex - 48);
  const end = Math.min(text.length, matchIndex + matchValue.length + 24);
  let snippet = text.slice(start, end);
  // 0) Never start or end mid-token: a partial neighbouring literal at the
  //    window edge would otherwise escape the scrubber.
  const DELIM = /[\s,;{}()\[\]"'`:=<>]/;
  if (start > 0 && !DELIM.test(text[start - 1])) {
    const m = snippet.search(DELIM);
    snippet = m === -1 ? "" : snippet.slice(m);
  }
  if (end < text.length && !DELIM.test(text[end])) {
    let k = snippet.length - 1;
    while (k >= 0 && !DELIM.test(snippet[k])) k--;
    snippet = snippet.slice(0, k + 1);
  }
  // 1) Replace the exact matched secret (any character set) with its mask.
  snippet = snippet.split(matchValue).join("[REDACTED:" + maskValue(matchValue) + "]");
  // 2) Scrub any other secret-looking token that wandered into the window.
  snippet = scrubSecrets(snippet);
  // Collapse whitespace / strip newlines so the report stays readable.
  snippet = snippet.replace(/\s+/g, " ").trim();
  if (snippet.length > 160) snippet = snippet.slice(0, 157) + "...";
  const prefix = keyName ? "near \"" + keyName + "\": " : "";
  return prefix + (start > 0 ? "..." : "") + snippet + (end < text.length ? "..." : "");
}

// Try to recover a nearby identifier / JSON key that the value is assigned to,
// e.g.  apiKey: "xxxx"  |  "token":"xxxx"  |  AWS_SECRET=xxxx
function nearbyKeyName(text, matchIndex) {
  const back = text.slice(Math.max(0, matchIndex - 60), matchIndex);
  const m = back.match(/["'`]?([A-Za-z_][A-Za-z0-9_\-.]{1,48})["'`]?\s*[:=]\s*["'`]?\s*$/);
  return m ? m[1] : null;
}

module.exports = { fingerprint, setFingerprintSalt, maskValue, scrubSecrets, safeContext, nearbyKeyName, KNOWN_PREFIX, charClassCount };
