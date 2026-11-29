"use strict";

// Sensitive credential & secret exposure detection - public API.
//
// Pure (no Electron / no I/O) so it can be unit tested in Node. The scanning
// engine (M7) is in ./engine.js, the ~140-rule catalog in ./catalog.js, the
// offline checks in ./checks.js, the bounded decoders in ./decode.js and the
// JWT analyzer in ./jwt.js.
//
// Design rules:
//  - Never emit the raw secret value: masks (structural prefix + length),
//    keyed fingerprints and scrubbed context only.
//  - Confidence comes from a score: confirmed (>= 0.80), suspected (0.50 -
//    0.79), informational (public by design / failed checksum); anything
//    lower is suppressed and only counted.

const U = require("./util");
const engine = require("./engine");

// scanText(text, source, opts) -> findings
//   opts.spans  add `span: [start, end]` (body worker only, for scrubbing
//               stored copies; spans never leave the worker)
//   opts.stats  object filled with { suppressed, suppressedBy, partial, ms, decodeOps, obfuscator }
//   opts.kind   js | html | json | url | storage | cookie | text - enables the
//               matching decoders (default: text = no decoding)
//   opts.tokens tokenizer output to reuse (js)
function scanText(text, source, opts) {
  if (!text || typeof text !== "string") return [];
  const o = Object.assign({}, opts || {});
  if (!o.kind) o.kind = "none";
  return engine.scan(text, source, o);
}

// Deduplicate across all sources. Identity = pattern + keyed fingerprint of
// the raw value: different secrets never merge (even with identical masks)
// and the same secret seen in several places becomes ONE finding listing
// every location.
function dedupe(findings) {
  const seen = new Map();
  for (const f of findings) {
    // Identity is the value (keyed fingerprint); the most specific rule wins.
    const sig = f.fp || f.patternId + "|" + f.masked;
    const prev = seen.get(sig);
    if (!prev) { seen.set(sig, Object.assign({}, f, { locations: [f.source], occurrences: 1 })); continue; }
    prev.occurrences++;
    if (prev.locations.indexOf(f.source) === -1 && prev.locations.length < 20) prev.locations.push(f.source);
    if (f.pass && prev.pass && prev.pass !== f.pass && prev.passes == null) prev.passes = [prev.pass];
    if (f.pass && prev.passes && prev.passes.indexOf(f.pass) === -1) prev.passes.push(f.pass);
    for (const t of f.tags || []) if (!(prev.tags || []).includes(t)) (prev.tags = prev.tags || []).push(t);
  }
  return Array.from(seen.values());
}

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function sortFindings(findings) {
  return findings.slice().sort((a, b) => {
    const s = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (s !== 0) return s;
    return String(a.source).localeCompare(String(b.source));
  });
}

// Guard view of the catalog (src/redact/guard.js): high-signal secret rules
// only (no public, generic or noisy shapes), each with its keywords so the
// guard can skip rules whose keywords are absent.
const NOISY = new Set(["twilio_sid", "telegram_bot", "mailchimp", "recaptcha", "password_hash", "launchdarkly", "databricks", "azure_ad_secret", "jwe", "cognito_pool", "aws_presigned", "gitlab_routable", "stripe_client_secret"]);
const PATTERNS = engine.COMPILED.filter((r) => r.pub === "-" && (r.kind === "prefix" || r.id === "jwt") && !NOISY.has(r.id) && !r.pem && (r.sev === "C" || r.sev === "H" || r.id === "jwt"))
  .map((r) => ({ id: r.id, label: r.label, regex: new RegExp(r.re, "g"), group: r.g || 0, kw: r.kw || [], publicByDesign: false, confidence: "confirmed" }));

module.exports = {
  scanText, dedupe, sortFindings, maskValue: U.maskValue, fingerprint: U.fingerprint, setFingerprintSalt: U.setFingerprintSalt,
  scrubSecrets: U.scrubSecrets, PATTERNS, SEVERITY_ORDER,
};
