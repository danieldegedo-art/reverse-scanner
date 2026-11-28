"use strict";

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

// ---- Redaction -------------------------------------------------------------

function maskValue(value) {
  if (value == null) return "(none)";
  const v = String(value);
  const len = v.length;
  if (len <= 8) return "•".repeat(Math.max(4, len)) + " (len=" + len + ")";
  const head = v.slice(0, 4);
  const tail = v.slice(-2);
  return head + "…" + tail + " (len=" + len + ")";
}

const KNOWN_PREFIX = /^(sk_|pk_|rk_|AKIA|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|SG\.|sq0(atp|csp)-|npm_|AIza|eyJ|key-)/;

// Mask ANY secret-looking token left in a snippet (defends against a neighbouring
// secret bleeding into a finding's context window). Long high-entropy runs and
// anything with a known secret prefix are redacted; ordinary identifiers are kept.
function scrubSecrets(snippet) {
  return snippet.replace(/[A-Za-z0-9_\-/+=.]{16,}/g, (tok) => {
    if (tok.indexOf("REDACTED") !== -1) return tok;
    const hasDigit = /[0-9]/.test(tok);
    const hasAlpha = /[A-Za-z]/.test(tok);
    if (KNOWN_PREFIX.test(tok) || (hasDigit && hasAlpha && tok.length >= 20)) {
      return "[REDACTED:" + maskValue(tok) + "]";
    }
    return tok;
  });
}

// Build a short, safe context snippet with the secret itself masked out.
function safeContext(text, matchIndex, matchValue, keyName) {
  const start = Math.max(0, matchIndex - 48);
  const end = Math.min(text.length, matchIndex + matchValue.length + 24);
  let snippet = text.slice(start, end);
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

// ---- High-signal patterns (confirmed exposure *type*) ----------------------

const PATTERNS = [
  {
    id: "aws_access_key_id",
    label: "AWS Access Key ID",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    severity: "high",
    confidence: "confirmed",
  },
  {
    id: "aws_secret_access_key_ctx",
    label: "AWS Secret Access Key (contextual)",
    regex: /aws_?secret_?access_?key["'`]?\s*[:=]\s*["'`]([A-Za-z0-9/+=]{40})["'`]/gi,
    group: 1,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "stripe_secret_key",
    label: "Stripe SECRET key (sk_live) - server-only, must never reach the client",
    regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "stripe_restricted_key",
    label: "Stripe restricted key (rk_live)",
    regex: /\brk_live_[0-9a-zA-Z]{16,}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "stripe_secret_test",
    label: "Stripe test secret key (sk_test / rk_test)",
    regex: /\b(?:sk|rk)_test_[0-9a-zA-Z]{16,}\b/g,
    severity: "medium",
    confidence: "confirmed",
  },
  {
    id: "stripe_publishable_key",
    label: "Stripe publishable key (pk_live/pk_test) - public by design",
    regex: /\bpk_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
    severity: "info",
    confidence: "informational",
    publicByDesign: true,
  },
  {
    id: "google_api_key",
    label: "Google API key (AIza...) - verify key restrictions",
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    severity: "medium",
    confidence: "confirmed",
  },
  {
    id: "github_token",
    label: "GitHub token (ghp_/gho_/ghu_/ghs_)",
    regex: /\bgh[pousr]_[0-9A-Za-z]{36}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "github_pat_fine",
    label: "GitHub fine-grained PAT",
    regex: /\bgithub_pat_[0-9A-Za-z_]{22,}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "gitlab_pat",
    label: "GitLab personal access token",
    regex: /\bglpat-[0-9A-Za-z\-_]{20}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "slack_token",
    label: "Slack token (xox...)",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "slack_webhook",
    label: "Slack incoming webhook URL",
    regex: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{20,}/g,
    severity: "high",
    confidence: "confirmed",
  },
  {
    id: "sendgrid_key",
    label: "SendGrid API key",
    regex: /\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "mailgun_key",
    label: "Mailgun API key",
    regex: /\bkey-[0-9a-f]{32}\b/g,
    severity: "high",
    confidence: "confirmed",
  },
  {
    id: "twilio_api_key",
    label: "Twilio API key (SK...)",
    regex: /\bSK[0-9a-fA-F]{32}\b/g,
    severity: "high",
    confidence: "confirmed",
  },
  {
    id: "square_token",
    label: "Square access token",
    regex: /\bsq0(?:atp|csp)-[0-9A-Za-z\-_]{22,}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "npm_token",
    label: "npm access token",
    regex: /\bnpm_[0-9A-Za-z]{36}\b/g,
    severity: "high",
    confidence: "confirmed",
  },
  {
    id: "openai_key",
    label: "OpenAI API key (sk-...)",
    regex: /\bsk-(?:proj-)?[0-9A-Za-z\-_]{20,}\b/g,
    severity: "critical",
    confidence: "confirmed",
  },
  {
    id: "private_key_block",
    label: "Private key block (PEM)",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    severity: "critical",
    confidence: "confirmed",
    wholeLineOnly: true,
  },
  {
    id: "jwt",
    label: "JSON Web Token (JWT)",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    severity: "medium",
    confidence: "suspected",
    note: "May be the current user's own session token (expected) or a leaked token. Verify ownership.",
  },
  {
    id: "firebase_db_url",
    label: "Firebase database URL",
    regex: /https:\/\/[a-z0-9-]+\.firebaseio\.com/gi,
    severity: "low",
    confidence: "informational",
  },
  {
    id: "basic_auth_url",
    label: "Credentials embedded in URL (user:pass@host)",
    regex: /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@"']+:[^/\s:@"']+@[^\s"'<>]+/gi,
    severity: "high",
    confidence: "confirmed",
  },
];

// ---- Generic keyword assignment (suspected) --------------------------------

const GENERIC_KEY_RE =
  /\b((?:api[_-]?key|apikey|secret(?:[_-]?key)?|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|passwd|password|pwd|db[_-]?pass|encryption[_-]?key|signing[_-]?key|session[_-]?secret))\b["'`]?\s*[:=]\s*["'`]([^"'`\s]{8,120})["'`]/gi;

// Values to ignore for the generic matcher (obvious non-secrets / placeholders).
function looksLikePlaceholder(v) {
  const low = v.toLowerCase();
  if (/^(x{3,}|\*{3,}|\.{3,}|<[^>]+>|\$\{[^}]+\}|%[a-z_]+%|null|undefined|true|false|example|changeme|your[_-]?\w+|placeholder|redacted|none)$/i.test(v)) return true;
  if (/^[0-9.]+$/.test(v)) return true; // pure numbers / versions
  if (/^#[0-9a-fA-F]{3,8}$/.test(v)) return true; // colors
  if (/^(https?:)?\/\//.test(v) && !/[?&].*(key|token|secret|password)=/i.test(v)) return true;
  // require a little entropy: at least 2 character classes
  const classes =
    (/[a-z]/.test(v) ? 1 : 0) +
    (/[A-Z]/.test(v) ? 1 : 0) +
    (/[0-9]/.test(v) ? 1 : 0) +
    (/[^A-Za-z0-9]/.test(v) ? 1 : 0);
  if (classes < 2 && v.length < 24) return true;
  return false;
}

// ---- Public API ------------------------------------------------------------

// scanText(text, source) -> array of findings.
// `source` is a human-readable origin label (url / "inline script #2" / "localStorage[key]").
function scanText(text, source) {
  const findings = [];
  if (!text || typeof text !== "string") return findings;
  // Cap per-source work so a giant minified bundle can't stall the scan.
  const body = text.length > 4_000_000 ? text.slice(0, 4_000_000) : text;

  for (const p of PATTERNS) {
    p.regex.lastIndex = 0;
    let m;
    let count = 0;
    while ((m = p.regex.exec(body)) !== null) {
      const value = p.group ? m[p.group] : m[0];
      if (!value) continue;
      const idx = m.index;
      const keyName = nearbyKeyName(body, idx);
      findings.push({
        patternId: p.id,
        label: p.label,
        severity: p.severity,
        confidence: p.confidence,
        publicByDesign: !!p.publicByDesign,
        note: p.note || null,
        source: source,
        masked: maskValue(value),
        keyName: keyName,
        context: p.wholeLineOnly ? p.label : safeContext(body, idx, value, keyName),
      });
      if (++count >= 25) break; // avoid runaway duplicates from one pattern/source
      if (p.regex.lastIndex === idx) p.regex.lastIndex++;
    }
  }

  // Generic keyword assignments.
  GENERIC_KEY_RE.lastIndex = 0;
  let g;
  let gcount = 0;
  while ((g = GENERIC_KEY_RE.exec(body)) !== null) {
    const keyName = g[1];
    const value = g[2];
    if (looksLikePlaceholder(value)) continue;
    // Skip if a high-signal pattern already matched this exact value.
    if (findings.some((f) => f.masked === maskValue(value))) continue;
    findings.push({
      patternId: "generic_assignment",
      label: 'Possible secret assigned to "' + keyName + '"',
      severity: /password|secret|private/i.test(keyName) ? "high" : "medium",
      confidence: "suspected",
      publicByDesign: false,
      note: "Generic keyword match - verify whether this value is actually sensitive.",
      source: source,
      masked: maskValue(value),
      keyName: keyName,
      context: safeContext(body, g.index, value, keyName),
    });
    if (++gcount >= 40) break;
  }

  return findings;
}

// Deduplicate a flat list of findings across all sources.
function dedupe(findings) {
  const seen = new Map();
  for (const f of findings) {
    const sig = f.patternId + "|" + f.masked + "|" + f.source;
    if (!seen.has(sig)) seen.set(sig, f);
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

module.exports = { scanText, dedupe, sortFindings, maskValue, PATTERNS, SEVERITY_ORDER };
