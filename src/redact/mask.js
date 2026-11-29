"use strict";

// Shared redaction helpers. Every URL, body key, storage value or context
// snippet that reaches the report goes through one of these.
//
//  - redactUrl(): keeps scheme, host, path structure and query parameter NAMES;
//    replaces credentials, sensitive or high-entropy query values, fragments
//    with values, and token-like path segments with "[REDACTED len=N]".
//  - safeKey(): body/JSON key names are data too (a raw token can arrive as a
//    "key" when a body is mis-parsed); long or token-shaped keys are masked.
//  - valueShape(): describes a value (jwt/json/number/...) without revealing it.

const SENSITIVE_PARAM = /^(?:code|token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth|authorization|key|api[_-]?key|apikey|secret|client[_-]?secret|sig|signature|x-amz-signature|x-amz-security-token|x-amz-credential|session|session[_-]?id|sid|ssid|password|pass|passwd|pwd|jwt|state|nonce|ticket|otp|pin|magic|login[_-]?token|reset[_-]?token|verification|verify|hash|hmac|credential|credentials|email|mail|e|phone|tel|user|username|uid|account|gaa_at|gaa_sig|gaa_n|hdnts|policy|key-pair-id|sv|se|sp|skoid|sktid|st)$/i;

function redactedTag(v) { return "[REDACTED:len=" + String(v).length + "]"; }
// Already-redacted values pass through unchanged (redaction is idempotent).
const TAG_RE = /^\[REDACTED[: ]len=\d+\]$/;
function isTag(v) { return TAG_RE.test(String(v)); }

function charClasses(v) {
  return (/[a-z]/.test(v) ? 1 : 0) + (/[A-Z]/.test(v) ? 1 : 0) + (/[0-9]/.test(v) ? 1 : 0) + (/[^A-Za-z0-9]/.test(v) ? 1 : 0);
}

// A value that could plausibly be a credential, token or personal datum.
function looksSensitiveValue(v) {
  const s = String(v);
  if (!s) return false;
  if (/@/.test(s) && /\.[a-z]{2,}$/i.test(s)) return true;             // email
  if (/^eyJ[A-Za-z0-9_-]{5,}/.test(s)) return true;                    // JWT/JWE/base64 JSON
  if (s.length >= 20 && charClasses(s) >= 2) return true;               // long mixed token
  if (/^[A-Fa-f0-9]{24,}$/.test(s)) return true;                        // long hex
  if (s.length > 64) return true;
  return false;
}

// Path segment that looks like a token (magic links, reset tokens, signed paths).
function looksTokenSegment(seg) {
  if (!seg) return false;
  let s = seg;
  try { s = decodeURIComponent(seg); } catch (e) {}
  if (isTag(s)) return false;
  if (/^\d+$/.test(s)) return false;                // numeric ids stay (templating)
  if (s.length < 20) return false;
  if (/^[a-z]+(?:[-_.][a-z0-9]+)*\.[a-z0-9]{1,6}$/i.test(s) && !/[0-9a-f]{20,}/i.test(s)) return false; // file names
  if (/^[a-z][a-z-]*[a-z]$/.test(s)) return false; // slug words only
  return looksSensitiveValue(s) || /[0-9]/.test(s) && /[A-Za-z]/.test(s);
}

function redactQueryValue(name, value) {
  if (value === "") return "";
  if (isTag(value)) return value;
  if (SENSITIVE_PARAM.test(name)) return redactedTag(value);
  if (looksSensitiveValue(value)) return redactedTag(value);
  if (value.length > 32) return redactedTag(value);
  return value;
}

// Redact a URL for display. Never throws; unparseable input is masked.
function redactUrl(raw) {
  if (raw == null) return raw;
  const s = String(raw);
  // Scanner-injected code tags and Electron-internal scripts are not page URLs.
  if (/^(__rs_scanner__\/|node:\/\/electron\/)[\w./-]*$/.test(s)) return s;
  if (/^(data|blob|javascript):/i.test(s)) return /^[a-z]+:\[REDACTED/i.test(s) ? s : s.split(/[,:]/)[0] + ":[REDACTED:len=" + s.length + "]";
  let u;
  try { u = new URL(s); } catch (e) {
    // relative or garbage: redact anything token-like
    return s.replace(/[A-Za-z0-9_\-+/=.~%]{20,}/g, (t) => (looksSensitiveValue(t) ? redactedTag(t) : t));
  }
  let out = u.protocol + "//";
  if (u.username || u.password) out += "[REDACTED-CREDENTIALS]@";
  out += u.host;
  // Bare origins ("https://host") stay without a trailing slash.
  const hadPath = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*[/?#]/i.test(s);
  if (hadPath || u.pathname !== "/") out += u.pathname.split("/").map((seg) => (looksTokenSegment(seg) ? redactedTag(seg) : seg)).join("/");
  const params = [];
  u.searchParams.forEach((v, k) => { params.push(encodeURIComponent(k) + (v === "" ? "" : "=" + redactQueryValue(k, v))); });
  if (params.length) out += "?" + params.join("&");
  if (u.hash && u.hash.length > 1) {
    let frag = u.hash.slice(1);
    try { frag = decodeURIComponent(frag); } catch (e) {}
    out += isTag(frag) ? "#" + frag : /[=&]/.test(frag) || frag.length > 24 ? "#" + redactedTag(frag) : "#" + frag;
  }
  return out;
}

// Body/JSON key names: keep ordinary identifiers, mask anything token-shaped.
function safeKey(k) {
  const s = String(k);
  if (s.length > 64 || looksSensitiveValue(s) && !/^[A-Za-z_$][A-Za-z0-9_$.\-[\]]*$/.test(s)) return redactedTag(s);
  if (s.length > 40 && charClasses(s) >= 3) return redactedTag(s);
  return s;
}

// Describe a value without revealing it.
function valueShape(v) {
  if (v == null) return "null";
  const s = String(v);
  if (/^(true|false)$/i.test(s)) return "boolean";
  if (/^-?\d+(\.\d+)?$/.test(s)) return "number";
  if (/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(s)) return "jwt";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return "uuid";
  if (/^\s*[{[]/.test(s)) { try { JSON.parse(s); return "json"; } catch (e) {} }
  if (/^[A-Fa-f0-9]{16,}$/.test(s)) return "hex";
  if (/^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(s)) return "base64-like";
  if (/^[a-z]+:\/\//i.test(s)) return "url";
  return "text";
}

module.exports = { redactUrl, safeKey, valueShape, looksSensitiveValue, looksTokenSegment, redactedTag, isTag, SENSITIVE_PARAM };
