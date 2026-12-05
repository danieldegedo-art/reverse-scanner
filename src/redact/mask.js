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

// Query parameters whose VALUE is always redacted: credentials, personal
// data, identifiers of a person or record, geolocation, free-text search.
const SENSITIVE_PARAM = /^(?:[a-z0-9]*[_-]id|[a-z0-9]+Id|[a-z0-9]+ID|id|ids|user[_-]?id|customer|lat|lng|lon|latitude|longitude|geo|location|loc|zip|zipcode|postcode|postal[_-]?code|address|street|city|q|query|search|s|term|terms|keyword|keywords|kw|text|name|first[_-]?name|last[_-]?name|full[_-]?name|dob|birth|ssn|iban|card|cc|code|token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth|authorization|key|api[_-]?key|apikey|secret|client[_-]?secret|sig|signature|x-amz-signature|x-amz-security-token|x-amz-credential|session|session[_-]?id|sid|ssid|password|pass|passwd|pwd|jwt|state|nonce|ticket|otp|pin|magic|login[_-]?token|reset[_-]?token|verification|verify|hash|hmac|credential|credentials|email|mail|e|phone|tel|user|username|uid|account|gaa_at|gaa_sig|gaa_n|hdnts|policy|key-pair-id|sv|se|sp|skoid|sktid|st)$/i;

// "[REDACTED:len=N]" or, with a value-free shape, "[REDACTED:<shape>:len=N]"
// (shape: uuid-v4, objectid, ulid, snowflake, int-long, card, email, phone,
// handle, prefixed:cus, jwt, hex, b64, token, json, text). The shape lets
// analyzers still see WHAT kind of identifier a path carried.
function redactedTag(v, shape) { return "[REDACTED:" + (shape ? shape + ":" : "") + "len=" + String(v).length + "]"; }
// Already-redacted values pass through unchanged (redaction is idempotent).
const TAG_RE = /^\[REDACTED[: ](?:[a-z0-9:_-]{1,40}:)?len=\d+\]$/;
function isTag(v) { return TAG_RE.test(String(v)); }

function luhnOk(d) { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = d.charCodeAt(i) - 48; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; }
const EMAIL_RE = /^[^\s@"<>]{1,64}@[^\s@"<>]{1,253}\.[a-z]{2,24}$/i;
const PREFIXED_ID = /^([a-z]{2,8})_[A-Za-z0-9]{6,40}$/; // Stripe/Shopify-style typed IDs: cus_, sub_, pi_, prod_ ...
// The value-free shape of an identifier-like token, or null.
function idShape(s) {
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-([1-8])[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return "uuid-v" + s[14];
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return "uuid";
  if (/^[0-9a-f]{24}$/i.test(s)) return "objectid";
  if (/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(s)) return "ulid";
  if (/^\d{13,19}$/.test(s)) return luhnOk(s) ? "card" : (/^\d{17,20}$/.test(s) ? "snowflake" : "int-long");
  if (/^\d{20,}$/.test(s)) return "int-long";
  const m = PREFIXED_ID.exec(s); if (m && /\d/.test(s.slice(m[1].length))) return "prefixed:" + m[1].toLowerCase();
  if (/^eyJ[A-Za-z0-9_-]+\./.test(s)) return "jwt";
  return null;
}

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

// Path segment that looks like a token or a personal datum (magic links,
// reset tokens, signed paths, e-mails, @handles, card / phone numbers).
// Short numeric IDs (< 13 digits) stay for templating.
function looksTokenSegment(seg) {
  if (!seg) return false;
  return segmentShape(seg) !== null;
}
function segmentShape(seg, prev) {
  let s = seg;
  try { s = decodeURIComponent(seg); } catch (e) {}
  if (!s || isTag(s)) return null;
  if (/@/.test(s)) return /^@[\w.-]{2,40}$/.test(s) ? "handle" : EMAIL_RE.test(s) ? "email" : /@/.test(s.slice(1)) ? "email" : "handle";
  if (/^\+?\d[\d\s().-]{6,20}\d$/.test(s) && /^\+/.test(s)) return "phone";
  const id = idShape(s);
  if (id) return id;
  if (/^\d+$/.test(s)) return null;                // numeric ids stay (templating)
  // A username after a person-ish path prefix (/u/janedoe, /profiles/jake).
  if (prev && /^(u|user|users|profile|profiles|people|person|member|members|author|authors|creator|creators|customer|customers|channel|channels|@)$/i.test(prev) && /^[A-Za-z][\w.-]{1,39}$/.test(s) && !/^(me|self|current|settings|edit|new|create|list|search|login|logout|register|signup|sign-up|sign-in|signin|profile|account|accounts|preferences|billing|subscription|subscriptions|orders|following|followers|favorites|favourites|feed|all|index|api|password|security|notifications|privacy|help|about|home|dashboard|admin|status|public|private|recent|popular|top|trending|by-id|lookup|batch|bulk|count|exists|avatar|avatars|photo|photos|image|images|video|videos|posts|comments|likes|reactions|vehicles|devices|sessions|addresses|payments|payment-methods|invoices|messages|inbox|documents|files|uploads|media|wishlist|cart|history|activity|stats|badges|roles|permissions|groups|teams|organizations|orgs|projects|repos|apps|plans|credits|wallet|rewards|referrals|invites|contacts|friends|blocked|mentions|tags|lists|bookmarks|saved|reviews|ratings|tickets|events|calendar|location|locations|verify|verification|confirm|otp|mfa|totp|webhooks|integrations|connections|export|import|deactivate|reset|change-email|change-password|emails|phone|phones|onboarding|limits|usage|quota|entitlements|features|flags|consents|cookies|records|rows|items|entries|objects|docs|fields|schema|whoami|info|details|summary|overview|session|refresh|authentication-details|data-export|erasure-request|auth-with-password|auth-with-oauth2|auth-with-otp|auth-refresh|auth-methods|request-otp|request-password-reset|confirm-password-reset|request-verification|confirm-verification|request-email-change|confirm-email-change|impersonate)$/i.test(s) && !/^v\d+$/i.test(s)) return "handle";
  // One-time links: the segment after reset / verify / confirm / magic / token.
  if (prev && /^(reset|reset-password|verify|verification|confirm|confirmation|activate|activation|magic|magic-link|token|invite|invitation|unsubscribe|login|signin|sign-in|auth|callback|share|s)$/i.test(prev) && s.length >= 8 && /[0-9]/.test(s) && /[A-Za-z]/.test(s)) return "token";
  if (s.length < 20) return null;
  if (/^[a-z]+(?:[-_.][a-z0-9]+)*\.[a-z0-9]{1,6}$/i.test(s) && !/[0-9a-f]{20,}/i.test(s)) return false; // file names
  if (/^[a-z][a-z-]*[a-z]$/.test(s)) return null; // slug words only
  if (/^[a-z0-9]+(?:[-_][a-z0-9]+){2,}$/.test(s) && !/[0-9a-f]{16,}/i.test(s) && (s.match(/[0-9]/g) || []).length <= 4) return null; // kebab/snake slugs
  if (looksSensitiveValue(s) || /[0-9]/.test(s) && /[A-Za-z]/.test(s)) return /^[A-Fa-f0-9]+$/.test(s) ? "hex" : /^[A-Za-z0-9+/_-]+={0,2}$/.test(s) ? "token" : "text";
  return null;
}

// JSON-looking query values (GraphQL GET variables / extensions, filters)
// keep their structure: key names stay, every value becomes its shape.
// A persisted-query sha256Hash is code identity and is kept.
function redactJsonValue(value) {
  let o; try { o = JSON.parse(value); } catch (e) { return null; }
  const walk = (v, key, depth) => {
    if (depth > 6) return "[…]";
    if (Array.isArray(v)) return v.slice(0, 5).map((x) => walk(x, key, depth + 1));
    if (v && typeof v === "object") { const out = {}; for (const k of Object.keys(v).slice(0, 40)) out[safeKey(k)] = walk(v[k], k, depth + 1); return out; }
    if (typeof v === "string") return key === "sha256Hash" && /^[0-9a-f]{64}$/.test(v) ? v : "<" + (idShape(v) || valueShape(v)) + ":" + v.length + ">";
    if (typeof v === "number") return "<number>";
    if (typeof v === "boolean" || v === null) return v;
    return "<?>";
  };
  return JSON.stringify(walk(o, null, 0));
}

function redactQueryValue(name, value) {
  if (value === "") return "";
  if (isTag(value)) return value;
  if (/^\s*[{[]/.test(value)) { const j = redactJsonValue(value); if (j != null) return j; }
  if (SENSITIVE_PARAM.test(name)) return redactedTag(value, idShape(value) || (EMAIL_RE.test(value) ? "email" : null));
  if (/@/.test(value)) return redactedTag(value, EMAIL_RE.test(value) ? "email" : "text");
  const id = idShape(value); if (id) return redactedTag(value, id);
  if (/^\+?\d[\d\s().-]{7,20}\d$/.test(value) && (value.replace(/\D/g, "").length >= 9)) return redactedTag(value, "phone");
  if (looksSensitiveValue(value)) return redactedTag(value);
  if (value.length > 32) return redactedTag(value);
  if (/\s/.test(value) && value.split(/\s+/).length >= 3) return redactedTag(value, "text"); // free text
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
  if (hadPath || u.pathname !== "/") {
    const segs = u.pathname.split("/");
    out += segs.map((seg, i) => { const sh = segmentShape(seg, i > 0 ? segs[i - 1] : null); return sh ? redactedTag(seg, sh) : seg; }).join("/");
  }
  const params = [];
  // Kept values are re-encoded so "&", "#" or spaces in a value cannot
  // corrupt the URL structure; tags and JSON shapes stay readable.
  const enc = (v) => (isTag(v) || /^[{[]/.test(v) ? v : encodeURIComponent(v).replace(/%2F/g, "/").replace(/%3A/g, ":").replace(/%2C/g, ","));
  u.searchParams.forEach((v, k) => { params.push(encodeURIComponent(k) + (v === "" ? "" : "=" + enc(redactQueryValue(k, v)))); });
  if (params.length) out += "?" + params.join("&");
  if (u.hash && u.hash.length > 1) {
    let frag = u.hash.slice(1);
    try { frag = decodeURIComponent(frag); } catch (e) {}
    out += isTag(frag) ? "#" + frag : /[=&]/.test(frag) || frag.length > 24 ? "#" + redactedTag(frag) : "#" + frag;
  }
  return out;
}

// Free text (console / browser-log messages, dialog text, issue details):
// URLs -> redactUrl, e-mails / phones / cards / IBANs -> typed tags, digit runs
// of 6+ -> {n}, then secret-shaped tokens. Capped at `max` characters.
function redactFreeText(text, max) {
  let s = String(text == null ? "" : text).slice(0, Math.max(0, (max || 300) * 4));
  s = s.replace(/\b(?:https?|wss?):\/\/[^\s"'<>()]{1,2000}/gi, (u) => redactUrl(u));
  s = s.replace(/[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24}/g, (m) => redactedTag(m, "email"));
  s = s.replace(/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g, (m) => redactedTag(m, "iban"));
  s = s.replace(/\+\d[\d\s().-]{7,18}\d/g, (m) => redactedTag(m, "phone"));
  s = s.replace(/(?<![\w\]])\d(?:[ -]?\d){12,18}(?![\w[])/g, (m) => (luhnOk(m.replace(/\D/g, "")) ? redactedTag(m, "card") : m));
  s = s.replace(/(?<![\w.:[=])\d{6,}(?![\w.])/g, "{n}");
  const { scrubSecrets } = require("../analyzers/secrets/patterns");
  s = scrubSecrets(s);
  return s.length > (max || 300) ? s.slice(0, (max || 300) - 1) + "…" : s;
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

module.exports = { redactUrl, redactFreeText, redactJsonValue, safeKey, valueShape, idShape, segmentShape, luhnOk, looksSensitiveValue, looksTokenSegment, redactedTag, isTag, SENSITIVE_PARAM };
