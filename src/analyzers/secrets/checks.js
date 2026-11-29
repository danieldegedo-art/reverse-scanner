"use strict";

// Offline structural checks and false-positive gates for secret candidates.
// Nothing here makes a network call; a passing check never proves a token is
// live, a failing one marks it malformed / fabricated.

const { loadJson } = require("../../shared/vendor-data");

// ---- CRC32 (IEEE) + base62 (GitHub / npm token checksum) --------------------
const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(str) { let c = 0xffffffff; const b = Buffer.from(str, "utf-8"); for (let i = 0; i < b.length; i++) c = CRC_TABLE[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
function base62(n, pad) { let s = ""; let x = n >>> 0; do { s = B62[x % 62] + s; x = Math.floor(x / 62); } while (x > 0); return s.padStart(pad || 0, "0"); }
// prefix(4) + 30 entropy chars + 6 checksum chars.
function githubChecksumOk(tok) { if (!/^[A-Za-z0-9_]{40}$/.test(tok)) return false; return base62(crc32(tok.slice(4, 34)), 6) === tok.slice(34); }

// ---- AWS key id -> account id (offline) -------------------------------------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function awsAccountId(keyId) {
  if (!/^(AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}$/.test(keyId)) return null;
  if (/^AKIA[IJ]/.test(keyId)) return null; // legacy format: no account encoded
  let bits = "";
  for (const ch of keyId.slice(4)) { const v = B32.indexOf(ch); if (v < 0) return null; bits += v.toString(2).padStart(5, "0"); }
  const x = BigInt("0b" + bits.slice(0, 48));
  const acct = (x & 0x7fffffffff80n) >> 7n;
  return acct.toString().padStart(12, "0");
}
let CANARY = null;
function canaryAccounts() {
  if (CANARY) return CANARY;
  const d = loadJson("honeytokens/aws-canary-accounts.json");
  CANARY = d ? { thinkst: new Set(d.thinkst || []), lookalike: new Set(d.lookalike || []), loaded: true } : { thinkst: new Set(), lookalike: new Set(), loaded: false };
  return CANARY;
}
const maskAccount = (a) => (a ? a.slice(0, 3) + "******" + a.slice(-3) : null);

// ---- entropy & shape gates ---------------------------------------------------
function shannon(s) {
  if (!s) return 0;
  const f = new Map(); for (const ch of s) f.set(ch, (f.get(ch) || 0) + 1);
  let h = 0; for (const n of f.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}
function dominantShare(s) { const f = new Map(); let m = 0; for (const ch of s) { const n = (f.get(ch) || 0) + 1; f.set(ch, n); if (n > m) m = n; } return s.length ? m / s.length : 0; }
function hasAscendingRun(s, n) {
  let run = 1;
  for (let i = 1; i < s.length; i++) { if (s.charCodeAt(i) === s.charCodeAt(i - 1) + 1) { if (++run >= n) return true; } else run = 1; }
  return false;
}
function shortPeriod(s, maxP) { for (let p = 1; p <= maxP && p < s.length; p++) { let ok = true; for (let i = p; i < s.length; i++) if (s[i] !== s[i - p]) { ok = false; break; } if (ok) return p; } return 0; }

const PLACEHOLDER_VALUE = /^(x+|\*+|0+|null|undefined|none|true|false|redacted|changeme|placeholder|example|sample|dummy|test|fake|secret|password|token|apikey|api_key)$/i;
const PLACEHOLDER_SUB = /(EXAMPLE|xxxx|XXXX|\*\*\*\*|your_|your-|<[^>]{1,40}>|insert|replace[_-]?me|todo|\$\{|\{\{|%s|process\.env|import\.meta\.env|lorem|dummy)/i;
// A trimmed stopword list (gitleaks-style): common words that make a value an
// identifier rather than a credential.
const STOPWORDS = ["function", "return", "undefined", "prototype", "constructor", "default", "module", "exports", "require", "window", "document", "element", "component", "property", "attribute", "template", "callback", "listener", "handler", "observable", "subscription", "container", "wrapper", "button", "content", "context", "config", "settings", "options", "params", "request", "response", "session", "storage", "localstorage", "password", "username", "required", "invalid", "message", "warning", "error", "loading", "translate", "transform", "translation", "animation", "transition", "background", "position", "display", "visibility", "hidden", "visible", "border", "margin", "padding", "inherit", "important", "webpack", "chunk", "bundle", "react", "angular", "vue", "jquery", "lodash", "polyfill", "babel"];
const STOP_RE = new RegExp("(" + STOPWORDS.join("|") + ")", "i");
const SHAPE_EXCLUDE = [
  /^sha(256|384|512)-[A-Za-z0-9+/]{43,86}={0,2}$/,             // SRI
  /^\d{4}-\d{2}-\d{2}(T[\d:.]+Z?)?$/,                            // ISO date
  /^v?\d+\.\d+\.\d+([-+][\w.]+)?$/,                               // semver
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, // bare UUID
];
const HASH_CONTEXT = /(hash|sha|md5|commit|rev|etag|integrity|checksum|digest|chunk|build|version|nonce)/i;

// Known public example values, stored only as SHA-256 hashes so this source
// holds nothing secret-shaped (Stripe documentation test keys, the jwt.io
// sample token).
const KNOWN_EXAMPLES = new Set([
  "2cafc0970149a84f3b9e62eaf169f36f59907a3b3e31f7b82e68c69cd27f7326", // Stripe docs sample secret test key
  "b1471f544ceeea31333bde7e1ecbaad6eac0d4a749412ad29bd66ef895b81c6b", // Stripe docs sample publishable test key
  "7f75367e7881255134e1375e723d1dea8ad5f6a4fdb79d938df1f1754a830606", // jwt.io sample token
]);
function sha256Hex(s) { return require("crypto").createHash("sha256").update(String(s)).digest("hex"); }
function addKnownExampleHashes(list) { for (const h of list) KNOWN_EXAMPLES.add(h); }

module.exports = { crc32, base62, githubChecksumOk, awsAccountId, canaryAccounts, maskAccount, shannon, dominantShare, hasAscendingRun, shortPeriod, PLACEHOLDER_VALUE, PLACEHOLDER_SUB, STOP_RE, SHAPE_EXCLUDE, HASH_CONTEXT, KNOWN_EXAMPLES, sha256Hex, addKnownExampleHashes };
