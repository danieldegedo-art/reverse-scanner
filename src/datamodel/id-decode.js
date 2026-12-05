"use strict";

// Identifier forensics catalog (v3 M6, docs/research/v3/03 C3/C4). Pure.
// Decodes ONE identifier in memory (inside the body worker) into a kind plus
// derived facts: a creation time, an embedded type name, a generator node.
// Callers never persist the raw value, the exact time or the node: shapes
// keep kinds, month buckets and counts only (src/datamodel/id-shape.js).
//
//   decodeId(value, { now, name }) -> { kind, time?, type?, vendor?, node?,
//                                       inner?, layouts?, prefixCand? }
//   kind "unknown" is the honest answer for anything the catalog cannot
//   prove: random 128-bit hex / base64 decoys, dashless hex, short strings.
//   Snowflake layouts and unknown vendor prefixes are only ever decided per
//   FIELD (resolveSnowflake / id-shape.js), never from one value.
//
// Verified layouts (public vectors, see test/unit/m6-ids.test.js):
//   UUID v1/v6/v7 (RFC 9562), SQL Server NEWSEQUENTIALID (byte-swapped v1),
//   ULID, TypeID, KSUID, MongoDB ObjectId, Firebase push IDs, cuid v1,
//   Relay global IDs, GitHub legacy + next-gen node IDs, Shopify GIDs,
//   Snowflake (Twitter, Discord, Instagram, Sonyflake, Mastodon, Unix-s<<32,
//   Unix-ms<<22), Spanner bit-reversed sequences, Elasticsearch scroll IDs.

const DAY = 86400000;
const T = (y, m, d) => Date.UTC(y, m - 1, d || 1);
const GREG = 0x01b21dd213814000n; // 1582-10-15 -> 1970-01-01 in 100 ns
const CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const PUSH = "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";
const KSUID_EPOCH = 1400000000; // seconds

// Earliest plausible creation time per family (a decoded time outside
// [min, now + 1 day] means the value is not that kind).
const MIN = { uuid: T(1995, 1, 1), objectid: T(2009, 2, 1), ulid: T(2010, 1, 1), ksuid: KSUID_EPOCH * 1000, push: T(2012, 1, 1), cuid: T(2012, 1, 1) };
const plausible = (ms, min, now) => Number.isFinite(ms) && ms >= min && ms <= now + DAY;

// Snowflake families. node = [bit offset, width] of the generator node bits.
const SNOWFLAKES = [
  { id: "twitter", shift: 22, unit: 1, epoch: 1288834974657, min: T(2010, 11, 4), node: [12, 10], source: "Twitter Snowflake (41-bit ms, 5 datacenter, 5 worker, 12 sequence)" },
  { id: "discord", shift: 22, unit: 1, epoch: 1420070400000, min: T(2015, 1, 1), node: [12, 10], source: "Discord API reference, Snowflakes" },
  { id: "instagram", shift: 23, unit: 1, epoch: 1314220021721, min: T(2011, 8, 24), node: [10, 13], source: "Instagram engineering (41-bit ms, 13-bit shard, 10-bit sequence); epoch from a secondary source", unverified: true },
  { id: "sonyflake", shift: 24, unit: 10, epoch: T(2014, 9, 1), min: T(2014, 9, 1), node: [0, 16], source: "sony/sonyflake (39 bits of 10 ms, 8 sequence, 16 machine)", unverified: true },
  { id: "mastodon", shift: 16, unit: 1, epoch: 0, min: T(2016, 3, 1), node: null, source: "Mastodon (48-bit Unix ms + 16-bit hashed sequence)" },
  { id: "unix-s-32", shift: 32, unit: 1000, epoch: 0, min: T(2016, 1, 1), node: null, source: "Unix seconds << 32 (TikTok-like, per Unfurl)" },
  { id: "unix-ms-22", shift: 22, unit: 1, epoch: 0, min: T(2006, 1, 1), node: null, source: "Unix ms << 22 (LinkedIn-like)", unverified: true },
];
const SNOWFLAKE_MIN = 100000000000000n; // 15 digits

// GitHub next-gen node ID type prefixes (subset; documented examples).
const GITHUB_TYPES = { U: "User", O: "Organization", R: "Repository", I: "Issue", PR: "PullRequest", IC: "IssueComment", MDQ: null, T: "Team", D: "Discussion", L: "Label", M: "Milestone", C: "Commit" };

let catalog = null;
function prefixCatalog() {
  if (catalog) return catalog;
  let rows = [];
  try { const j = require("../shared/vendor-data").loadJson("datamodel/id-prefixes.json"); rows = (j && j.prefixes) || []; } catch (e) { rows = []; }
  catalog = { rows, byPrefix: new Map(), loaded: rows.length > 0 };
  for (const r of rows) { const k = r.sep + "|" + r.prefix; if (!catalog.byPrefix.has(k)) catalog.byPrefix.set(k, []); catalog.byPrefix.get(k).push(r); }
  return catalog;
}

// ---------------------------------------------------------------- helpers
function b64decode(s) {
  if (!/^[A-Za-z0-9+/_-]{4,400}={0,2}$/.test(s)) return null;
  try { return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"); } catch (e) { return null; }
}
function crockfordTo(s) { let n = 0n; for (const c of s.toUpperCase()) { const i = CROCK.indexOf(c); if (i < 0) return null; n = n * 32n + BigInt(i); } return n; }
const digitsOf = (v) => (typeof v === "number" ? (Number.isSafeInteger(v) && v >= 0 ? String(v) : null) : typeof v === "bigint" ? String(v) : /^\d{1,20}$/.test(String(v)) ? String(v) : null);

// ---------------------------------------------------------------- UUID
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function uuidFromHex(h, now) {
  if (/^0{32}$/.test(h)) return { kind: "uuid-nil" };
  if (/^f{32}$/.test(h)) return { kind: "uuid-max" };
  const ver = parseInt(h[12], 16);
  const varNib = parseInt(h[16], 16);
  if ((varNib & 0xc) !== 0x8) return { kind: "uuid-other", version: ver };
  if (ver === 1 || ver === 6) {
    const ts = ver === 1
      ? (BigInt("0x" + h.slice(13, 16)) << 48n) | (BigInt("0x" + h.slice(8, 12)) << 32n) | BigInt("0x" + h.slice(0, 8))
      : (BigInt("0x" + h.slice(0, 8)) << 28n) | (BigInt("0x" + h.slice(8, 12)) << 12n) | BigInt("0x" + h.slice(13, 16));
    const ms = Number((ts - GREG) / 10000n);
    const nodeByte = parseInt(h.slice(20, 22), 16);
    const out = { kind: "uuid-v" + ver, version: ver, node: h.slice(20), randomNode: !!(nodeByte & 1) };
    if (plausible(ms, MIN.uuid, now)) out.time = ms; else out.implausible = true;
    return out;
  }
  if (ver === 7) { const ms = parseInt(h.slice(0, 12), 16); const out = { kind: "uuid-v7", version: 7 }; if (plausible(ms, MIN.uuid, now)) out.time = ms; else out.implausible = true; return out; }
  if (ver >= 2 && ver <= 8) return { kind: "uuid-v" + ver, version: ver };
  return { kind: "uuid-other", version: ver };
}
function decodeUuid(s, now) {
  if (!UUID_RE.test(s)) return null;
  const h = s.replace(/-/g, "").toLowerCase();
  const d = uuidFromHex(h, now || Date.now());
  // SQL Server NEWSEQUENTIALID(): Data1/Data2/Data3 byte-swapped v1. The
  // plain reading has an invalid version nibble; the swapped one is a v1
  // with a plausible time.
  if (d.kind === "uuid-other" || (d.version > 8)) {
    const sw = (x) => x.match(/../g).reverse().join("");
    const fixed = sw(h.slice(0, 8)) + sw(h.slice(8, 12)) + sw(h.slice(12, 16)) + h.slice(16);
    const v = uuidFromHex(fixed, now || Date.now());
    if (v.kind === "uuid-v1" && v.time != null) return Object.assign(v, { kind: "uuid-sqlserver-seq", generator: "SQL Server NEWSEQUENTIALID (byte-swapped v1)" });
  }
  return d;
}

// ---------------------------------------------------------------- time-ordered strings
function decodeUlid(s, now) {
  if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(s) && !/^[0-7][0-9a-hjkmnp-tv-z]{25}$/.test(s)) return null;
  let t = 0;
  for (const c of s.slice(0, 10).toUpperCase()) t = t * 32 + CROCK.indexOf(c);
  return plausible(t, MIN.ulid, now) ? { kind: "ulid", time: t } : null;
}
function decodeKsuid(s, now) {
  if (!/^[0-9A-Za-z]{27}$/.test(s)) return null;
  let n = 0n;
  for (const c of s) n = n * 62n + BigInt(B62.indexOf(c));
  if (n >> 160n) return null;
  const ms = (Number(n >> 128n) + KSUID_EPOCH) * 1000;
  return plausible(ms, MIN.ksuid, now) ? { kind: "ksuid", time: ms } : null;
}
function decodeObjectId(s, now) {
  if (!/^[0-9a-f]{24}$/i.test(s)) return null;
  const h = s.toLowerCase();
  const ms = parseInt(h.slice(0, 8), 16) * 1000;
  return plausible(ms, MIN.objectid, now) ? { kind: "objectid", time: ms, node: h.slice(8, 18) } : null;
}
function decodePushId(s, now) {
  if (!/^-[-0-9A-Za-z_]{19}$/.test(s)) return null;
  let t = 0;
  for (const c of s.slice(0, 8)) t = t * 64 + PUSH.indexOf(c);
  return plausible(t, MIN.push, now) ? { kind: "firebase-push", time: t } : null;
}
function decodeCuid1(s, now) {
  if (!/^c[0-9a-z]{24}$/.test(s)) return null;
  const t = parseInt(s.slice(1, 9), 36);
  return plausible(t, MIN.cuid, now) ? { kind: "cuid1", time: t } : null;
}
function decodeTypeIdSuffix(suffix, now) {
  if (!/^[0-7][0-9a-hjkmnp-tv-z]{25}$/.test(suffix)) return null;
  const n = crockfordTo(suffix);
  if (n == null) return null;
  const u = uuidFromHex(n.toString(16).padStart(32, "0"), now);
  return u.kind === "uuid-v7" && u.time != null ? u : null;
}

// ---------------------------------------------------------------- typed / opaque
function decodeGid(s) {
  const m = /^gid:\/\/([a-z0-9-]{1,40})\/([A-Z][A-Za-z0-9]{0,63})\/([A-Za-z0-9_-]{1,64})(\?[^#\s]{0,200})?$/.exec(s);
  return m ? { kind: "gid", type: m[2], namespace: m[1], inner: m[3] } : null;
}
function decodeRelay(s) {
  if (s.length < 8 || s.length > 200) return null;
  const b = b64decode(s); if (!b || b.length < 3) return null;
  const t = b.toString("latin1");
  if (!/^[\x20-\x7e]+$/.test(t)) return null;
  let m = /^0?(\d{1,3}):([A-Z][A-Za-z]{1,40}?)(\d{1,20})$/.exec(t); // GitHub legacy "04:User3407303"
  if (m) return { kind: "github-legacy-node-id", type: m[2], inner: m[3] };
  m = /^([A-Z][A-Za-z0-9_]{0,63}):([\x21-\x7e]{1,100})$/.exec(t); // graphql-relay toGlobalId("Type", id)
  if (m) return { kind: "relay", type: m[1], inner: m[2] };
  return null;
}
function decodeGithubNext(s) {
  const m = /^([A-Z]{1,4})_([A-Za-z0-9_-]{4,60})$/.exec(s); if (!m) return null;
  const b = b64decode(m[2]); if (!b || b.length < 3 || (b[0] & 0xf0) !== 0x90) return null;
  const n = b[0] & 0x0f; let i = 1; const vals = [];
  for (let k = 0; k < n && i < b.length; k++) {
    const c = b[i];
    if (c <= 0x7f) { vals.push(c); i += 1; }
    else if (c === 0xcc && i + 1 < b.length) { vals.push(b[i + 1]); i += 2; }
    else if (c === 0xcd && i + 2 < b.length) { vals.push(b.readUInt16BE(i + 1)); i += 3; }
    else if (c === 0xce && i + 4 < b.length) { vals.push(b.readUInt32BE(i + 1)); i += 5; }
    else if (c === 0xcf && i + 8 < b.length) { vals.push(String(b.readBigUInt64BE(i + 1))); i += 9; }
    else return null;
  }
  // Real next-gen IDs are msgpack [0, id, ...] under a known type prefix
  // ("U_kgDOAB2BzA"); a random base64url string rarely is both.
  if (vals.length < 2 || i !== b.length || vals[0] !== 0 || !GITHUB_TYPES[m[1]]) return null;
  return { kind: "github-node-id", type: GITHUB_TYPES[m[1]] || null, typePrefix: m[1], inner: String(vals[1]) };
}
function decodeEsScroll(s) {
  if (s.length < 20) return null;
  const b = b64decode(s); if (!b || b.length < 4) return null;
  const L = b[0]; if (L < 13 || L > 20) return null;
  const type = b.slice(1, 1 + L).toString("latin1");
  if (!/^(queryAndFetch|queryThenFetch|include_context_uuid)$/.test(type)) return null;
  return { kind: "es-scroll", searchType: type };
}

// Vendor-prefixed IDs: "cus_NffrFeUfNV2Hib", "cs_test_a1...", "ctm_01h8...", "AC" + 32 hex.
const SUFFIX = {
  base62: (x) => /^[A-Za-z0-9]{8,64}$/.test(x),
  // Stripe issues 14-, 16- or 24+-character suffixes; other lengths (e.g. a
  // 22-character base64url string that happens to start with "po_") are not
  // Stripe IDs.
  stripe: (x) => /^(?:[A-Za-z0-9]{14}|[A-Za-z0-9]{16}|[A-Za-z0-9]{24,64})$/.test(x),
  ulid: (x) => /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(x),
  "ulid-lower": (x) => /^[0-7][0-9a-hjkmnp-tv-z]{25}$/.test(x),
  ksuid: (x) => /^[0-9A-Za-z]{27}$/.test(x),
  hex32: (x) => /^[0-9a-f]{32}$/.test(x),
  alnum17: (x) => /^[A-Za-z0-9]{17}$/.test(x),
};
function decodePrefixed(s, now) {
  const cat = prefixCatalog();
  // Fixed-width vendors without a separator (Twilio SIDs, Okta IDs).
  if (s.length === 34 || s.length === 20) {
    for (const len of [2, 3]) {
      const rows = cat.byPrefix.get("|" + s.slice(0, len));
      if (rows) for (const r of rows) if (SUFFIX[r.suffix] && SUFFIX[r.suffix](s.slice(len))) return { kind: "prefixed", vendor: r.vendor, type: r.type, prefix: r.prefix, verified: !!r.verified };
    }
  }
  const m = /^([a-z][a-z0-9]{0,15}(?:_[a-z][a-z0-9]{0,15}){0,3})([_-])([A-Za-z0-9]{8,64})$/.exec(s);
  if (!m) return null;
  let prefix = m[1]; const sep = m[2]; const suffix = m[3];
  let env = null;
  const em = /^(.+)_(test|live)$/.exec(prefix); if (em) { prefix = em[1]; env = em[2]; }
  const typeid = sep === "_" && !env ? decodeTypeIdSuffix(suffix, now) : null;
  const rows = (cat.byPrefix.get(sep + "|" + prefix) || []).filter((r) => SUFFIX[r.suffix] && SUFFIX[r.suffix](suffix));
  // An unverified row with only the loose base62 class cannot decide from one
  // value (a random base64url string starting "run_" would match): it stays
  // a candidate, like an unknown prefix, and the field decides.
  if (rows.length && rows.every((r) => !r.verified && r.suffix === "base62")) {
    return { kind: "unknown", prefixCand: prefix, sep, vendorCand: rows[0].vendor, typeCand: rows[0].type };
  }
  if (rows.length) {
    // Several vendors share a prefix (sub_, txn_): the suffix class decides;
    // the first matching row wins and the others are listed.
    const r = rows[0];
    const out = { kind: "prefixed", vendor: r.vendor, type: r.type, prefix: r.prefix, verified: !!r.verified };
    if (rows.length > 1) out.alsoVendors = rows.slice(1).map((x) => x.vendor);
    const t = /^ulid/.test(r.suffix) ? decodeUlid(suffix, now) : r.suffix === "ksuid" ? decodeKsuid(suffix, now) : null;
    if (t) out.time = t.time;
    return out;
  }
  if (typeid) return { kind: "typeid", type: prefix, prefix, time: typeid.time };
  // Unknown prefix: a candidate only; the field decides (>= 3 values, 80%).
  const inner = decodeUlid(suffix, now) || decodeKsuid(suffix, now);
  return { kind: "unknown", prefixCand: prefix, sep, innerKind: inner ? inner.kind : null, innerTime: inner ? inner.time : undefined };
}

// ---------------------------------------------------------------- snowflakes
// Every layout under which this integer decodes to a plausible time.
function snowflakeCandidates(digits, now) {
  let n;
  try { n = BigInt(digits); } catch (e) { return []; }
  if (n < SNOWFLAKE_MIN || n >= (1n << 64n)) return [];
  const out = [];
  for (const L of SNOWFLAKES) {
    const ms = Number(n >> BigInt(L.shift)) * L.unit + L.epoch;
    if (plausible(ms, L.min, now)) out.push({ id: L.id, time: ms, node: L.node ? Number((n >> BigInt(L.node[0])) & ((1n << BigInt(L.node[1])) - 1n)) : null });
  }
  return out;
}
function decodeSnowflake(digits, layoutId) {
  const L = SNOWFLAKES.find((x) => x.id === layoutId);
  if (!L) return null;
  const n = BigInt(digits);
  const ms = Number(n >> BigInt(L.shift)) * L.unit + L.epoch;
  const out = { kind: "snowflake-" + L.id, time: ms };
  if (L.node) out.node = Number((n >> BigInt(L.node[0])) & ((1n << BigInt(L.node[1])) - 1n));
  out.low = Number(n & 0xfffn);
  return out;
}

// Spanner bit_reversed_positive: reversing 63 bits gives small ordinals.
function reverse63(n) { let r = 0n; for (let i = 0n; i < 63n; i++) if ((n >> i) & 1n) r |= 1n << (62n - i); return r; }
function isBitReversedSequence(digitsList) {
  if (digitsList.length < 5) return false;
  const rev = [];
  for (const d of digitsList) { let n; try { n = BigInt(d); } catch (e) { return false; } if (n < (1n << 40n) || n >= (1n << 63n)) return false; rev.push(reverse63(n)); }
  return rev.every((r) => r > 0n && r < (1n << 32n));
}

// Epoch / shift solver: from (id, created_at ms) pairs find shift s and unit
// u with created - (id >> s) * u constant (= the epoch). Accept when the
// median absolute deviation is under 1 s with >= 8 pairs.
function solveEpoch(pairs, opts) {
  const o = opts || {};
  const now = o.now || Date.now();
  const ps = (pairs || []).filter((p) => p && p[0] != null && Number.isFinite(p[1])).slice(0, 400);
  if (ps.length < 8) return null;
  const big = ps.map((p) => { try { return [BigInt(p[0]), p[1]]; } catch (e) { return null; } }).filter(Boolean);
  if (big.length < 8 || big.some((p) => p[0] < (1n << 32n))) return null;
  let best = null;
  for (const s of [12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 32]) for (const u of [1, 10, 1000]) {
    const eps = big.map(([id, t]) => t - Number(id >> BigInt(s)) * u).sort((a, b) => a - b);
    const med = eps[Math.floor(eps.length / 2)];
    if (med < -1000 || med > now) continue;
    const mad = eps.map((e) => Math.abs(e - med)).sort((a, b) => a - b)[Math.floor(eps.length / 2)];
    if (!best || mad < best.mad || (mad === best.mad && s > best.shift)) best = { shift: s, unit: u, epoch: med, mad };
  }
  if (!best || best.mad >= 1000) return null;
  const cat = SNOWFLAKES.find((L) => L.shift === best.shift && L.unit === best.unit && Math.abs(L.epoch - best.epoch) < 1000);
  const d = new Date(best.epoch);
  return { shift: best.shift, unit: best.unit, layout: cat ? cat.id : "custom", epochMonth: cat ? null : d.getUTCFullYear() + "-" + String(d.getUTCMonth() + 1).padStart(2, "0"), madMs: Math.round(best.mad), n: big.length, epoch: best.epoch };
}

// ---------------------------------------------------------------- entry point
// value: string | number | { digits } (an exact big integer from parseJson).
function decodeId(value, opts) {
  const o = opts || {};
  const now = o.now || Date.now();
  if (value == null) return { kind: "unknown" };
  if (typeof value === "object" && value.digits) value = value.digits;
  const dg = digitsOf(value);
  if (dg != null) {
    if (dg.length >= 15) { const c = snowflakeCandidates(dg, now); return c.length ? { kind: "snowflake", layouts: c, digits: dg } : { kind: "int", big: true, digits: dg }; }
    return { kind: "int", digits: dg };
  }
  if (typeof value !== "string") return { kind: "unknown" };
  const s = value;
  if (s.length < 8 || s.length > 256 || /\s/.test(s)) return { kind: "unknown" };
  let d;
  if ((d = decodeGid(s))) return d;
  if (UUID_RE.test(s)) return decodeUuid(s, now);
  if (/^[0-9a-f]{32}$/i.test(s)) return { kind: "unknown", shape: "hex-128" }; // dashless: never guessed
  if ((d = decodeObjectId(s, now))) return d;
  if ((d = decodeUlid(s, now))) return d;
  if (/^[A-Z]{2}[0-9a-f]{32}$/.test(s) && (d = decodePrefixed(s, now)) && d.kind === "prefixed") return d; // Twilio SIDs
  if (/^[0-9a-f]+$/i.test(s)) return { kind: "unknown", shape: "hex" };
  // PocketBase record ids: 15 chars of [a-z0-9] (random, ~77 bits).
  if (/^[a-z0-9]{15}$/.test(s) && /[a-z]/.test(s) && /\d/.test(s)) return { kind: "pocketbase" };
  if ((d = decodePushId(s, now))) return d;
  if ((d = decodeCuid1(s, now))) return d;
  if ((d = decodeGithubNext(s))) return d;
  if ((d = decodePrefixed(s, now))) return d;
  if ((d = decodeKsuid(s, now))) return d;
  let m = /^arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]{1,40}):/.exec(s);
  if (m) return { kind: "aws-arn", service: m[2] };
  m = /^spotify:(track|album|artist|playlist|show|episode|user):[A-Za-z0-9]{1,64}$/.exec(s);
  if (m) return { kind: "spotify-uri", type: m[1][0].toUpperCase() + m[1].slice(1) };
  m = /^(auth0|google-oauth2|github|apple|facebook|twitter|windowslive|linkedin|email|sms|samlp|waad|oidc|adfs)\|[A-Za-z0-9._-]{1,128}$/.exec(s);
  if (m) return { kind: "auth0-user-id", connection: m[1], type: "User" };
  if ((d = decodeRelay(s))) return d;
  if ((d = decodeEsScroll(s))) return d;
  return { kind: "unknown" };
}

// Kinds that are unique across tables (identity can merge entities).
const UNIQUE_KIND = /^(uuid-v[1-8]|uuid-sqlserver-seq|ulid|typeid|ksuid|objectid|firebase-push|cuid1|snowflake.*|prefixed|relay|github-.*|gid|auth0-user-id|aws-arn|spotify-uri|pocketbase)$/;
const TIME_KIND = /^(uuid-v[167]|uuid-sqlserver-seq|ulid|typeid|ksuid|objectid|firebase-push|cuid1|snowflake-.+|prefixed)$/;
function kindFamily(kind) {
  const k = String(kind || "");
  if (/^uuid/.test(k)) return "uuid";
  if (/^snowflake/.test(k) || k === "spanner-bitrev") return "int64";
  if (k === "int") return "int";
  if (/^(relay|github-legacy-node-id|github-node-id|gid)$/.test(k)) return "global-id";
  return k || "unknown";
}

// Human description of a kind (value-free; for reports).
const KIND_TEXT = {
  "uuid-v1": "UUIDv1 (time + node)", "uuid-v6": "UUIDv6 (reordered time + node)", "uuid-v7": "UUIDv7 (Unix ms time + random)", "uuid-v4": "UUIDv4 (random, no time)",
  "uuid-v3": "UUIDv3 (name-based MD5)", "uuid-v5": "UUIDv5 (name-based SHA-1)", "uuid-v8": "UUIDv8 (custom)", "uuid-sqlserver-seq": "SQL Server NEWSEQUENTIALID (byte-swapped v1)",
  ulid: "ULID (48-bit ms + random)", typeid: "TypeID (prefix + UUIDv7)", ksuid: "KSUID (32-bit s since 2014-05-13 + random)", objectid: "MongoDB ObjectId (s + process + counter)", pocketbase: "PocketBase record id (15 random chars)",
  "firebase-push": "Firebase push ID (48-bit ms + random)", cuid1: "cuid v1 (ms + counter + fingerprint)", relay: "Relay global ID (base64 Type:id)",
  "github-legacy-node-id": "GitHub legacy node ID", "github-node-id": "GitHub next-gen node ID", gid: "Shopify-style GID (gid://ns/Type/id)",
  prefixed: "vendor-prefixed ID", int: "integer (sequence / auto-increment candidate)", "spanner-bitrev": "Spanner bit-reversed sequence", "es-scroll": "Elasticsearch scroll ID",
  "aws-arn": "AWS ARN", "spotify-uri": "Spotify URI", "auth0-user-id": "Auth0 user ID (connection|id)", snowflake: "Snowflake-style 64-bit (layout ambiguous)", unknown: "UNKNOWN (no catalog format proven)", mixed: "mixed formats",
};
function kindText(kind) {
  if (KIND_TEXT[kind]) return KIND_TEXT[kind];
  const m = /^snowflake-(.+)$/.exec(String(kind || ""));
  if (m) { const L = SNOWFLAKES.find((x) => x.id === m[1]); return "Snowflake " + m[1] + (L ? " (" + L.source + ")" : ""); }
  const p = /^prefixed:(.+)$/.exec(String(kind || ""));
  if (p) return "prefixed ID (" + p[1] + "_...)";
  return String(kind || "unknown");
}

module.exports = {
  decodeId, decodeUuid, decodeUlid, decodeKsuid, decodeObjectId, decodePushId, decodeCuid1, decodeRelay, decodeGithubNext, decodeGid, decodePrefixed, decodeEsScroll, decodeTypeIdSuffix,
  snowflakeCandidates, decodeSnowflake, solveEpoch, reverse63, isBitReversedSequence, prefixCatalog, kindFamily, kindText,
  SNOWFLAKES, UNIQUE_KIND, TIME_KIND, MIN,
};
