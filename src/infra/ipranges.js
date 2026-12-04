"use strict";

// Provider IP ranges (v3 M7): build a compact, non-overlapping interval table
// from published CIDR lists, and look addresses up in it.
//
// Table format (vendor/infra/ipranges.json, "rs.ipranges/1"):
//   { schema, generated, sources: [{ id, provider, url, fetched, kind, ... }],
//     labels: ["aws|EC2|eu-central-1|0", ...]   provider|service|region|sourceIndex
//     v4: base64(Uint32LE [start, end, label] * n)
//     v6: base64(Uint32LE [s0, s1, e0, e1, label] * n) }   top 64 bits only
// (provider ranges are /64 or shorter; a longer one widens to its /64).
// Intervals are sorted, disjoint, and adjacent intervals with the same label
// are merged. CIDR blocks are laminar (nested or disjoint), so a sweep with a
// stack flattens them with "most specific prefix wins"; on an identical
// block the higher-priority label wins (a named service beats a generic
// one, a published range beats an ASN-derived one).
//
// Lookup is a binary search: about 0.1 us per address. Nothing here touches
// the network; the maintainer tool (tools/update-vendor.js) builds the table.

const SCHEMA = "rs.ipranges/1";

// ---------------------------------------------------------------- parsing
function parseV4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s));
  if (!m) return null;
  let n = 0;
  for (let i = 1; i <= 4; i++) { const o = +m[i]; if (o > 255) return null; n = n * 256 + o; }
  return n;
}

// IPv6 text -> 4 x uint32 (array of Numbers), or null. Accepts "::",
// embedded IPv4 tails and a zone suffix (dropped).
function parseV6(s) {
  let t = String(s).trim().replace(/^\[|\]$/g, "").replace(/%.*$/, "").toLowerCase();
  if (!/^[0-9a-f:.]{2,45}$/.test(t) || t.indexOf(":") === -1) return null;
  let tail = [];
  const lastColon = t.lastIndexOf(":");
  const lastPart = t.slice(lastColon + 1);
  if (lastPart.indexOf(".") !== -1) {
    const v4 = parseV4(lastPart);
    if (v4 == null) return null;
    tail = [(v4 >>> 16) & 0xffff, v4 & 0xffff];
    t = t.slice(0, lastColon + 1);
    if (!t.endsWith("::")) t = t.slice(0, -1);
  }
  const halves = t.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const back = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const need = 8 - tail.length;
  let groups = head;
  if (halves.length === 2) {
    const fill = need - head.length - back.length;
    if (fill < 1) return null;
    groups = head.concat(new Array(fill).fill("0"), back);
  }
  if (groups.length !== need) return null;
  const all = groups.map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)).concat(tail);
  if (all.some((x) => !Number.isFinite(x))) return null;
  return [0, 1, 2, 3].map((i) => (all[2 * i] * 65536 + all[2 * i + 1]) >>> 0);
}

// { v: 4, n } | { v: 6, w: [4 words] } | null. IPv4-mapped IPv6 becomes v4.
function parseIp(s) {
  const str = String(s || "").trim();
  const v4 = parseV4(str);
  if (v4 != null) return { v: 4, n: v4 };
  const w = parseV6(str);
  if (!w) return null;
  if (w[0] === 0 && w[1] === 0 && w[2] === 0xffff) return { v: 4, n: w[3] };
  return { v: 6, w };
}

function v4ToText(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."); }
function v6ToText(w) {
  const g = []; for (const x of w) g.push((x >>> 16) & 0xffff, x & 0xffff);
  // RFC 5952: compress the longest run (>= 2) of zero groups.
  let best = -1, bestLen = 1;
  for (let i = 0; i < 8;) { if (g[i] !== 0) { i++; continue; } let j = i; while (j < 8 && g[j] === 0) j++; if (j - i > bestLen) { best = i; bestLen = j - i; } i = j; }
  const hex = g.map((x) => x.toString(16));
  if (best < 0) return hex.join(":");
  return hex.slice(0, best).join(":") + "::" + hex.slice(best + bestLen).join(":");
}

// CIDR -> { v, start, end } (v4: Numbers; v6: BigInt), or null.
function cidrRange(cidr) {
  const m = /^([^/\s]+)\/(\d{1,3})$/.exec(String(cidr || "").trim());
  if (!m) return null;
  const len = +m[2];
  const ip = parseIp(m[1]);
  if (!ip) return null;
  if (ip.v === 4 && !/:/.test(m[1])) {
    if (len > 32) return null;
    const size = Math.pow(2, 32 - len);
    const start = Math.floor(ip.n / size) * size;
    return { v: 4, len, start, end: start + size - 1 };
  }
  if (len > 128) return null;
  const w = ip.v === 4 ? [0, 0, 0xffff, ip.n] : ip.w;
  let big = 0n; for (const x of w) big = (big << 32n) | BigInt(x >>> 0);
  const size = 1n << BigInt(128 - len);
  const start = (big / size) * size;
  return { v: 6, len, start, end: start + size - 1n };
}

// ---------------------------------------------------------------- building
// entries: [{ cidr, label, priority }] (priority: higher wins on an identical
// block). Returns { v4: [[start, end, label]], v6: [[startBig, endBig, label]] }.
function flatten(entries) {
  const by = { 4: new Map(), 6: new Map() };
  let bad = 0;
  for (const e of entries) {
    const r = cidrRange(e.cidr);
    if (!r) { bad++; continue; }
    const key = String(r.start) + "/" + r.len;
    const prev = by[r.v].get(key);
    if (!prev || (e.priority || 0) > prev.priority || ((e.priority || 0) === prev.priority && e.label < prev.label)) by[r.v].set(key, { start: r.start, end: r.end, len: r.len, label: e.label, priority: e.priority || 0 });
  }
  const sweep = (blocks, one) => {
    blocks.sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.len - b.len));
    const out = [];
    const emit = (from, to, label) => {
      if (from > to) return;
      const last = out[out.length - 1];
      if (last && last[2] === label && last[1] + one === from) last[1] = to;
      else out.push([from, to, label]);
    };
    const stack = [];
    let cursor = null;
    const closeUntil = (limit) => {
      while (stack.length && (limit == null || stack[stack.length - 1].end < limit)) {
        const top = stack.pop();
        emit(cursor, top.end, top.label);
        cursor = top.end + one;
      }
    };
    for (const b of blocks) {
      closeUntil(b.start);
      if (stack.length) emit(cursor, b.start - one, stack[stack.length - 1].label);
      cursor = b.start;
      stack.push(b);
    }
    closeUntil(null);
    return out;
  };
  return { v4: sweep(Array.from(by[4].values()), 1), v6: sweep(Array.from(by[6].values()), 1n), bad };
}

function encodeTable(flat, labels, meta) {
  const v4 = new Uint32Array(flat.v4.length * 3);
  flat.v4.forEach((x, i) => { v4[i * 3] = x[0]; v4[i * 3 + 1] = x[1]; v4[i * 3 + 2] = x[2]; });
  // IPv6 at /64 granularity; re-merge intervals that touch after truncation.
  const top = (big) => big >> 64n;
  const six = [];
  for (const x of flat.v6) {
    const s = top(x[0]), e = top(x[1]), last = six[six.length - 1];
    if (last && last[2] === x[2] && last[1] + 1n >= s) { if (e > last[1]) last[1] = e; }
    else if (last && last[1] >= s) { if (e > last[1]) six.push([last[1] + 1n, e, x[2]]); }
    else six.push([s, e, x[2]]);
  }
  const v6 = new Uint32Array(six.length * 5);
  const words = (big) => [Number((big >> 32n) & 0xffffffffn), Number(big & 0xffffffffn)];
  six.forEach((x, i) => { const s = words(x[0]), e = words(x[1]); v6[i * 5] = s[0]; v6[i * 5 + 1] = s[1]; v6[i * 5 + 2] = e[0]; v6[i * 5 + 3] = e[1]; v6[i * 5 + 4] = x[2]; });
  const b64 = (u32) => Buffer.from(u32.buffer, u32.byteOffset, u32.byteLength).toString("base64");
  return Object.assign({ schema: SCHEMA }, meta || {}, { labels, counts: { v4: flat.v4.length, v6: six.length }, v4: b64(v4), v6: b64(v6) });
}

// ---------------------------------------------------------------- lookup
function decodeTable(json) {
  if (!json || json.schema !== SCHEMA) return null;
  const u32 = (b64) => { const buf = Buffer.from(String(b64 || ""), "base64"); const a = new Uint32Array(buf.length / 4); for (let i = 0; i < a.length; i++) a[i] = buf.readUInt32LE(i * 4); return a; };
  return { v4: u32(json.v4), v6: u32(json.v6), labels: json.labels || [], sources: json.sources || [], generated: json.generated || null };
}

function cmp6(a, ai, w) { for (let k = 0; k < 2; k++) { const x = a[ai + k], y = w[k] >>> 0; if (x !== y) return x < y ? -1 : 1; } return 0; }

// -> label index or -1
function find(table, ip) {
  if (!table || !ip) return -1;
  if (ip.v === 4) {
    const a = table.v4; let lo = 0, hi = a.length / 3 - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1, s = a[mid * 3], e = a[mid * 3 + 1];
      if (ip.n < s) hi = mid - 1; else if (ip.n > e) lo = mid + 1; else return a[mid * 3 + 2];
    }
    return -1;
  }
  const a = table.v6; let lo = 0, hi = a.length / 5 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cmp6(a, mid * 5, ip.w) > 0) hi = mid - 1; else if (cmp6(a, mid * 5 + 2, ip.w) < 0) lo = mid + 1; else return a[mid * 5 + 4];
  }
  return -1;
}

// { provider, service, region, source } | null
function lookup(table, ipText) {
  const ip = typeof ipText === "string" ? parseIp(ipText) : ipText;
  const i = find(table, ip);
  if (i < 0) return null;
  const [provider, service, region, src] = String(table.labels[i] || "").split("|");
  const source = table.sources[+src] || null;
  return { provider, service: service || null, region: region || null, kind: source ? source.kind : null, sourceId: source ? source.id : null, fetched: source ? source.fetched : null };
}

// Loopback, private, link-local, CGNAT, unique-local: never a server's public address.
function isPrivate(ipText) {
  const ip = typeof ipText === "string" ? parseIp(ipText) : ipText;
  if (!ip) return false;
  if (ip.v === 4) {
    const n = ip.n, a = n >>> 24, b = (n >>> 16) & 255;
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  const w0 = ip.w[0] >>> 16;
  return (ip.w[0] === 0 && ip.w[1] === 0 && ip.w[2] === 0 && ip.w[3] <= 1) || (w0 & 0xfe00) === 0xfc00 || (w0 & 0xffc0) === 0xfe80;
}

// /24 (IPv4) or /48 (IPv6) network of an address, as text.
function prefixOf(ipText) {
  const ip = typeof ipText === "string" ? parseIp(ipText) : ipText;
  if (!ip) return null;
  if (ip.v === 4) return v4ToText(ip.n & 0xffffff00) + "/24";
  return v6ToText([ip.w[0], ip.w[1] & 0xffff0000, 0, 0]) + "/48";
}

// Lazily loaded vendored table (verified by sha256 in vendor-data).
let cached;
function vendoredTable() {
  if (cached !== undefined) return cached;
  try { cached = decodeTable(require("../shared/vendor-data").loadJson("infra/ipranges.json")); } catch (e) { cached = null; }
  return cached;
}

// Server address as it may be kept at rest (research decision 7): the full
// address only when it is in a published provider range (an infrastructure
// fact, not a person's line); otherwise only its /24 or /48 network.
function publishServerIp(ipText, table) {
  const s = String(ipText || "").trim();
  if (!s) return s;
  const ip = parseIp(s);
  if (!ip) return "[REDACTED:ip:len=" + s.length + "]";
  const t = table === undefined ? vendoredTable() : table;
  if (!isPrivate(ip) && t && find(t, ip) >= 0) return ip.v === 4 ? v4ToText(ip.n) : s.replace(/^\[|\]$/g, "");
  return prefixOf(ip);
}

module.exports = { SCHEMA, parseIp, parseV4, parseV6, cidrRange, flatten, encodeTable, decodeTable, lookup, find, isPrivate, prefixOf, publishServerIp, vendoredTable, v4ToText, v6ToText };
