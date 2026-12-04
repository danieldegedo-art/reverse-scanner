"use strict";

// Value-provenance fingerprints (v3 M8). At capture time, before redaction,
// the values a request CONSUMES (path segments, query values, anti-CSRF
// headers) and the values a response PRODUCES outside its body (Set-Cookie
// values, Location query values, token headers) are reduced to per-run keyed
// fingerprints - the same HMAC the body shapes use (src/protocols/shapes.js),
// so a value that a response body carried and a later request sent back
// joins on equal fingerprints. Only { at, fp, bits } leave this module: the
// location (a name or a segment index), the keyed fingerprint (meaningless
// without the per-run key, which is never stored) and an entropy bucket.
// Pure.

const crypto = require("crypto");

const MAX = 24;
const BITS = [0, 16, 32, 64, 128];
const bucket = (b) => BITS.slice().reverse().find((x) => b >= x) || 0;

// Rough entropy of a value from its alphabet and length (an upper bound for
// random tokens; IDs from a counter are far below it - callers only trust
// >= 64 bits).
function entropyBits(v) {
  const s = String(v);
  if (!s) return 0;
  // Words (slugs, handles): about 11 bits per word, not per character.
  if (/^[a-z]+([-_.][a-z]+)*$/i.test(s)) return Math.min(64, 11 * s.split(/[-_.]/).length);
  let cs;
  if (/^\d+$/.test(s)) cs = 10;
  else if (/^[0-9a-f]+$/i.test(s)) cs = 16;
  else if (/^[a-z0-9]+$/.test(s) || /^[A-Z0-9]+$/.test(s)) cs = 36;
  else if (/^[A-Za-z0-9]+$/.test(s)) cs = 62;
  else if (/^[A-Za-z0-9_\-]+$/.test(s)) cs = 64;
  else cs = 80;
  // Dashes / separators in UUID-like values carry no entropy.
  const len = s.replace(/[-_.:]/g, "").length;
  return Math.round(len * Math.log2(cs));
}

function makeFp(keyHex) {
  if (!keyHex) return null;
  const key = Buffer.from(String(keyHex), "hex");
  return (s) => crypto.createHmac("sha256", key).update(String(s)).digest("hex").slice(0, 12);
}

// A value worth tracking: not empty, not a common word or tiny number.
function trackable(v) {
  const s = String(v || "");
  if (s.length < 4 || s.length > 512) return false;
  if (/^(true|false|null|undefined|asc|desc|json|html|en|de|fr|on|off|yes|no)$/i.test(s)) return false;
  if (/^\d{1,3}$/.test(s)) return false;
  return true;
}

const CSRF_HEADER = /^(x-csrf-token|x-xsrf-token|x-csrftoken|csrf-token|x-csrf|anti-csrf-token|x-requested-token|requestverificationtoken)$/i;

// Request side: { at: "path:<i>" | "query:<name>" | "header:<name>", fp, bits }
function consumerFps(url, headers, keyHex) {
  const fp = makeFp(keyHex);
  if (!fp) return [];
  const out = [];
  let u = null; try { u = new URL(url); } catch (e) { return out; }
  const segs = u.pathname.split("/");
  for (let i = 1; i < segs.length && out.length < MAX; i++) {
    let v = segs[i]; try { v = decodeURIComponent(v); } catch (e) {}
    // Literal segments ("articles") are fingerprinted too: they only join if a
    // response field produced the same string, which literals never are.
    if (!trackable(v) || /^(api|rest|graphql|v\d+|public|static|assets)$/i.test(v)) continue;
    out.push({ at: "path:" + i, fp: fp(v), bits: bucket(entropyBits(v)) });
  }
  for (const [name, v] of u.searchParams) {
    if (out.length >= MAX) break;
    if (!trackable(v) || !/^[\w.\-[\]]{1,60}$/.test(name)) continue;
    out.push({ at: "query:" + name, fp: fp(v), bits: bucket(entropyBits(v)) });
  }
  for (const [k, v] of Object.entries(headers || {})) {
    if (out.length >= MAX) break;
    if (CSRF_HEADER.test(k) && trackable(v)) out.push({ at: "header:" + k.toLowerCase(), fp: fp(String(v)), bits: bucket(entropyBits(v)) });
  }
  return out;
}

// Response side, outside the body: Set-Cookie values, Location query values,
// token-carrying response headers.
function producerFps(headers, keyHex) {
  const fp = makeFp(keyHex);
  if (!fp) return [];
  const out = [];
  for (const [k, raw] of Object.entries(headers || {})) {
    const n = k.toLowerCase();
    const vals = String(raw == null ? "" : raw).split("\n");
    if (n === "set-cookie") {
      for (const line of vals) {
        const m = /^\s*([^=;\s]{1,80})=([^;]*)/.exec(line);
        if (m && trackable(m[2]) && out.length < MAX) out.push({ at: "set-cookie:" + m[1], fp: fp(m[2]), bits: bucket(entropyBits(m[2])) });
      }
    } else if (n === "location") {
      let u = null; try { u = new URL(vals[0], "https://x.invalid/"); } catch (e) {}
      if (u) for (const [name, v] of u.searchParams) if (trackable(v) && /^[\w.\-]{1,60}$/.test(name) && out.length < MAX) out.push({ at: "location:" + name, fp: fp(v), bits: bucket(entropyBits(v)) });
    } else if (CSRF_HEADER.test(n) && trackable(vals[0]) && out.length < MAX) out.push({ at: "header:" + n, fp: fp(vals[0]), bits: bucket(entropyBits(vals[0])) });
  }
  return out;
}

module.exports = { consumerFps, producerFps, entropyBits, makeFp, CSRF_HEADER };
