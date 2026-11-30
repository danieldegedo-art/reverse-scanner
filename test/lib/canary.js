"use strict";

// Canary registry and sweep (v3 M0d). Unique fake personal data and secrets
// are planted in every channel a fixture page can use; after a scan, every
// file the app wrote (gunzipped), its stdout/stderr and progress stream are
// searched for every canary in 12 encodings. Any hit is a redaction bug.
//
// Values are assembled at runtime (GitHub push protection blocks
// secret-shaped literals in the repository).

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");

function luhnComplete(prefix15) {
  // Append the check digit that makes a 16-digit Luhn-valid number.
  for (let d = 0; d <= 9; d++) {
    const s = prefix15 + d;
    let sum = 0, alt = false;
    for (let i = s.length - 1; i >= 0; i--) { let n = s.charCodeAt(i) - 48; if (alt) { n *= 2; if (n > 9) n -= 9; } sum += n; alt = !alt; }
    if (sum % 10 === 0) return s;
  }
  return null;
}
function ibanWithCheck(country, bban) {
  // ISO 13616 mod-97 check digits.
  const r = bban + country + "00";
  let m = 0;
  for (const ch of r) { const c = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch; for (const dg of c) m = (m * 10 + (dg.charCodeAt(0) - 48)) % 97; }
  return country + String(98 - m).padStart(2, "0") + bban;
}
const J = (...p) => p.join("");
const b64url = (s) => Buffer.from(s).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

// Deterministic per test file (so failures are reproducible).
function makeCanaries(tag) {
  const t = String(tag || "q7").replace(/[^a-z0-9]/gi, "").slice(0, 6).toLowerCase();
  return {
    email: "qv.canary." + t + "x91@canary-mail.test",
    shortEmail: "c" + t.slice(0, 1) + "@cx.io",
    handle: "@qcanary" + t,
    username: "quillonv" + t,
    personName: "Quillon Vardema",
    card: luhnComplete("400077412093" + "155"),
    iban: ibanWithCheck("DE", "370400440532099" + "999"),
    phone: "+1415555" + "0" + "1" + "9" + "7",
    uuid7: "0190a8b2-7c4e-7d21-9f3a-" + "5e6f" + t.padEnd(8, "0").slice(0, 8),
    objectId: "65f1c2d3e4f5a6b7c8d9" + "e0f1",
    jwt: J("eyJ", b64url('{"alg":"HS256","typ":"JWT"}').slice(3), ".", b64url('{"sub":"canary-' + t + '","plan":"pro"}'), ".", "c2lnbmF0dXJlLWNhbmFyeS0x"),
    search: "canary hernia diagnosis " + t,
    stripeKey: J("sk", "_live_", "CANARY" + t.toUpperCase().padEnd(6, "X") + "aaaa2222bbbb3333"),
    article: "The quiet heron counted seventeen silver lanterns beside the frozen canal before dawn " + t,
  };
}

// Encodings a leaked value could appear in.
function variants(v) {
  const s = String(v);
  const out = new Set([s, s.toLowerCase(), s.toUpperCase()]);
  try { out.add(encodeURIComponent(s)); out.add(encodeURI(s)); out.add(encodeURIComponent(s).replace(/%20/g, "+")); } catch (e) {}
  out.add(JSON.stringify(s).slice(1, -1));
  out.add(s.replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).replace(/[@.]/g, (c) => "\\u00" + c.charCodeAt(0).toString(16)));
  out.add(s.replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";"));
  const b = Buffer.from(s).toString("base64");
  out.add(b.replace(/=+$/, "")); out.add(b.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"));
  out.add(Buffer.from(s).toString("hex"));
  if (/^\+?[\d\s-]+$/.test(s)) out.add(s.replace(/\D/g, ""));
  return Array.from(out).filter((x) => x && x.length >= 6);
}

// 6-word shingles of a sentence (article text is swept by shingle).
function shingles(text, n) {
  const w = String(text).toLowerCase().split(/\s+/).filter(Boolean);
  const out = [];
  for (let i = 0; i + (n || 6) <= w.length; i++) out.push(w.slice(i, i + (n || 6)).join(" "));
  return out;
}

function allFiles(dir) {
  const out = [];
  if (!dir || !fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...allFiles(p)); else out.push(p);
  }
  return out;
}
function readAny(f) {
  let b = fs.readFileSync(f);
  if (/\.gz$/.test(f)) { try { b = zlib.gunzipSync(b); } catch (e) {} }
  return b.toString("latin1") + "\n" + b.toString("utf-8");
}

// Sweep files + extra texts. Returns [{ canary, variant, where }].
// `skip(name, file)` may exempt a canary from a file (e.g. a value the
// operator typed into the session store on purpose).
function sweep({ canaries, dirs, texts, skip }) {
  const hits = [];
  const needles = [];
  for (const [name, value] of Object.entries(canaries)) {
    const vs = name === "article" ? shingles(value, 6) : variants(value);
    for (const v of vs) needles.push({ name, v });
  }
  const check = (text, where) => {
    const lower = text.toLowerCase();
    for (const n of needles) {
      if (skip && skip(n.name, where)) continue;
      if (text.includes(n.v) || (n.name === "article" && lower.includes(n.v))) hits.push({ canary: n.name, variant: n.v.slice(0, 40), where });
    }
  };
  for (const d of dirs || []) for (const f of allFiles(d)) {
    if (/\.(jpe?g|png)$/i.test(f)) continue; // pixels are checked by policy (session screenshots off), not by string search
    check(readAny(f), f);
  }
  for (const [where, text] of Object.entries(texts || {})) check(String(text || ""), where);
  return hits;
}

module.exports = { makeCanaries, variants, shingles, sweep, allFiles, luhnComplete, ibanWithCheck };
