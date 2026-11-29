"use strict";

// Bounded decoding of obfuscated client-side values (never eval).
// Produces decoded artifacts { text, via } that the secret engine rescans with
// the same rules; findings recovered this way are tagged obfuscated-in-client.
//
// Stage 1 (cheap, always): JS/JSON escapes in literals, URL encoding (URLs,
//   cookies, storage values), HTML entities in attribute values.
// Stage 2 (gated base64): only atob(...) / Buffer.from(...,'base64')
//   arguments, values starting with eyJ, or values containing the base64 form
//   of a high-signal prefix.
// Stage 3 (joins): "a"+"b" chains, [..].join(""), String.fromCharCode(...),
//   "..".split("").reverse().join(""), Buffer.from("hex","hex").
// Limits: depth 2 (enforced by the caller), 2 MB decoded and 5,000 decode
// operations per source.

const { unescapeJs } = require("../js/tokenizer");

const MAX_BYTES = 2 * 1024 * 1024, MAX_OPS = 5000;
const B64_LIT = /^[A-Za-z0-9+/_-]{24,65536}={0,2}$/;
// base64 of high-signal prefixes at all three alignments.
const B64_SIGNALS = (() => {
  const out = new Set(["LS0tLS1CRUdJTi"]);
  for (const p of ["sk_live_", "AKIA", "ghp_", "-----BEGIN", "xoxb-", "AIza", "glpat-", "sk-proj-", "sk-ant-"]) {
    for (let k = 0; k < 3; k++) {
      const b = Buffer.from("x".repeat(k) + p).toString("base64").replace(/=+$/, "");
      const skip = Math.ceil((k * 4) / 3) + 1; // drop chars influenced by the pad
      const core = b.slice(skip, b.length - 2);
      if (core.length >= 4) out.add(core);
    }
  }
  return Array.from(out);
})();
const printableShare = (s) => { if (!s) return 0; let p = 0; for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || c > 159) p++; } return p / s.length; };
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#34": '"', "#39": "'", "#x22": '"', "#x27": "'", "#47": "/", "#x2f": "/", "#x2F": "/" };

function b64decode(v) {
  try {
    const t = Buffer.from(v.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf-8");
    return printableShare(t) >= 0.9 ? t : null;
  } catch (e) { return null; }
}

// literals: tokenizer literals (JS) or null (other text). kind: js | url | storage | cookie | html | text
function decodeArtifacts(text, literals, kind) {
  const out = [];
  let bytes = 0, ops = 0;
  const add = (t, via, span) => { if (!t || ops >= MAX_OPS || bytes + t.length > MAX_BYTES) return; ops++; bytes += t.length; out.push({ text: t, via, span: span || null }); };
  const src = String(text || "");

  if (literals) {
    for (let i = 0; i < literals.length && ops < MAX_OPS; i++) {
      const l = literals[i];
      // Stage 1: escapes
      if (l.esc && /\\(u|x|\/|[0-7])/.test(l.v)) { const u = unescapeJs(l.v); if (u !== l.v) add(u, "js-unescape", [l.s, l.e]); }
      // Stage 2: gated base64
      if (B64_LIT.test(l.v)) {
        const before = src.slice(Math.max(0, l.s - 24), l.s);
        const after = src.slice(l.e, l.e + 24);
        const viaAtob = /atob\(\s*["'`]?$/.test(before);
        const viaBuffer = /Buffer\.from\(\s*["'`]?$/.test(before) && /^["'`]?\s*,\s*["'`]base64/.test(after);
        const gated = viaAtob || viaBuffer || /^eyJ/.test(l.v) || B64_SIGNALS.some((sig) => l.v.indexOf(sig) !== -1);
        if (gated) { const d = b64decode(l.v); if (d) add(d, "base64", [l.s, l.e]); }
      }
      // Stage 3: hex via Buffer.from(...,'hex')
      if (/^[0-9a-fA-F]{16,8192}$/.test(l.v) && l.v.length % 2 === 0 && /^["'`]?\s*,\s*["'`]hex/.test(src.slice(l.e, l.e + 12))) {
        try { const t = Buffer.from(l.v, "hex").toString("utf-8"); if (printableShare(t) >= 0.9) add(t, "hex", [l.s, l.e]); } catch (e) {}
      }
      // Stage 3: "a" + "b" + ... chains (up to 8 parts, 200 chars each)
      if (l.v.length <= 200 && !l.tpl) {
        const parts = [l.v]; let j = i, end = l.e;
        while (parts.length < 8 && j + 1 < literals.length) {
          const nx = literals[j + 1];
          const gap = src.slice(end + 1, nx.s - 1);
          if (!/^\s*\+\s*$/.test(gap) || nx.v.length > 200 || nx.tpl) break;
          parts.push(nx.v); end = nx.e; j++;
        }
        if (parts.length >= 2) { add(parts.join(""), "concat", [l.s, end]); i = j; }
      }
    }
    // [..].join("") of string literals; "..".split("").reverse().join("")
    const joinRe = /\[((?:\s*["'][^"'\\\n]{0,200}["']\s*,){1,60}\s*["'][^"'\\\n]{0,200}["']\s*)\]\s*\.join\(\s*["']{2}\s*\)/g; let m;
    while ((m = joinRe.exec(src)) && ops < MAX_OPS) add(m[1].split(/["']\s*,\s*["']/).map((x) => x.replace(/^\s*["']|["']\s*$/g, "")).join(""), "array-join", [m.index, m.index + m[0].length]);
    const revRe = /["']([^"'\\\n]{8,400})["']\s*\.split\(\s*["']{2}\s*\)\s*\.reverse\(\)\s*\.join\(\s*["']{2}\s*\)/g;
    while ((m = revRe.exec(src)) && ops < MAX_OPS) add(m[1].split("").reverse().join(""), "reverse-join", [m.index, m.index + m[0].length]);
    const fccRe = /fromCharCode\(\s*((?:\d{2,3}\s*,\s*){7,511}\d{2,3})\s*\)/g;
    while ((m = fccRe.exec(src)) && ops < MAX_OPS) { const codes = m[1].split(/\s*,\s*/).map(Number); if (codes.every((c) => c >= 32 && c <= 126)) add(String.fromCharCode(...codes), "fromCharCode", [m.index, m.index + m[0].length]); }
    const arrRe = /\[((?:\s*\d{2,3}\s*,){7,511}\s*\d{2,3}\s*)\][\s\S]{0,80}?fromCharCode/g;
    while ((m = arrRe.exec(src)) && ops < MAX_OPS) { const codes = m[1].split(/\s*,\s*/).map(Number); if (codes.every((c) => c >= 32 && c <= 126)) add(String.fromCharCode(...codes), "fromCharCode-array", [m.index, m.index + m[0].length]); }
  }
  // URL decoding for URLs, cookies and storage values.
  if ((kind === "url" || kind === "cookie" || kind === "storage") && /%[0-9A-Fa-f]{2}/.test(src)) { try { add(decodeURIComponent(src), "url-decode", [0, src.length]); } catch (e) {} }
  if ((kind === "storage" || kind === "cookie") && B64_LIT.test(src.trim())) { const d = b64decode(src.trim()); if (d && (/^\s*[{[]/.test(d) || B64_SIGNALS.some((sig) => src.indexOf(sig) !== -1))) add(d, "base64", [0, src.length]); }
  // HTML entities inside attribute values.
  if (kind === "html") {
    const attrRe = /=\s*"([^"]{0,65536}&(?:quot|#34|#x22|amp|#39|apos);[^"]{0,65536})"/g; let m;
    while ((m = attrRe.exec(src)) && ops < MAX_OPS) add(m[1].replace(/&(#x?[0-9a-fA-F]+|[a-z]+);/g, (x, e) => (ENT[e] != null ? ENT[e] : x)), "html-entities", [m.index, m.index + m[0].length]);
  }
  return { artifacts: out, ops, bytes, capped: ops >= MAX_OPS || bytes >= MAX_BYTES };
}

// obfuscator.io-style string arrays: report only, never decode.
function obfuscatorDetected(src) { const m = String(src).match(/\b_0x[0-9a-f]{4,6}\b/g); return !!(m && m.length >= 50); }

module.exports = { decodeArtifacts, obfuscatorDetected, B64_SIGNALS, printableShare };
