"use strict";

// Secret scanning engine (M7).
//
// One pass per text with two combined keyword prefilters (case-sensitive
// literal prefixes, case-insensitive provider words), then each rule's regex
// runs only inside windows around its keyword hits: O(N) + O(hits x window),
// so a 40 MB bundle costs about one pass. Every candidate is scored:
//   base      0.95 structural check passed | 0.85 unique prefix | 0.60 provider
//             keyword + charset | 0.35 generic assignment
//   gates     entropy, repetition, placeholders, stopwords, shape exclusions,
//             known public examples (stored as SHA-256 hashes)
//   context   example/sample/demo/... -0.2; secret/private/live/... +0.1;
//             public/publishable/client/site/anon -> public-by-design candidate
//   mode      test/sandbox markers cap severity at medium; public = info
// >= 0.80 confirmed, 0.50-0.79 suspected, below: suppressed (counted only).
// Decoded artifacts (escapes, gated base64, joins, fromCharCode, ...) are
// rescanned up to depth 2 and tagged obfuscated-in-client.
//
// Raw values never leave this module: hits carry masks, keyed fingerprints
// and scrubbed context (plus offsets when the body worker asks for spans).

const { RULES } = require("./catalog");
const U = require("./util");
const K = require("./checks");
const { analyzeJwt } = require("./jwt");
const { decodeArtifacts, obfuscatorDetected } = require("./decode");
const { tokenize } = require("../js/tokenizer");

const BASE = { prefix: 0.85, struct: 0.85, ctx: 0.6, generic: 0.35 };
const SEV = { C: "critical", H: "high", M: "medium", L: "low", I: "info" };
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const WIN_AFTER = { jwt: 14000, jwe: 14000, onepassword: 4500, private_key_b64: 20100, aws_session_token: 2200, gcp_service_account: 4300, google_access_token: 1100, jwk_private: 6200, bearer_literal: 2100, pypi: 1100, gitlab_routable: 400, grafana: 500, google_refresh: 500, basic_auth_literal: 500, vault: 400, jdbc_password: 400, ado_odbc: 500, azure_sas: 600, stripe_secret_key: 300, stripe_secret_test: 300, stripe_publishable_key: 300 };
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const COMPILED = RULES.map((r, i) => Object.assign({}, r, { idx: i, rx: new RegExp(r.re, "g"), base: BASE[r.kind] || 0.6, sevName: SEV[r.sev] || "medium", before: r.before || (r.kind === "ctx" ? 120 : 24), after: WIN_AFTER[r.id] || 700 }));
const KW = new Map(), KWI = new Map();
for (const r of COMPILED) {
  for (const k of r.kw || []) { if (!KW.has(k)) KW.set(k, []); KW.get(k).push(r.idx); }
  for (const k of r.kwi || []) { const lk = k.toLowerCase(); if (!KWI.has(lk)) KWI.set(lk, []); KWI.get(lk).push(r.idx); }
}
const KW_RE = new RegExp(Array.from(KW.keys()).sort((a, b) => b.length - a.length).map(esc).join("|"), "g");
const KWI_RE = new RegExp(Array.from(KWI.keys()).sort((a, b) => b.length - a.length).map(esc).join("|"), "gi");

const GENERIC_KEY_RE = /\b((?:api[_-]?key|apikey|secret(?:[_-]?key)?|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|passwd|password|pwd|db[_-]?pass|encryption[_-]?key|signing[_-]?key|session[_-]?secret|credentials?|creds))\b["'`]?\s{0,3}[:=]\s{0,5}["'`]([^"'`\s]{8,120})["'`]/gi;
const TEST_MARK = /(_test_|test_|sandbox|sdbx|sbox|\$sandbox\$|_TEST-|access-sandbox|-test-)/i;
const CTX_NEG = /\b(example|sample|demo|docs?|mock|fixture|placeholder|lorem|dummy)\b/i;
const CTX_POS = /(secret|private|server|admin|live|prod|signing)/i;
const PUB_KEYNAME = /(public|publishable|client|site|anon)/i;

function randomPart(r, v) {
  for (const k of r.kw || []) if (v.startsWith(k)) return { prefix: k, rest: v.slice(k.length) };
  const m = /^([a-z]{1,8}[_-](?:live|test|v1|pat|proj|api\d*|sk)?[_-]?)/i.exec(v);
  return m && r.kind === "prefix" ? { prefix: m[1], rest: v.slice(m[1].length) } : { prefix: "", rest: v };
}

function looksPlaceholder(v, keyName) {
  if (K.PLACEHOLDER_VALUE.test(v)) return "placeholder value";
  if (K.PLACEHOLDER_SUB.test(v)) return "placeholder text";
  if (keyName && v.toLowerCase() === String(keyName).toLowerCase()) return "value equals key name";
  return null;
}
function shapeExcluded(v, body, idx) {
  if (K.SHAPE_EXCLUDE.some((re) => re.test(v))) return "shape (SRI / date / semver / UUID)";
  if (/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i.test(v) && K.HASH_CONTEXT.test(body.slice(Math.max(0, idx - 40), idx))) return "hash next to hash/commit/version context";
  if (/base64,$/.test(body.slice(Math.max(0, idx - 8), idx))) return "data: URI";
  if (/\s/.test(v)) return "contains whitespace";
  return null;
}
function genericGate(v, keyName) {
  const H = K.shannon(v);
  const symbols = /[^A-Za-z0-9+/=_-]/.test(v);
  if (symbols && /pass|pwd|secret/i.test(keyName || "")) return v.length >= 8 && H >= 2.5 ? null : "low entropy";
  if (/^[0-9a-f]+$/i.test(v)) return v.length >= 32 && H >= 3.0 && /[a-f]/i.test(v) && /\d/.test(v) ? null : "hex too short / low entropy";
  if (v.length < 16 || H < 3.5) return "too short / low entropy (generic gate)";
  if (K.STOP_RE.test(v)) return "contains a common identifier word";
  return null;
}
function repetitive(v) {
  if (v.length >= 8 && K.dominantShare(v) > 0.4) return "one character dominates";
  if (K.hasAscendingRun(v, 6)) return "ascending run";
  if (K.shortPeriod(v, 4)) return "repeats with a short period";
  return null;
}

function score(r, value, body, idx, keyName) {
  const tags = [], checks = [];
  let s = r.base, suppress = null;
  const { prefix, rest } = randomPart(r, value);
  if (K.KNOWN_EXAMPLES.has(K.sha256Hex(value))) return { score: 0, suppress: "known public example", tags: ["known-example"], checks, prefix };
  const ph = looksPlaceholder(rest || value, keyName);
  if (ph && !r.pem) return { score: 0, suppress: ph, tags, checks, prefix };
  if (r.check === "github_crc") { if (K.githubChecksumOk(value)) { s = 0.95; checks.push("CRC32 checksum ok"); } else { s = 0.2; checks.push("CRC32 checksum FAILED"); tags.push("checksum-failed"); } }
  else if (r.check === "npm_crc") { if (K.githubChecksumOk(value)) { s = 0.95; checks.push("CRC32 checksum ok"); } else { s = Math.min(s, 0.6); checks.push("checksum not verified (npm scheme unconfirmed)"); } }
  else if (r.check === "openai_marker" && value.indexOf("T3BlbkFJ") !== -1) { s = 0.95; checks.push("T3BlbkFJ marker"); }
  else if (r.check === "anthropic_suffix" && /AA$/.test(value)) { s = 0.95; checks.push("AA suffix"); }
  if (!r.pem && !r.jwt && r.id !== "gcp_service_account" && r.id !== "putty_key") {
    const H = K.shannon(rest || value);
    if (r.kind === "ctx" || r.kind === "generic") {
      const sh = shapeExcluded(value, body, idx); if (sh) return { score: 0, suppress: sh, tags, checks, prefix };
      const rp = repetitive(rest || value); if (rp) return { score: 0, suppress: rp, tags, checks, prefix };
      if (r.kind === "ctx" && H < (/^[0-9a-f]+$/i.test(rest || value) ? 2.8 : 3.0)) s -= 0.3;
    }
    if (H < 2.5 && (rest || value).length >= 8) s -= 0.4;
  }
  const around = body.slice(Math.max(0, idx - 60), Math.min(body.length, idx + value.length + 60)).replace(value, " ");
  if (CTX_NEG.test(around)) { s -= 0.2; tags.push("example-context"); }
  if (CTX_POS.test(around) || (keyName && CTX_POS.test(keyName))) s += 0.1;
  return { score: Math.max(0, Math.min(1, s)), suppress, tags, checks, prefix };
}

function prefilterWindows(body) {
  const wins = new Map(); // rule idx -> [[s,e],...]
  const push = (ri, at) => { const r = COMPILED[ri]; const w = [Math.max(0, at - r.before), Math.min(body.length, at + r.after)]; if (!wins.has(ri)) wins.set(ri, []); wins.get(ri).push(w); };
  let m, n = 0;
  KW_RE.lastIndex = 0;
  while ((m = KW_RE.exec(body)) && n++ < 500000) for (const ri of KW.get(m[0])) push(ri, m.index);
  KWI_RE.lastIndex = 0; n = 0;
  while ((m = KWI_RE.exec(body)) && n++ < 200000) for (const ri of KWI.get(m[0].toLowerCase()) || []) push(ri, m.index);
  for (const [ri, ws] of wins) {
    ws.sort((a, b) => a[0] - b[0]);
    const merged = [];
    for (const w of ws) { const last = merged[merged.length - 1]; if (last && w[0] <= last[1]) last[1] = Math.max(last[1], w[1]); else merged.push(w.slice()); }
    wins.set(ri, merged);
  }
  return wins;
}

function makeHit(r, value, idx, body, source, keyName, sc, withSpans, extra) {
  const v = r.pem ? value : value;
  const publicP = r.pub === "P" || (sc.publicCandidate && r.pub !== "-");
  const testMode = TEST_MARK.test(value) || TEST_MARK.test(body.slice(Math.max(0, idx - 30), idx));
  let severity = r.sevName;
  if (testMode && SEV_RANK[severity] < SEV_RANK.medium) severity = "medium";
  if (publicP) severity = "info";
  let confidence = sc.score >= 0.8 ? "confirmed" : "suspected";
  if (sc.tags.includes("checksum-failed")) { confidence = "informational"; severity = "info"; }
  if (publicP) confidence = "informational";
  const masked = r.pem ? "(PEM block, " + v.length + " chars)" : sc.prefix ? sc.prefix + "… (len=" + v.length + ")" : U.maskValue(v);
  const h = Object.assign({
    patternId: r.id, label: r.label || r.id, severity, confidence, publicByDesign: !!publicP, note: null, source,
    fp: U.fingerprint(v), masked, keyName: keyName || null, context: r.pem ? r.label : U.safeContext(body, idx, v, keyName),
    score: Math.round(sc.score * 100) / 100, mode: testMode ? "test" : publicP ? "public" : "live/unknown", checks: sc.checks, tags: sc.tags.slice(), rule: r.kind,
  }, extra || {});
  if (r.pub === "P*") h.tags.push("public-by-design depends on configuration");
  if (withSpans) h.span = [idx, idx + v.length];
  return h;
}

// opts: { spans, stats (object, filled), kind: js|html|json|url|storage|cookie|text, tokens, depth, maxMs, via }
function scan(text, source, opts) {
  const o = opts || {};
  const stats = o.stats || {};
  stats.suppressed = stats.suppressed || 0; stats.suppressedBy = stats.suppressedBy || {};
  const t0 = Date.now(), maxMs = o.maxMs || 3000;
  const body = text.length > 40 * 1024 * 1024 ? text.slice(0, 40 * 1024 * 1024) : text;
  const hits = [];
  const seen = new Set();
  const suppressed = (why) => { stats.suppressed++; stats.suppressedBy[why] = (stats.suppressedBy[why] || 0) + 1; };
  const wins = prefilterWindows(body);
  for (const [ri, ws] of wins) {
    const r = COMPILED[ri];
    let count = 0;
    for (const [ws0, we0] of ws) {
      if (Date.now() - t0 > maxMs) { stats.partial = true; break; }
      let wsS = ws0, wsE = we0;
      const slice = body.slice(wsS, wsE);
      r.rx.lastIndex = 0;
      let m;
      while ((m = r.rx.exec(slice)) !== null) {
        if (m[0].length === 0) { r.rx.lastIndex++; continue; }
        let value = r.g ? m[r.g] : m[0];
        if (!value) continue;
        let idx = wsS + (r.g ? m.index + m[0].indexOf(value) : m.index);
        // A match touching the window end may be truncated: re-match wider.
        if (wsS + m.index + m[0].length >= wsE - 1 && wsE < body.length) {
          const re2 = new RegExp(r.re, "y"); re2.lastIndex = wsS + m.index;
          const m2 = re2.exec(body); if (m2) { value = r.g ? m2[r.g] : m2[0]; idx = r.g ? m2.index + m2[0].indexOf(value) : m2.index; }
        }
        const key = r.idx + ":" + idx;
        if (seen.has(key)) continue; seen.add(key);
        if (r.pem) {
          const endAt = body.indexOf("-----END", idx + value.length);
          if (endAt !== -1 && endAt - idx < 16384) { const close = body.indexOf("-----", endAt + 8); value = body.slice(idx, close !== -1 ? close + 5 : endAt + 8); }
        }
        const keyName = U.nearbyKeyName(body, idx);
        const sc = score(r, value, body, idx, keyName);
        if (keyName && PUB_KEYNAME.test(keyName) && r.pub !== "-") sc.publicCandidate = true;
        if (sc.suppress || sc.score < 0.5) { if (!sc.tags.includes("checksum-failed")) { suppressed(sc.suppress || "score below 0.50"); continue; } }
        const extra = {};
        if (r.jwt) {
          const j = analyzeJwt(value);
          if (j.ok) {
            extra.jwt = j;
            if (j.flags.some((f) => /^unsigned/.test(f))) extra.severityOverride = "high";
            if (j.supabaseRole === "service_role") extra.severityOverride = "critical";
            if (j.supabaseRole === "anon") extra.publicOverride = true;
          }
        }
        if (r.aws) {
          const acct = K.awsAccountId(value);
          const can = K.canaryAccounts();
          extra.aws = { account: acct ? K.maskAccount(acct) : null, honeytoken: acct && can.thinkst.has(acct) ? "Thinkst canarytoken" : acct && can.lookalike.has(acct) ? "canary look-alike" : null, honeytokenListLoaded: can.loaded };
          const after = body.slice(idx + value.length, idx + value.length + 400);
          const sec = /[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/.exec(after);
          if (sec && K.shannon(sec[0]) >= 4) extra.secretNearby = true;
        }
        if (r.basic) {
          try { const d = Buffer.from(value, "base64").toString("utf-8"); const i = d.indexOf(":"); extra.note = i > 0 ? "decodes to user:password (user present, password length " + (d.length - i - 1) + ")" : "does not decode to user:password"; } catch (e) {}
        }
        const h = makeHit(r, value, idx, body, source, keyName, sc, o.spans, extra.jwt || extra.aws ? { jwt: extra.jwt, aws: extra.aws } : null);
        if (extra.note) h.note = extra.note;
        if (extra.severityOverride && SEV_RANK[extra.severityOverride] < SEV_RANK[h.severity] && h.mode !== "test") h.severity = extra.severityOverride;
        if (extra.publicOverride) { h.publicByDesign = true; h.severity = "info"; h.confidence = "informational"; }
        if (extra.secretNearby && h.mode !== "test") { h.severity = "critical"; h.tags.push("secret access key nearby"); }
        if (extra.aws && extra.aws.honeytoken) h.tags.push("likely honeytoken (" + extra.aws.honeytoken + ")");
        if (r.id === "jwt") h.note = "May be the operator's own session token (expected) or an embedded token; provenance below.";
        if (o.via) { h.tags.push("obfuscated-in-client"); h.decodedVia = o.via; }
        hits.push(h);
        if (++count >= 25) break;
      }
      if (count >= 25) break;
    }
  }

  // Generic keyword assignments (gated).
  GENERIC_KEY_RE.lastIndex = 0;
  let g, gcount = 0;
  const generic = { id: "generic_assignment", kind: "generic", base: BASE.generic, sevName: "medium", pub: "-", kw: [] };
  while ((g = GENERIC_KEY_RE.exec(body)) !== null && gcount < 40) {
    const keyName = g[1], value = g[2];
    const vfp = U.fingerprint(value);
    if (hits.some((f) => f.fp === vfp)) continue;
    const vi = g.index + g[0].lastIndexOf(value);
    const gate = genericGate(value, keyName) || looksPlaceholder(value, keyName) || shapeExcluded(value, body, vi);
    if (gate) { suppressed(gate); continue; }
    const sc = score(generic, value, body, vi, keyName);
    if (sc.suppress) { suppressed(sc.suppress); continue; }
    sc.score += 0.2 + (/pass|pwd|secret|private/i.test(keyName) ? 0.1 : 0);
    if (sc.score < 0.5) { suppressed("score below 0.50"); continue; }
    sc.score = Math.min(sc.score, 0.79);
    const h = makeHit(generic, value, vi, body, source, keyName, sc, o.spans);
    h.label = 'Possible secret assigned to "' + keyName + '"';
    h.severity = /password|secret|private/i.test(keyName) ? "high" : "medium";
    if (h.mode === "test" && SEV_RANK[h.severity] < SEV_RANK.medium) h.severity = "medium";
    if (PUB_KEYNAME.test(keyName)) { h.publicByDesign = false; h.tags.push("public-by-design candidate (key name)"); }
    h.note = "Generic keyword match - verify whether this value is actually sensitive.";
    if (o.via) { h.tags.push("obfuscated-in-client"); h.decodedVia = o.via; }
    hits.push(h); gcount++;
  }

  // Decoded artifacts (depth <= 2).
  const depth = o.depth || 0;
  if (depth < 2 && o.kind && o.kind !== "none") {
    let tokens = o.tokens;
    if (!tokens && o.kind === "js") tokens = tokenize(body, { maxLiterals: 100000 });
    const d = decodeArtifacts(body, tokens ? tokens.literals : null, o.kind);
    stats.decodeOps = (stats.decodeOps || 0) + d.ops; if (d.capped) stats.decodeCapped = true;
    for (const a of d.artifacts) {
      const sub = scan(a.text, source, { stats, kind: /^\s*[{[]/.test(a.text) ? "json" : "none", depth: depth + 1, via: (o.via ? o.via + "->" : "") + a.via, maxMs: 500 });
      // The decoded value's span is the encoded source range, so stored copies
      // scrub the obfuscated form too.
      for (const h of sub) { if (hits.some((x) => x.fp === h.fp)) continue; delete h.span; if (o.spans && depth === 0 && a.span) h.span = a.span.slice(); hits.push(h); }
    }
    if (o.kind === "js" && obfuscatorDetected(body)) stats.obfuscator = true;
  }
  stats.ms = (stats.ms || 0) + (Date.now() - t0);
  return collapseByValue(hits);
}

// One finding per value fingerprint: the most specific rule wins, the other
// rule ids are kept in alsoMatched.
const SPEC = { prefix: 0, struct: 0, ctx: 1, generic: 2 };
function collapseByValue(hits) {
  const best = new Map();
  for (const h of hits) {
    const prev = best.get(h.fp);
    if (!prev) { best.set(h.fp, h); continue; }
    const better = (SPEC[h.rule] ?? 3) < (SPEC[prev.rule] ?? 3) || ((SPEC[h.rule] ?? 3) === (SPEC[prev.rule] ?? 3) && (h.score || 0) > (prev.score || 0));
    const keep = better ? h : prev, drop = better ? prev : h;
    keep.alsoMatched = Array.from(new Set((keep.alsoMatched || []).concat(drop.patternId, drop.alsoMatched || []))).filter((x) => x !== keep.patternId);
    best.set(h.fp, keep);
  }
  return Array.from(best.values());
}

module.exports = { scan, COMPILED, KW_RE, KWI_RE, score, genericGate };
