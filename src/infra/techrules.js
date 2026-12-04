"use strict";

// Tech-stack engine over rs.techrules/1 (v3 M7, research 04 C3).
//
// Two rule sets, both vendored, pinned and sha256-verified:
//   vendor/infra/techrules-wappalyzer.json  MIT Wappalyzer 6.10.54, converted
//                                           (passive signals only)
//   vendor/infra/techrules-rs.json          own rules: CDN / gateway / runtime
//                                           and behavioural signals
// Signal classes (independent evidence families):
//   A server-set response header   B cookie name        C URL / asset structure
//   D page-world global (spoofable) E DOM / meta        F behavioural (ETag
//   grammar, error envelope, error page, date format)   G infrastructure (IP
//   range, certificate issuer, hostname grammar)
// Scoring: c_k = max conf of the matched signals of class k (/100);
//   P = 1 - prod(1 - c_k). D is capped at 0.45 (never "strong" on its own).
//   CONFIRMED  >= 2 classes with c >= 0.5, at least one of them observed from
//              the network (A, B, C, F, G)
//   INFERRED   P >= 0.5 (implied technologies are INFERRED at most)
//   candidate  otherwise (listed as UNKNOWN, never as present)
//   CONTRADICTED  two detected technologies exclude each other and neither
//              dominates (a 2+-class one keeps its label over a 1-class one,
//              which becomes CONTRADICTED); the conflict is recorded.
// Inputs are value-free observations (kept header values, cookie NAMES,
// redacted URLs, signature ids); every regex runs on capped input.

const vd = require("../shared/vendor-data");

const NETWORK_CLASSES = new Set(["A", "B", "C", "F", "G"]);
const MAX_INPUT = 2048;
const CLASS_NAMES = { A: "response header", B: "cookie name", C: "URL / asset structure", D: "page-world global (page-reported)", E: "DOM / meta", F: "behaviour (ETag, error format, dates)", G: "infrastructure (IP range, certificate, hostname)" };

function compileRe(src) { try { return new RegExp(src, "i"); } catch (e) { return null; } }

// Normalized rule: { tech, cats: [names], implies: [{name, conf}], excludes: [], requires: [], requiresCategory: [], signals: [{ cls, on, key, re, sig, conf, version }] }
function loadRules(opts) {
  const o = opts || {};
  const wap = o.wappalyzer !== undefined ? o.wappalyzer : vd.loadJson("infra/techrules-wappalyzer.json");
  const rs = o.rs !== undefined ? o.rs : vd.loadJson("infra/techrules-rs.json");
  const techs = new Map();
  const catNames = Object.assign({}, (wap && wap.categories) || {}, (rs && rs.categories) || {});
  const get = (name) => { if (!techs.has(name)) techs.set(name, { tech: name, cats: [], implies: [], excludes: [], requires: [], requiresCategory: [], signals: [] }); return techs.get(name); };
  const sources = [];
  if (wap && wap.schema === "rs.techrules/1") {
    sources.push({ id: "wappalyzer", version: (wap.source && wap.source.package) || "wappalyzer", license: "MIT", converted: wap.source && wap.source.converted });
    for (const [name, t] of Object.entries(wap.techs || {})) {
      const r = get(name);
      r.cats = (t.c || []).map((id) => catNames[id] || String(id));
      for (const x of t.i || []) r.implies.push(Array.isArray(x) ? { name: x[0], conf: x[1] } : { name: x, conf: 100 });
      for (const x of t.x || []) r.excludes.push(Array.isArray(x) ? x[0] : x);
      r.requires.push(...(t.r || []));
      r.requiresCategory.push(...(t.rc || []).map((id) => catNames[id] || String(id)));
      for (const s of t.s || []) {
        const [cls, on, key, re, conf, version] = s;
        r.signals.push({ cls, on, key: key || "", src: re, re: re ? compileRe(re) : null, conf: conf != null ? conf : 100, version: version || null, from: "wappalyzer" });
      }
    }
  }
  if (rs && rs.schema === "rs.techrules/1") {
    sources.push({ id: "rs", version: (rs.source && rs.source.date) || null, license: "own" });
    for (const [name, t] of Object.entries(rs.techs || {})) {
      const r = get(name);
      for (const c of t.cats || []) if (!r.cats.includes(c)) r.cats.push(c);
      for (const x of t.implies || []) r.implies.push(typeof x === "string" ? { name: x, conf: 100 } : x);
      r.excludes.push(...(t.excludes || []));
      r.requires.push(...(t.requires || []));
      if (t.layer) r.layer = t.layer;
      for (const s of t.signals || []) r.signals.push({ cls: s.class, on: s.on, key: (s.name || "").toLowerCase(), src: s.re || null, re: s.re ? compileRe(s.re) : null, sig: s.sig || null, conf: s.conf != null ? s.conf : 50, version: s.version || null, from: "rs" });
    }
  }
  // Indexes by input kind.
  const byOn = new Map();
  for (const r of techs.values()) for (const s of r.signals) {
    // Cookie rules keyed by name are presence rules (only names are kept at
    // rest; a value pattern cannot be checked). Name-regex rules (own rules)
    // go to the generic "cookie" list.
    const k = s.on + (s.on === "header" || s.on === "meta" || (s.on === "cookie" && s.key) ? ":" + String(s.key).toLowerCase() : "");
    if (!byOn.has(k)) byOn.set(k, []);
    byOn.get(k).push([r, s]);
  }
  return { techs, byOn, sources, aliases: (rs && rs.aliases) || {}, catNames };
}

let cachedRules = null;
function rules() { if (!cachedRules) cachedRules = loadRules(); return cachedRules; }

// Wappalyzer version template: "\\1", "\\1?a:b".
function applyVersion(tpl, m) {
  if (!tpl || !m) return null;
  let v = String(tpl);
  const tern = /^\\(\d)\?([^:]*):(.*)$/.exec(v);
  if (tern) v = m[+tern[1]] ? tern[2] : tern[3];
  v = v.replace(/\\(\d)/g, (x, d) => m[+d] || "");
  v = v.trim();
  return /^v?\d[\w.-]{0,20}$/.test(v) ? v.replace(/^v/, "") : null;
}

// obs = { headers: [{ name, value, kept, ref }], cookies: [{ name, ref }],
//   scripts: [{ url, ref }], xhr: [{ url, host, ref }], pageUrls: [{ url, ref }],
//   meta: [{ name, value, ref }], issuers: [{ issuer, ref }],
//   sigs: [{ on, sig, ref }] (etag / error / errorPage / dates / edge /
//   gateway / hint / ipProvider / issuer / hostProvider), dom: [{ name, ref,
//   pageReported }] }
function detect(obs, opts) {
  const R = (opts && opts.rules) || rules();
  const o = obs || {};
  const hits = new Map(); // tech -> { classes: {K: {c, ev: [], signals: Set}}, versions: Map }
  const hit = (r, s, ref, version, sourceTag) => {
    let h = hits.get(r.tech);
    if (!h) { h = { rule: r, classes: {}, versions: new Map(), domOnly: new Set() }; hits.set(r.tech, h); }
    const c = Math.min(s.cls === "D" ? 45 : 100, s.conf) / 100;
    const k = h.classes[s.cls] || (h.classes[s.cls] = { c: 0, ev: [], signals: new Set(), sources: new Set() });
    if (c > k.c) k.c = c;
    if (ref && k.ev.length < 6 && !k.ev.some((x) => JSON.stringify(x) === JSON.stringify(ref))) k.ev.push(ref);
    if (k.signals.size < 8) k.signals.add(s.on + (s.key ? ":" + s.key : "") + (s.sig ? "=" + s.sig : ""));
    k.sources.add(sourceTag || "rule");
    if (version) h.versions.set(version, (h.versions.get(version) || 0) + c);
  };
  const run = (key, text, ref, tag) => {
    const list = R.byOn.get(key);
    if (!list) return;
    const t = String(text == null ? "" : text).slice(0, MAX_INPUT);
    for (const [r, s] of list) {
      if (!s.src) { hit(r, s, ref, null, tag); continue; }
      if (!s.re) continue;
      const m = s.re.exec(t);
      if (m) hit(r, s, ref, applyVersion(s.version, m), tag);
    }
  };
  for (const x of (o.headers || []).slice(0, 2000)) {
    const list = R.byOn.get("header:" + String(x.name).toLowerCase());
    if (!list) continue;
    for (const [r, s] of list) {
      if (!s.src) { hit(r, s, x.ref); continue; }
      if (!x.kept || !s.re) continue; // a redacted value only proves presence
      const m = s.re.exec(String(x.value).slice(0, MAX_INPUT));
      if (m) hit(r, s, x.ref, applyVersion(s.version, m));
    }
  }
  for (const x of (o.cookies || []).slice(0, 500)) {
    const n = String(x.name || "").toLowerCase().slice(0, 200);
    for (const [r, s] of R.byOn.get("cookie:" + n) || []) hit(r, s, x.ref);
    for (const [r, s] of R.byOn.get("cookie") || []) if (s.re && s.re.test(n)) hit(r, s, x.ref);
  }
  for (const x of (o.scripts || []).slice(0, 500)) run("scriptSrc", x.url, x.ref);
  for (const x of (o.xhr || []).slice(0, 1000)) run("xhr", x.host || x.url, x.ref);
  for (const x of (o.pageUrls || []).slice(0, 50)) run("url", x.url, x.ref);
  for (const x of (o.meta || []).slice(0, 50)) run("meta:" + String(x.name).toLowerCase(), x.value, x.ref);
  for (const x of (o.issuers || []).slice(0, 50)) run("certIssuer", x.issuer, x.ref);
  for (const x of (o.sigs || []).slice(0, 2000)) {
    for (const [r, s] of R.byOn.get(x.on) || []) if (s.sig === x.sig) hit(r, s, x.ref);
  }
  // DOM / page-world framework names from the existing in-page scans.
  for (const x of (o.dom || []).slice(0, 80)) {
    const name = R.aliases[x.name] || x.name;
    const r = R.techs.get(name) || { tech: name, cats: [], implies: [], excludes: [], requires: [], requiresCategory: [], signals: [] };
    hit(r, { cls: x.pageReported ? "D" : "E", on: x.pageReported ? "global" : "dom", key: "", sig: x.name, conf: x.pageReported ? 45 : 70 }, x.ref, null, "domscan");
  }

  // requires / requiresCategory: drop technologies whose prerequisite is absent.
  const present = () => new Set(hits.keys());
  for (let pass = 0; pass < 2; pass++) {
    const have = present();
    const haveCats = new Set(); for (const t of have) for (const c of (hits.get(t).rule.cats || [])) haveCats.add(c);
    for (const [t, h] of Array.from(hits.entries())) {
      if (h.rule.requires.length && !h.rule.requires.some((x) => have.has(x))) hits.delete(t);
      else if (h.rule.requiresCategory.length && !h.rule.requiresCategory.some((x) => haveCats.has(x))) hits.delete(t);
    }
  }

  // Score.
  const out = new Map();
  for (const [t, h] of hits) {
    const cls = Object.keys(h.classes).sort();
    const P = 1 - cls.reduce((p, k) => p * (1 - h.classes[k].c), 1);
    const strong = cls.filter((k) => h.classes[k].c >= 0.5);
    let label = strong.length >= 2 && strong.some((k) => NETWORK_CLASSES.has(k)) ? "CONFIRMED" : P >= 0.5 ? "INFERRED" : "candidate";
    const versions = Array.from(h.versions.entries()).sort((a, b) => b[1] - a[1]).map((x) => x[0]).slice(0, 4);
    out.set(t, { tech: t, cats: h.rule.cats.slice(0, 4), layer: h.rule.layer || null, label, P: Math.round(P * 100) / 100, strong, classes: Object.fromEntries(cls.map((k) => [k, { c: h.classes[k].c, ev: h.classes[k].ev, signals: Array.from(h.classes[k].signals), domscan: h.classes[k].sources.has("domscan") && h.classes[k].sources.size === 1 }])), versions, impliedBy: [], contradicts: [] });
  }

  // implies (INFERRED at most; an implication never confirms anything).
  for (let depth = 0; depth < 3; depth++) {
    for (const d of Array.from(out.values())) {
      if (d.label === "candidate") continue;
      const r = R.techs.get(d.tech);
      for (const imp of (r && r.implies) || []) {
        const P = Math.round(d.P * 0.9 * (imp.conf / 100) * 100) / 100;
        let e = out.get(imp.name);
        if (!e) { const ir = R.techs.get(imp.name); e = { tech: imp.name, cats: ir ? ir.cats.slice(0, 4) : [], layer: ir ? ir.layer || null : null, label: P >= 0.5 ? "INFERRED" : "candidate", P, strong: [], classes: {}, versions: [], impliedBy: [], contradicts: [], impliedOnly: true }; out.set(imp.name, e); }
        if (!e.impliedBy.includes(d.tech)) e.impliedBy.push(d.tech);
        if (e.impliedOnly && P > e.P) { e.P = P; e.label = P >= 0.5 ? "INFERRED" : "candidate"; }
      }
    }
  }

  // excludes -> CONTRADICTED.
  for (const d of out.values()) {
    if (d.label === "candidate" || d.impliedOnly) continue;
    const r = R.techs.get(d.tech);
    for (const x of (r && r.excludes) || []) {
      const e = out.get(x);
      if (!e || e.label === "candidate" || e.impliedOnly || d.contradicts.includes(x)) continue;
      d.contradicts.push(x); e.contradicts.push(d.tech);
      const sd = d.strong.length, se = e.strong.length;
      if (sd >= 2 && se <= 1) { e.label = "CONTRADICTED"; e.dominatedBy = d.tech; }
      else if (se >= 2 && sd <= 1) { d.label = "CONTRADICTED"; d.dominatedBy = e.tech; }
      else { d.label = "CONTRADICTED"; e.label = "CONTRADICTED"; }
    }
  }
  return Array.from(out.values()).sort((a, b) => rank(a.label) - rank(b.label) || b.P - a.P || a.tech.localeCompare(b.tech));
}
function rank(l) { return { CONFIRMED: 0, CONTRADICTED: 1, INFERRED: 2, candidate: 3 }[l] != null ? { CONFIRMED: 0, CONTRADICTED: 1, INFERRED: 2, candidate: 3 }[l] : 4; }

// Graph claims for one detection (see src/analyzers/infra.js). The engine is
// the gate for CONFIRMED: only then is its strongest network-observed class
// entered as the direct observation (w = 8); otherwise at most three class
// claims of w <= 3 are entered, which fusion keeps below CONFIRMED. Classes
// that the knowledge-graph builder already enters from the DOM scan are not
// repeated.
function claimsFor(d) {
  const cls = Object.keys(d.classes).filter((k) => !d.classes[k].domscan).sort((a, b) => d.classes[b].c - d.classes[a].c || a.localeCompare(b));
  const ev = (k) => d.classes[k].ev.slice(0, 4);
  const claims = [];
  if (d.label === "CONFIRMED") {
    const lead = cls.find((k) => NETWORK_CLASSES.has(k) && d.classes[k].c >= 0.5);
    for (const k of cls) claims.push({ signal: "tech-class-" + k, w: k === lead ? 8 : d.classes[k].c >= 0.5 ? 3 : 1.5, direct: k === lead, ev: ev(k), family: "technology" });
  } else if (d.label === "INFERRED" || d.label === "CONTRADICTED") {
    let strongUsed = false;
    for (const k of cls) {
      if (claims.length >= 3) break;
      const strong = d.classes[k].c >= 0.5 && !strongUsed;
      if (strong) strongUsed = true;
      claims.push({ signal: "tech-class-" + k, w: strong ? 3 : 1.5, direct: NETWORK_CLASSES.has(k), ev: ev(k), family: "technology" });
    }
    if (d.impliedBy.length && claims.length < 2) claims.push({ signal: "implied-by", w: 3, ev: [], family: "technology" });
    if (d.label === "CONTRADICTED") {
      const r = claims.reduce((s, c) => s + c.w, 0) || 3;
      if (!claims.length) claims.push({ signal: "implied-by", w: 3, ev: [], family: "technology" });
      claims.push({ signal: "excluded-by", w: r, against: true, ev: [], family: "technology" });
    }
  }
  return claims;
}

module.exports = { loadRules, rules, detect, claimsFor, applyVersion, CLASS_NAMES, NETWORK_CLASSES };
