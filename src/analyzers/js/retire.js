"use strict";

// Known-vulnerable JavaScript libraries: a pinned retire.js database
// (vendor/retire/jsrepository-v4.json, Apache-2.0; the fetch date is shown in
// the report; never updated during a scan). Extractors used: uri, filename,
// filecontent (with "§§version§§"), hashes (sha1 of the content). "func"
// extractors are evaluated only as plain dotted-property reads in the page
// (see src/collectors/inpage/vendor-probe.js); "ast" extractors are not used.
// Every regex is bounded before use ( .* -> [^\n]{0,2000} ).

const crypto = require("crypto");
const { loadJson, vendorInfo } = require("../../shared/vendor-data");

const VERSION = "[0-9][0-9.a-z_\\-]{0,40}";
let DB = null;
function compile(pat) {
  try {
    const src = String(pat).replace(/§§version§§/g, VERSION).replace(/\.\*\??/g, "[^\\n]{0,2000}").replace(/\.\+\??/g, "[^\\n]{1,2000}");
    return new RegExp(src);
  } catch (e) { return null; }
}
function db() {
  if (DB) return DB;
  const raw = loadJson("retire/jsrepository-v4.json");
  const info = vendorInfo("retire");
  const libs = [];
  for (const [name, l] of Object.entries(raw || {})) {
    if (name === "retire-example" || !l || !l.extractors) continue;
    const ex = l.extractors;
    libs.push({ name, vulns: l.vulnerabilities || [],
      uri: (ex.uri || []).map(compile).filter(Boolean), filename: (ex.filename || []).map(compile).filter(Boolean),
      filecontent: (ex.filecontent || []).map(compile).filter(Boolean), hashes: ex.hashes || {}, func: (ex.func || []).slice(0, 6) });
  }
  DB = { libs, loaded: !!raw, fetched: info ? info.fetched : null, sha256: info ? info.sha256 : null, count: libs.length };
  return DB;
}

function cmpVersion(a, b) {
  const pa = String(a).split(/[.\-+]/), pb = String(b).split(/[.\-+]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i], y = pb[i];
    if (x === undefined) return /^\d+$/.test(y) ? -1 : 1; // 1.0 < 1.0.1 ; 1.0 > 1.0-beta
    if (y === undefined) return /^\d+$/.test(x) ? 1 : -1;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) { const d = parseInt(x, 10) - parseInt(y, 10); if (d) return d < 0 ? -1 : 1; }
    else if (nx !== ny) return nx ? 1 : -1;
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function vulnsFor(name, version) {
  const lib = db().libs.find((l) => l.name === name);
  if (!lib || !version) return [];
  return lib.vulns.filter((v) => (!v.below || cmpVersion(version, v.below) < 0) && (!v.atOrAbove || cmpVersion(version, v.atOrAbove) >= 0)).map((v) => ({
    severity: v.severity || "medium", below: v.below || null, atOrAbove: v.atOrAbove || null,
    cve: ((v.identifiers && v.identifiers.CVE) || []).slice(0, 4), ghsa: (v.identifiers && v.identifiers.githubID) || null,
    summary: String((v.identifiers && v.identifiers.summary) || "").replace(/\s+/g, " ").slice(0, 140), cwe: (v.cwe || []).slice(0, 3),
  }));
}

// { url, content } -> [{ name, version, via }]
function detect(opts) {
  const o = opts || {};
  const found = new Map();
  const put = (name, version, via) => {
    if (!version) return;
    const v = String(version).replace(/(\.(min|slim|prod|production|umd|esm|bundle|pack|debug))+$/i, "").replace(/[.\-_]+$/, "");
    const k = name + "@" + v; if (!found.has(k)) found.set(k, { name, version: v, via }); else if (!found.get(k).via.includes(via)) found.get(k).via += "+" + via;
  };
  const D = db();
  let path = "", file = "";
  try { const u = new URL(o.url || ""); path = u.pathname; file = path.split("/").pop(); } catch (e) {}
  const content = typeof o.content === "string" ? o.content : "";
  const sha1 = content ? crypto.createHash("sha1").update(content).digest("hex") : null;
  const t0 = Date.now();
  for (const lib of D.libs) {
    if (sha1 && lib.hashes[sha1]) put(lib.name, lib.hashes[sha1], "hash");
    for (const re of lib.uri) { const m = path && re.exec(path); if (m) put(lib.name, m[1], "uri"); }
    for (const re of lib.filename) { const m = file && re.exec(file); if (m) put(lib.name, m[1], "filename"); }
    if (content && Date.now() - t0 < (o.maxMs || 2500)) for (const re of lib.filecontent) { const m = re.exec(content); if (m && m[1]) { put(lib.name, m[1], "filecontent"); break; } }
  }
  return Array.from(found.values());
}

// Page-world "func" probes: dotted property paths only (alternatives split
// on ||), never evaluated as code.
function funcProbes() {
  const out = [];
  for (const lib of db().libs) for (const f of lib.func) {
    const m = /^\(?([\w$.|\s]+?)\)?((?:\.[\w$]+)*)$/.exec(String(f).trim());
    if (!m || /require\(/.test(f)) continue;
    const alts = m[1].split("||").map((x) => x.trim()).filter((x) => /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/.test(x));
    for (const a of alts) { const p = (a + (m[2] || "")).replace(/^window\./, ""); if (/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*){0,6}$/.test(p)) out.push({ lib: lib.name, path: p }); }
  }
  return out.slice(0, 200);
}

module.exports = { detect, vulnsFor, cmpVersion, funcProbes, dbInfo: () => { const d = db(); return { loaded: d.loaded, fetched: d.fetched, sha256: d.sha256, libraries: d.count }; } };
