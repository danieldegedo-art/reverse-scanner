"use strict";

// Secret findings: every masked hit recorded at ingest (bodies, inline
// scripts, storage values, request URLs/bodies, source maps, lazy chunks),
// deduplicated by pattern + keyed fingerprint across passes and locations,
// then classified by PROVENANCE:
//   own session credential  the fingerprint matches a cookie / storage value /
//                           Authorization header of a SESSION pass -> info,
//                           with where it is stored (XSS-readable or not)
//   third-party script      found only in a non-first-party resource ->
//                           labelled out of scope; public keys dropped
//   embedded                anywhere else (first-party bundle, source map,
//                           guest pass) -> full severity
// JWTs seen in both a guest and a session pass are not user-bound.

const patterns = require("./secrets/patterns");
const { makeFinding } = require("../model/finding");
const { makeFirstParty } = require("./derive");

const ANALYZER = "secrets.patterns@3";
const URL_IN = /(https?:\/\/[^\s"'<>)]+)/;

function collectHits(bundle) {
  const hits = [];
  for (const p of bundle.passes) for (const h of p.evidence.secretHits || []) hits.push(Object.assign({ pass: p.label }, h));
  for (const h of (bundle.sourceMaps && bundle.sourceMaps.hits) || []) hits.push(Object.assign({ pass: (bundle.passes[0] || {}).label }, h));
  return hits;
}

function ownCredIndex(bundle) {
  const own = new Map(), guestOwn = new Map();
  // By pass STATE, so a session token seen on a crawl page or re-scan is still
  // the operator's own credential (it was reported as "embedded" before).
  const { passRole } = require("../model/evidence");
  for (const p of bundle.passes) for (const c of p.evidence.ownCreds || []) {
    const role = passRole(p, bundle);
    const m = role.kind === "leak" ? null : role.state === "session" ? own : guestOwn;
    if (m && !m.has(c.fp)) m.set(c.fp, { where: c.where, pass: p.label });
  }
  return { own, guestOwn };
}

function run(view) {
  const bundle = view.bundle;
  const { passRole } = require("../model/evidence");
  const stateOfLabel = (label) => { const p = bundle.passes.find((x) => x.label === label); return p ? passRole(p, bundle).state : null; };
  const fpHost = makeFirstParty(bundle.scan.target, (bundle.scan.config && bundle.scan.config.scope && bundle.scan.config.scope.extraFirstPartyHosts) || []);
  const { own, guestOwn } = ownCredIndex(bundle);
  const merged = patterns.sortFindings(patterns.dedupe(collectHits(bundle)));
  const out = [];
  let droppedThirdPartyPublic = 0;
  for (const f of merged) {
    const locs = f.locations || [f.source];
    const hosts = locs.map((l) => { const m = URL_IN.exec(String(l)); try { return m ? new URL(m[1]).hostname : null; } catch (e) { return null; } });
    const thirdPartyOnly = hosts.length > 0 && hosts.every((h) => h && !fpHost(h));
    const ownCred = own.get(f.fp);
    let provenance = "embedded", severity = f.severity;
    const tags = (f.tags || []).slice();
    if (ownCred) {
      provenance = "operator's own session credential (" + ownCred.where + ")";
      severity = "info";
      tags.push("own-session-credential");
      if (/localStorage|sessionStorage|readable by page scripts/.test(ownCred.where)) tags.push("readable by page scripts (XSS-exfiltratable)");
    } else if (guestOwn.has(f.fp)) {
      provenance = "the guest browser's own credential (" + guestOwn.get(f.fp).where + ")";
      severity = f.patternId === "jwt" ? "info" : severity;
      tags.push("guest-credential");
    } else if (thirdPartyOnly) {
      if (f.publicByDesign) { droppedThirdPartyPublic++; continue; }
      provenance = "third-party script (out of scope: " + Array.from(new Set(hosts)).slice(0, 3).join(", ") + ")";
      tags.push("third-party / out of scope");
    }
    if (f.patternId === "jwt" && f.passes && f.passes.some((p) => stateOfLabel(p) === "guest") && f.passes.some((p) => stateOfLabel(p) === "session")) tags.push("same token in guest and session: not user-bound");
    if (f.publicByDesign || f.confidence === "informational") tags.push("publicByDesign");
    const conf = f.confidence === "confirmed" ? "confirmed" : f.confidence === "suspected" ? "unverified" : "confirmed";
    out.push({ merged: Object.assign({}, f, { provenance, severity, tags }), finding: makeFinding({
      analyzer: ANALYZER, rule: "secret." + f.patternId, category: "secrets", severity, confidence: conf,
      title: f.label + " in " + f.source + (ownCred ? " [own session credential]" : thirdPartyOnly ? " [third-party]" : ""),
      detail: [f.note, provenance !== "embedded" ? "Provenance: " + provenance + "." : null].filter(Boolean).join(" ") || null,
      passes: f.passes || (f.pass ? [f.pass] : []),
      evidence: [{ t: f.scanLevel ? "map" : "evt", pass: f.pass, id: f.evt != null ? f.evt : f.fp }],
      data: { masked: f.masked, keyName: f.keyName || null, locations: locs, occurrences: f.occurrences || 1, context: f.context || null, score: f.score != null ? f.score : null, mode: f.mode || null, checks: f.checks || [], provenance, decodedVia: f.decodedVia || null, jwt: f.jwt || null, aws: f.aws || null },
      tags, refs: ["CWE-798"], fingerprint: f.patternId + "|" + f.fp,
    }) });
  }
  // Suppressed candidates (counted, never shown).
  const sup = { suppressed: 0, suppressedBy: {}, partialSources: 0, obfuscatorSources: 0 };
  for (const p of bundle.passes) { const s = p.evidence.secretStats; if (!s) continue; sup.suppressed += s.suppressed || 0; sup.partialSources += s.partialSources || 0; sup.obfuscatorSources += s.obfuscatorSources || 0; for (const [k, v] of Object.entries(s.suppressedBy || {})) sup.suppressedBy[k] = (sup.suppressedBy[k] || 0) + v; }
  sup.droppedThirdPartyPublic = droppedThirdPartyPublic;
  return { findings: out.map((x) => x.finding), facts: { secrets: out.map((x) => x.merged), secretStats: sup } };
}

module.exports = { run, collectHits, ANALYZER };
