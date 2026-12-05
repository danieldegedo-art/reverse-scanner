"use strict";

// Evidence index: every evidence reference cited by a finding gets a stable
// number E1..En (in finding order), with a one-line description built from
// the bundle (method + redacted URL + status for requests, event ids, cookie
// names, map URLs). Findings without evidence are NOT DETERMINED claims.

const { redactUrl } = require("../redact/mask");

function describe(ref, reqIndex) {
  if (!ref) return "?";
  if (ref.t === "req") {
    const r = reqIndex.get((ref.pass || "") + "|" + ref.id);
    return r ? (r.method || "GET") + " " + redactUrl(r.url) + "  -> HTTP " + (r.status == null ? "?" : r.status) + " (" + (r.resourceType || "?") + ")" : "request " + ref.id;
  }
  if (ref.t === "cookie") return "cookie '" + ref.id + "'";
  if (ref.t === "map") return "source map / tool-made fetch " + redactUrl(String(ref.id));
  if (ref.t === "evt") return "journal event " + ref.id;
  if (ref.t === "step") return "capture step " + ref.id;
  if (ref.t === "dom") return "DOM scan " + ref.id;
  return ref.t + " " + ref.id;
}

function buildEvidenceIndex(bundle) {
  const reqIndex = new Map();
  for (const p of bundle.passes || []) for (const r of p.evidence.requests || []) reqIndex.set(p.label + "|" + r.requestId, r);
  const index = [], byKey = new Map(), byFinding = new Map();
  for (const f of bundle.findings || []) {
    const ns = [];
    for (const ref of f.evidence || []) {
      if (!ref) continue;
      const key = ref.t + "|" + (ref.pass || "") + "|" + ref.id;
      let n = byKey.get(key);
      if (!n) { n = index.length + 1; byKey.set(key, n); index.push({ n, t: ref.t, pass: ref.pass || null, id: String(ref.id).slice(0, 200), note: ref.note || null, what: describe(ref, reqIndex) }); }
      if (!ns.includes(n)) ns.push(n);
    }
    byFinding.set(f.id, ns);
  }
  return { index, byFinding, cite: (id) => { const ns = byFinding.get(id) || []; return ns.length ? "[" + ns.map((n) => "E" + n).join(",") + "]" : "[no evidence: NOT DETERMINED]"; } };
}

// The one index every report format uses: answer card and gate lifecycle
// first, then Part 0 sentences, then findings (so E-numbers agree across
// the .txt, .html and .md outputs).
function reportEvidenceIndex(bundle) {
  const facts = bundle.facts || {};
  const decoded = facts.decoded || null;
  const claims = require("./gate-section").gateClaims(facts.gate);
  return buildEvidenceIndex({ passes: bundle.passes || [], findings: claims.concat(decoded ? decoded.sentences.map((s) => ({ id: s.id, evidence: s.evidence })) : []).concat(bundle.findings || []) });
}

module.exports = { buildEvidenceIndex, reportEvidenceIndex };
