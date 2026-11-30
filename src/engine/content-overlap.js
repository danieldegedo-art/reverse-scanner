"use strict";

// Cross-state text overlap (paywall leak measurement). Runs in the main
// process at the end of a scan over the passes' IN-MEMORY shingle sets and
// returns COUNTS only, which the runner journals as `rs.textOverlap` (so
// replay reproduces the analysis without any text or hashes on disk).
//
// Reference = the subscriber view: the visible text of the session pass that
// looks logged in (the union over its loads). Every other channel is measured
// against it: raw server HTML, post-JS DOM, visible text, hydration blobs,
// JSON-LD articleBody, <noscript>, and every JSON/HTML response body.

const { overlap } = require("../analyzers/content/text");
const { loginVerdict } = require("../model/evidence");

const union = (sets) => { const u = new Set(); for (const s of sets) if (s) for (const x of s) u.add(x); return u; };
const minus = (a, b) => { if (!a) return 0; let n = 0; for (const x of a) if (!b || !b.has(x)) n++; return n; };

function pickReference(passes, raws) {
  const { isSessionPass } = require("../model/evidence");
  const cands = passes.map((p, i) => ({ p, raw: raws[i] })).filter((x) => isSessionPass(x.p, { passes }) && x.raw && x.raw.raw && x.raw.raw.text);
  if (!cands.length) return null;
  const scored = cands.map((x) => {
    const vis = union(x.raw.raw.text.loads.map((l) => l.visible));
    const v = loginVerdict(x.p.evidence.dom);
    return { label: x.p.label, vis, verdict: v.verdict, score: (v.verdict === "logged-in" ? 1e9 : 0) + vis.size };
  }).sort((a, b) => b.score - a.score);
  return scored[0];
}

function measurePass(p, raw, R) {
  const tm = (raw && raw.raw && raw.raw.text) || { loads: [], bodies: new Map() };
  const ev = p.evidence;
  const visibleAll = union(tm.loads.map((l) => l.visible));
  const loads = tm.loads.map((l) => {
    const docInfo = (ev.loads || []).find((x) => x.step === l.step);
    const docId = docInfo && docInfo.document && docInfo.document.requestId;
    const doc = docId ? tm.bodies.get(docId) : null;
    const out = {
      step: l.step,
      visible: { shingles: l.visible.size, overlapRef: R ? overlap(l.visible, R) : null },
      dom: { shingles: l.all.size, overlapRef: R ? overlap(l.all, R) : null, notVisible: minus(l.all, l.visible) },
      rawHtml: null, hydration: null, jsonld: null, noscript: null,
    };
    if (doc) {
      const ch = (set) => ({ shingles: set.size, overlapRef: R ? overlap(set, R) : null, notVisible: minus(set, l.visible), notInDom: minus(set, l.all) });
      out.rawHtml = Object.assign({ requestId: docId }, ch(doc.shingles));
      out.hydration = ch(doc.hydrationShingles);
      out.jsonld = ch(doc.jsonldShingles);
      out.noscript = ch(doc.noscriptShingles);
    } else out.rawHtmlMissing = docId ? "document body not captured" : "no main document recorded for this load";
    return out;
  });
  const apis = [];
  for (const [rid, m] of tm.bodies) {
    if (m.isDocument || !m.shingles || !m.shingles.size) continue;
    apis.push({ requestId: rid, step: m.step, shingles: m.shingles.size, overlapRef: R ? overlap(m.shingles, R) : null, notVisible: minus(m.shingles, visibleAll) });
  }
  apis.sort((a, b) => (b.overlapRef || 0) - (a.overlapRef || 0) || b.shingles - a.shingles);
  return { label: p.label, loads, apis: apis.slice(0, 15), visibleUnion: visibleAll.size, visibleUnionOverlapRef: R ? overlap(visibleAll, R) : null };
}

// passes: [{ label, evidence }], raws: runPass() results (same order).
function computeTextOverlap(passes, raws) {
  const ref = pickReference(passes, raws);
  const R = ref && ref.vis.size ? ref.vis : null;
  return {
    reference: ref ? { label: ref.label, loginVerdict: ref.verdict, shingles: ref.vis.size, usable: !!R } : null,
    passes: passes.map((p, i) => measurePass(p, raws[i], R)),
  };
}

// The page's own advertised alternates (AMP, feeds, print) from a pass's main
// document of load 1: raw absolute URLs, kept in memory for the opt-in
// leak-channel loads.
function advertisedAlternates(pass, raw) {
  const tm = raw && raw.raw && raw.raw.text;
  if (!tm) return [];
  const d = (pass.evidence.loads || []).find((x) => x.step === 1);
  const m = d && d.document && d.document.requestId ? tm.bodies.get(d.document.requestId) : null;
  if (!m || !m.alternates) return [];
  const out = [];
  for (const a of m.alternates) { try { out.push({ kind: a.kind, url: new URL(a.href, m.baseUrl).href }); } catch (e) {} }
  return out;
}

module.exports = { computeTextOverlap, advertisedAlternates };
