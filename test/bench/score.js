"use strict";

// Decoder Bench scorer (v3 M11). Pure; no Electron. Formulas from
// docs/research/v3/09-benchmark-safety-ethics.md (C1, C3).

// ---- endpoint templates -----------------------------------------------------
// Normalize: method upper-case, strip a base path, collapse "//", drop a
// trailing slash, every {name} -> {}.
function normTemplate(method, template, basePath) {
  let t = String(template || "/");
  if (basePath && t.startsWith(basePath)) t = t.slice(basePath.length) || "/";
  t = t.replace(/\/{2,}/g, "/").replace(/\/+$/, "") || "/";
  return String(method || "GET").toUpperCase() + " " + t.replace(/\{[^}]*\}/g, "{}");
}
// Structural match: same segment count; each pair equal literals or both params.
function structuralMatch(a, b) {
  const [ma, pa] = [a.slice(0, a.indexOf(" ")), a.slice(a.indexOf(" ") + 1)];
  const [mb, pb] = [b.slice(0, b.indexOf(" ")), b.slice(b.indexOf(" ") + 1)];
  if (ma !== mb) return false;
  const sa = pa.split("/"), sb = pb.split("/");
  if (sa.length !== sb.length) return false;
  return sa.every((s, i) => s === sb[i]);
}
// A predicted template is a literal instance of a truth template
// ("/profiles/jake" vs "/profiles/{}"): under-generalized (a privacy defect).
function underGeneralized(pred, truth) {
  const [mp, pp] = [pred.slice(0, pred.indexOf(" ")), pred.slice(pred.indexOf(" ") + 1)];
  const [mt, pt] = [truth.slice(0, truth.indexOf(" ")), truth.slice(truth.indexOf(" ") + 1)];
  if (mp !== mt) return false;
  const sp = pp.split("/"), st = pt.split("/");
  if (sp.length !== st.length) return false;
  let lit = 0;
  for (let i = 0; i < sp.length; i++) { if (st[i] === "{}" && sp[i] !== "{}") lit++; else if (sp[i] !== st[i]) return false; }
  return lit > 0;
}
// pred / truth: arrays of normalized templates. exercised: optional subset of
// truth the page actually called (recall is gated on it).
function scoreEndpoints(pred, truth, exercised) {
  const P = Array.from(new Set(pred)), T = Array.from(new Set(truth));
  const used = new Set();
  let tp = 0, under = 0;
  for (const p of P) {
    const m = T.find((t) => !used.has(t) && structuralMatch(p, t));
    if (m) { used.add(m); tp++; continue; }
    if (T.some((t) => underGeneralized(p, t))) under++;
  }
  const precision = P.length ? tp / P.length : 1;
  const recallFull = T.length ? tp / T.length : 1;
  const ex = exercised ? Array.from(new Set(exercised)) : T;
  const exHit = ex.filter((t) => used.has(t)).length;
  const recallExercised = ex.length ? exHit / ex.length : 1;
  const f1 = precision + recallExercised ? 2 * precision * recallExercised / (precision + recallExercised) : 0;
  return { tp, predicted: P.length, truth: T.length, precision, recallFull, recallExercised, f1, underGeneralized: under };
}

// ---- schema fields ----------------------------------------------------------
// pred / truth: [{ path, type }]
function scoreFields(pred, truth) {
  const tp = new Map(truth.map((f) => [f.path, f.type]));
  let hit = 0, typeOk = 0;
  for (const f of pred) if (tp.has(f.path)) { hit++; if (!f.type || !tp.get(f.path) || f.type === tp.get(f.path)) typeOk++; }
  const precision = pred.length ? hit / pred.length : 1, recall = truth.length ? hit / truth.length : 1;
  return { precision, recall, f1: precision + recall ? 2 * precision * recall / (precision + recall) : 0, typeAccuracy: hit ? typeOk / hit : 1 };
}

// ---- clustering (services) --------------------------------------------------
const c2 = (n) => n * (n - 1) / 2;
// labelsTrue / labelsPred: arrays of the same length (cluster id per item).
function contingency(a, b) {
  const m = new Map(), ra = new Map(), rb = new Map();
  for (let i = 0; i < a.length; i++) {
    const k = a[i] + "\u0000" + b[i];
    m.set(k, (m.get(k) || 0) + 1); ra.set(a[i], (ra.get(a[i]) || 0) + 1); rb.set(b[i], (rb.get(b[i]) || 0) + 1);
  }
  return { m, ra, rb, n: a.length };
}
function adjustedRandIndex(a, b) {
  const { m, ra, rb, n } = contingency(a, b);
  const sumIJ = Array.from(m.values()).reduce((s, x) => s + c2(x), 0);
  const sumA = Array.from(ra.values()).reduce((s, x) => s + c2(x), 0), sumB = Array.from(rb.values()).reduce((s, x) => s + c2(x), 0);
  const expected = sumA * sumB / c2(n), max = (sumA + sumB) / 2;
  return max === expected ? 1 : (sumIJ - expected) / (max - expected);
}
function vMeasure(a, b) {
  const { m, ra, rb, n } = contingency(a, b);
  const H = (counts) => -Array.from(counts.values()).reduce((s, x) => s + (x / n) * Math.log(x / n), 0);
  const HC = H(ra), HK = H(rb);
  let HCK = 0, HKC = 0;
  for (const [k, nij] of m) {
    const [ci, kj] = k.split("\u0000");
    HCK -= (nij / n) * Math.log(nij / rb.get(kj));
    HKC -= (nij / n) * Math.log(nij / ra.get(ci));
  }
  const h = HC ? 1 - HCK / HC : 1, c = HK ? 1 - HKC / HK : 1;
  return h + c ? 2 * h * c / (h + c) : 0;
}

// ---- calibration ------------------------------------------------------------
// Wilson score interval lower bound (z = 1.96).
function wilsonLower(successes, n, z) {
  if (!n) return 0;
  const zz = z || 1.96, p = successes / n;
  const den = 1 + zz * zz / n;
  return (p + zz * zz / (2 * n) - zz * Math.sqrt(p * (1 - p) / n + zz * zz / (4 * n * n))) / den;
}
// Expected calibration error: items [{ p, correct }], 10 equal-width bins.
function expectedCalibrationError(items, bins) {
  const B = bins || 10, n = items.length;
  if (!n) return 0;
  let ece = 0;
  for (let b = 0; b < B; b++) {
    const lo = b / B, hi = (b + 1) / B;
    const inBin = items.filter((x) => x.p > lo && x.p <= hi || (b === 0 && x.p === 0));
    if (!inBin.length) continue;
    const acc = inBin.filter((x) => x.correct).length / inBin.length;
    const conf = inBin.reduce((s, x) => s + x.p, 0) / inBin.length;
    ece += (inBin.length / n) * Math.abs(acc - conf);
  }
  return ece;
}
// May a claim family be labelled CONFIRMED? (Wilson LB >= 0.95, >= 73 judged).
function allowConfirmed(tp, fp) { const n = tp + fp; return n >= 73 && wilsonLower(tp, n) >= 0.95; }

// ---- flows ------------------------------------------------------------------
function edgeF1(predEdges, truthEdges) {
  const k = (e) => e.join("->");
  const P = new Set(predEdges.map(k)), T = new Set(truthEdges.map(k));
  const tp = Array.from(P).filter((x) => T.has(x)).length;
  const p = P.size ? tp / P.size : 1, r = T.size ? tp / T.size : 1;
  return p + r ? 2 * p * r / (p + r) : 0;
}

module.exports = { normTemplate, structuralMatch, underGeneralized, scoreEndpoints, scoreFields, adjustedRandIndex, vMeasure, wilsonLower, expectedCalibrationError, allowConfirmed, edgeF1 };
