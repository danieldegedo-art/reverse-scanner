"use strict";

// Passive volume estimation over sequential integer IDs (v3 M6, research 03
// C6). OPT-IN only (caps.idVolumeEstimate, default off; decision D5): it runs
// inside the body worker on the raw IDs of one response and keeps only the
// rounded estimate. Never presented as fact:
//   - German-tank MVUE N = m' + m'/k - 1 (m' = max / step) with the exact
//     one-sided 95% interval [m', m' * 0.05^(-1/k)];
//   - REFUSED when a Kolmogorov-Smirnov test rejects uniformity (p < 0.01):
//     recency feeds ("latest 20") and own-record clusters are not uniform
//     samples. Fallbacks: a high-water mark (sample concentrated at the top)
//     or a plain lower bound;
//   - auto-increment step by GCD (ClearDB uses 10; Galera n-node).

function gcd(a, b) { while (b) { const t = a % b; a = b; b = t; } return a; }
// 2 significant figures (published numbers are never exact maxima).
function round2(x) { if (!Number.isFinite(x) || x <= 0) return 0; const p = Math.pow(10, Math.max(0, Math.floor(Math.log10(x)) - 1)); return Math.round(x / p) * p; }

function ksUniform(xs) {
  const n = xs.length, m = xs[n - 1];
  let d = 0;
  for (let i = 0; i < n; i++) { const f = xs[i] / m; d = Math.max(d, Math.abs((i + 1) / n - f), Math.abs(f - i / n)); }
  const lam = (Math.sqrt(n) + 0.12 + 0.11 / Math.sqrt(n)) * d;
  let p = 0;
  for (let j = 1; j < 100; j++) p += 2 * Math.pow(-1, j - 1) * Math.exp(-2 * j * j * lam * lam);
  return { D: d, p: Math.max(0, Math.min(1, p)) };
}

// ids: positive safe integers (raw, in memory). Returns a value-free summary.
function tankEstimate(ids, opts) {
  const alpha = (opts && opts.alpha) || 0.05;
  const xs = Array.from(new Set((ids || []).filter((x) => Number.isSafeInteger(x) && x > 0))).sort((a, b) => a - b);
  const k = xs.length;
  if (k < 5) return { k, verdict: "NOT DETERMINED", reason: "fewer than 5 distinct integer IDs" };
  const m = xs[k - 1], lo = xs[0];
  let g = 0; for (let i = 1; i < k; i++) g = gcd(g, xs[i] - xs[i - 1]);
  const step = g > 1 ? g : 1;
  const ks = ksUniform(xs.map((x) => x / step));
  const mm = m / step;
  if (ks.p < 0.01) {
    const top = lo / m > 0.9;
    return { k, step, ksP: round3(ks.p), verdict: "REFUSED", reason: "sample is not uniform over the ID space (KS p < 0.01: a recency feed or own-record cluster)", fallback: top ? "high-water mark" : "lower bound", atLeast: top ? round2(mm) : k };
  }
  const est = mm + mm / k - 1;
  return { k, step, ksP: round3(ks.p), verdict: "INFERRED estimate", estimate: round2(est), ci95: [round2(mm), round2(mm * Math.pow(alpha, -1 / k))] };
}
const round3 = (x) => Math.round(x * 1000) / 1000;

module.exports = { tankEstimate, ksUniform, gcd, round2 };
