"use strict";

// Service-boundary inference (v3 M7, research 04 C5). Pure and deterministic.
//
// Unit: an endpoint (method + host + path template) with multi-view token
// sets (V1..V14, see VIEW_WEIGHTS). Each view is { token: factor } (factor
// scales the token's IDF weight, e.g. the registrable domain at 0.5).
//   idf(t)   = ln((N+1)/(df(t)+1)) + 1
//   J_v(a,b) = sum_{A&B} idf / sum_{A|B} idf
//   sim(a,b) = sum_v w_v J_v / sum_v w_v [view v observed on both]
// (a view missing on either side drops out: missing data is not evidence of
// difference).
// Algorithm:
//   1. must-link pre-merge: same mustKey (host + first path segment + V3
//      header-name hash + V5 server tokens), computed by the caller;
//   2. cannot-link: contradicting origin signals - different x-powered-by
//      family (>= 2 samples each), different error-envelope family (>= 2
//      samples each), different date-runtime class (>= 5 samples each), a
//      Server token on one side and a different one / none on the other
//      (>= 3 samples each, no overlap);
//   3. average-linkage (UPGMA) agglomerative clustering, stop when the best
//      merge has sim < tau (0.55); never across a cannot-link pair;
//   4. stability: reruns at tau +- 0.1 and three deterministic +-25 % view
//      weight jitters; a cluster that survives >= 80 % of them is "stable".
// Caps: MAX_ENDPOINTS endpoints (the rest are reported as not clustered).

const VIEW_WEIGHTS = { V1: 2, V2: 2, V3: 1.5, V4: 0.5, V5: 2, V6: 3, V7: 1, V8: 1, V9: 0.5, V10: 1.5, V11: 1, V12: 1.5, V13: 1, V14: 1.5 };
const VIEWS = Object.keys(VIEW_WEIGHTS);
const TAU = 0.55;
const MAX_ENDPOINTS = 400;
const MIN_SAMPLES = { px: 2, err: 2, dates: 5, srv: 3 };

function idfTable(eps) {
  const df = new Map();
  for (const e of eps) for (const v of VIEWS) for (const t of Object.keys(e.views[v] || {})) { const k = v + "\u0000" + t; df.set(k, (df.get(k) || 0) + 1); }
  const N = eps.length;
  const idf = new Map();
  for (const [k, d] of df) idf.set(k, Math.log((N + 1) / (d + 1)) + 1);
  return idf;
}

function similarity(a, b, idf, weights) {
  const W = weights || VIEW_WEIGHTS;
  let num = 0, den = 0;
  for (const v of VIEWS) {
    const A = a.views[v], B = b.views[v];
    if (!A || !B) continue;
    const ka = Object.keys(A), kb = Object.keys(B);
    if (!ka.length || !kb.length) continue;
    let inter = 0, uni = 0;
    for (const t of ka) { const w = (idf.get(v + "\u0000" + t) || 1) * A[t]; uni += w; if (t in B) inter += w; }
    for (const t of kb) if (!(t in A)) uni += (idf.get(v + "\u0000" + t) || 1) * B[t];
    num += W[v] * (uni ? inter / uni : 0); den += W[v];
  }
  return den ? num / den : 0;
}

// Origin signature counts of a cluster: { px: {fam: n}, err: {fam: n}, dates: {cls: n} }
function addSig(into, s) {
  for (const k of ["px", "err", "dates", "srv"]) for (const [f, n] of Object.entries((s && s[k]) || {})) { const m = into[k] || (into[k] = {}); m[f] = (m[f] || 0) + n; }
  return into;
}
function conflict(a, b) {
  for (const k of ["px", "err", "dates"]) {
    const min = MIN_SAMPLES[k];
    const fa = Object.keys(a[k] || {}).filter((f) => a[k][f] >= min), fb = Object.keys(b[k] || {}).filter((f) => b[k][f] >= min);
    if (fa.length && fb.length && !fa.some((f) => fb.includes(f))) return k;
  }
  // Server header: one upstream always sends "Server: gunicorn", another never
  // sends one (>= 3 samples each, no overlap at all) - a gateway rewrites or
  // strips headers uniformly, so this is a different origin.
  const sa = Object.keys(a.srv || {}), sb = Object.keys(b.srv || {});
  if (sa.length === 1 && sb.length === 1 && sa[0] !== sb[0] && a.srv[sa[0]] >= MIN_SAMPLES.srv && b.srv[sb[0]] >= MIN_SAMPLES.srv) return "srv";
  return null;
}

// Agglomerative average linkage over pre-merged groups.
//   groups: [{ members: [i], sig }], S: group-pair mean similarity (Float64Array G*G)
function agglomerate(groups, S, tau) {
  const G = groups.length;
  const size = groups.map((g) => g.members.length);
  const alive = groups.map(() => true);
  const members = groups.map((g) => g.members.slice());
  const sigs = groups.map((g) => addSig({}, g.sig));
  const L = Float64Array.from(S);
  const blocked = new Set();
  for (;;) {
    let best = -1, bi = -1, bj = -1;
    for (let i = 0; i < G; i++) {
      if (!alive[i]) continue;
      for (let j = i + 1; j < G; j++) {
        if (!alive[j]) continue;
        const s = L[i * G + j];
        if (s > best && !blocked.has(i * G + j)) { best = s; bi = i; bj = j; }
      }
    }
    if (bi < 0 || best < tau) break;
    if (conflict(sigs[bi], sigs[bj])) { blocked.add(bi * G + bj); continue; }
    // Merge bj into bi (Lance-Williams update for UPGMA).
    for (let k = 0; k < G; k++) {
      if (!alive[k] || k === bi || k === bj) continue;
      const v = (size[bi] * L[Math.min(bi, k) * G + Math.max(bi, k)] + size[bj] * L[Math.min(bj, k) * G + Math.max(bj, k)]) / (size[bi] + size[bj]);
      L[Math.min(bi, k) * G + Math.max(bi, k)] = v;
      if (blocked.has(Math.min(bj, k) * G + Math.max(bj, k))) blocked.add(Math.min(bi, k) * G + Math.max(bi, k));
    }
    size[bi] += size[bj]; alive[bj] = false;
    members[bi] = members[bi].concat(members[bj]);
    addSig(sigs[bi], sigs[bj]);
    // A merged cluster may now conflict with clusters it did not before.
    for (let k = 0; k < G; k++) if (alive[k] && k !== bi && conflict(sigs[bi], sigs[k])) blocked.add(Math.min(bi, k) * G + Math.max(bi, k));
  }
  const out = [];
  for (let i = 0; i < G; i++) if (alive[i]) out.push(members[i].slice().sort((a, b) => a - b));
  return out.sort((a, b) => a[0] - b[0]);
}

function groupSims(eps, groups, idf, weights) {
  const G = groups.length;
  const S = new Float64Array(G * G);
  for (let i = 0; i < G; i++) for (let j = i + 1; j < G; j++) {
    let s = 0, n = 0;
    for (const a of groups[i].members) for (const b of groups[j].members) { s += similarity(eps[a], eps[b], idf, weights); n++; }
    S[i * G + j] = n ? s / n : 0;
  }
  return S;
}

// eps: [{ key, mustKey, views: { V1: {token: factor}, ... }, sig: { px, err, dates } }]
// -> { clusters: [{ members: [index], stable, survived, cohesion }], stats }
function cluster(epsIn, opts) {
  const o = opts || {};
  const tau = o.tau != null ? o.tau : TAU;
  const eps = (epsIn || []).slice(0, MAX_ENDPOINTS);
  const dropped = Math.max(0, (epsIn || []).length - eps.length);
  if (!eps.length) return { clusters: [], stats: { endpoints: 0, groups: 0, dropped, tau } };
  const idf = idfTable(eps);
  // 1. must-link pre-merge
  const byKey = new Map();
  eps.forEach((e, i) => { const k = e.mustKey || e.key || String(i); if (!byKey.has(k)) byKey.set(k, []); byKey.get(k).push(i); });
  const groups = Array.from(byKey.values()).map((members) => ({ members, sig: members.reduce((acc, i) => addSig(acc, eps[i].sig), {}) }));
  const S0 = groupSims(eps, groups, idf, VIEW_WEIGHTS);
  const base = agglomerate(groups, S0, tau);
  // 4. stability reruns
  const jitter = (sign) => { const w = {}; VIEWS.forEach((v, i) => { w[v] = VIEW_WEIGHTS[v] * (1 + 0.25 * (i % 2 === 0 ? sign : -sign)); }); return w; };
  const jitter3 = () => { const w = {}; VIEWS.forEach((v, i) => { w[v] = VIEW_WEIGHTS[v] * (1 + 0.25 * ((i % 3) - 1)); }); return w; };
  const reruns = [agglomerate(groups, S0, tau - 0.1), agglomerate(groups, S0, tau + 0.1)].concat([jitter(1), jitter(-1), jitter3()].map((w) => agglomerate(groups, groupSims(eps, groups, idf, w), tau)));
  const keyOf = (m) => m.join(",");
  const rerunKeys = reruns.map((r) => new Set(r.map(keyOf)));
  const clusters = base.map((members) => {
    const survived = rerunKeys.filter((s) => s.has(keyOf(members))).length;
    let s = 0, n = 0;
    for (let i = 0; i < members.length; i++) for (let j = i + 1; j < members.length; j++) { s += similarity(eps[members[i]], eps[members[j]], idf); n++; }
    return { members, stable: survived / reruns.length >= 0.8, survived, reruns: reruns.length, cohesion: n ? Math.round((s / n) * 100) / 100 : 1 };
  });
  return { clusters, stats: { endpoints: eps.length, groups: groups.length, dropped, tau, weights: VIEW_WEIGHTS } };
}

// Per-cluster token coverage of some views, and tokens shared by >= 2
// otherwise dissimilar clusters at >= 80 % of their endpoints (the shared
// edge / gateway layer).
function layerTokens(eps, clusters, views) {
  const per = clusters.map((c) => {
    const cov = {};
    for (const i of c.members) for (const v of views) for (const t of Object.keys(eps[i].views[v] || {})) cov[t] = (cov[t] || 0) + 1;
    for (const t of Object.keys(cov)) cov[t] = Math.round((cov[t] / c.members.length) * 100) / 100;
    return cov;
  });
  const shared = new Set();
  const all = new Set(per.flatMap((p) => Object.keys(p)));
  for (const t of all) if (per.filter((p) => (p[t] || 0) >= 0.8).length >= 2) shared.add(t);
  return { per, shared };
}

// Adjusted Rand index of two labelings (arrays of equal length).
function adjustedRand(a, b) {
  const n = a.length;
  if (n !== b.length || n < 2) return n === b.length ? 1 : 0;
  const c2 = (x) => (x * (x - 1)) / 2;
  const cont = new Map(), ra = new Map(), rb = new Map();
  for (let i = 0; i < n; i++) { const k = a[i] + "\u0000" + b[i]; cont.set(k, (cont.get(k) || 0) + 1); ra.set(a[i], (ra.get(a[i]) || 0) + 1); rb.set(b[i], (rb.get(b[i]) || 0) + 1); }
  let sij = 0; for (const v of cont.values()) sij += c2(v);
  let sa = 0; for (const v of ra.values()) sa += c2(v);
  let sb = 0; for (const v of rb.values()) sb += c2(v);
  const exp = (sa * sb) / c2(n), max = (sa + sb) / 2;
  return max === exp ? 1 : (sij - exp) / (max - exp);
}

module.exports = { cluster, similarity, idfTable, layerTokens, adjustedRand, conflict, VIEW_WEIGHTS, VIEWS, TAU, MAX_ENDPOINTS };
