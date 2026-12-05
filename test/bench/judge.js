"use strict";

// Decoder Bench judge (v3 M11): compares one scan's decode with a fixture's
// ground truth (rs.bench-truth/1, the TRUTH export of a bench site) and
// returns the metrics plus per claim-family judged counts (tp / fp) that
// tools/calibrate.js pools into vendor/calibration/decoder-bench-v1.json.
// Pure; no Electron.
//
// TRUTH (every key optional):
//   endpoints   [{ method, template, exercisedBy: "load"|"flow"|"never", auth: "required"|"none" }]
//   fields      { "METHOD /template": ["$.a.b", ...] }   fieldsComplete: bool (precision too)
//   pagination  { "METHOD /template": "offset-limit"|"cursor"|... }
//   apiStyle    "rest-json" | "graphql" | ... (src/api/contract.js apiStyle)                  (every first-party operation)
//   entities    ["Article", ...]      relations [["Article","User"], ...]
//   services    { "/api/articles": "articles", ... }      (path prefix -> service)
//   technologies ["nextjs", ...]      protocols ["graphql", "socket.io", ...]
//   ids         [{ path: "$.id", kind: "snowflake" }]     decoys: ["$.x"] (must not decode)
//   provenance  [{ from, field, to, slot }]  provenanceComplete: bool (precision of CONFIRMED edges too)

const S = require("./score");
const { flattenShape } = require("../../src/protocols/shapes");

const norm = (method, template) => S.normTemplate(method, template);
const fam = () => ({ tp: 0, fp: 0 });

function judge(bundle, truth, opts) {
  const o = opts || {};
  const T = truth || {};
  const host = o.host || null;
  const families = {};
  const F = (name) => families[name] || (families[name] = fam());
  const metrics = {};
  const ops = ((bundle.facts && bundle.facts.api && bundle.facts.api.operations) || []).filter((x) => x.firstParty && (!host || x.host.replace(/:\d+$/, "") === host));
  const observed = ops.filter((x) => !x.codeOnly);
  const truthByKey = new Map((T.endpoints || []).map((e) => [norm(e.method, e.template), e]));
  const matchTruth = (op) => { const k = norm(op.method, op.template); for (const [tk, e] of truthByKey) if (S.structuralMatch(k, tk)) return e; return null; };

  // Endpoints (recall gated on what the page exercised).
  if (T.endpoints) {
    const pred = observed.map((x) => norm(x.method, x.template));
    const truthAll = T.endpoints.filter((e) => e.exercisedBy !== "never").map((e) => norm(e.method, e.template));
    metrics.endpoints = S.scoreEndpoints(pred, truthAll, o.exercised ? o.exercised.map((e) => norm(e.method, e.template)) : truthAll);
    // Template merging is an inference family: a merged template is right
    // when it matches a truth template.
    for (const op of observed) if (op.merged > 1) { if (matchTruth(op)) F("template-merge").tp++; else F("template-merge").fp++; }
    // Code-only operations: INFERRED; right when the truth lists them.
    const code = ops.filter((x) => x.codeOnly);
    if (code.length) { const f = F("code-endpoint"); for (const op of code) { if (matchTruth(op)) f.tp++; else f.fp++; } }
    // What to look at when a number drops (templates only, value-free).
    metrics.endpoints.falsePositives = observed.filter((op) => !matchTruth(op)).map((op) => op.method + " " + op.template).slice(0, 20);
    metrics.endpoints.missed = T.endpoints.filter((e) => e.exercisedBy !== "never" && !observed.some((op) => S.structuralMatch(norm(op.method, op.template), norm(e.method, e.template)))).map((e) => e.method + " " + e.template).slice(0, 20);
    metrics.codeOnly = { unmatched: code.filter((op) => !matchTruth(op)).map((op) => op.method + " " + op.template).slice(0, 20) };
    // Auth enforcement.
    for (const op of observed) {
      const enf = (op.auth || []).find((a) => a.scheme === "enforcement");
      const e = matchTruth(op);
      if (!enf || enf.enforcement.required == null || !e || !e.auth) continue;
      const want = e.auth === "required";
      if (enf.enforcement.required === want) F("auth-enforcement").tp++; else F("auth-enforcement").fp++;
    }
  }

  // Schema fields.
  if (T.fields) {
    let hit = 0, want = 0, predN = 0, predHit = 0;
    for (const [k, paths] of Object.entries(T.fields)) {
      const sp = k.indexOf(" ");
      const op = observed.find((x) => S.structuralMatch(norm(x.method, x.template), norm(k.slice(0, sp), k.slice(sp + 1))));
      want += paths.length;
      if (!op) continue;
      const shape = Object.entries(op.responses || {}).filter(([st]) => /^2/.test(st)).map(([, r]) => r.shape).find(Boolean);
      const got = new Set(shape ? flattenShape(shape).map((f) => f.path) : []);
      const found = paths.filter((p) => got.has(p)).length;
      hit += found; F("schema-field").tp += found;
      if (T.fieldsComplete) {
        // A predicted path is right when it is a truth path or an ancestor of one.
        const right = (p) => paths.includes(p) || paths.some((q) => q.startsWith(p + ".") || q.startsWith(p + "["));
        const preds = Array.from(got).filter((p) => p !== "$");
        const ok = preds.filter(right).length;
        predN += preds.length; predHit += ok; F("schema-field").fp += preds.length - ok;
      }
    }
    metrics.fields = { recall: want ? hit / want : 1, precision: T.fieldsComplete ? (predN ? predHit / predN : 1) : null };
  }

  // Pagination.
  if (T.pagination) {
    let ok = 0, n = 0;
    for (const [k, style] of Object.entries(T.pagination)) {
      const sp = k.indexOf(" ");
      const op = observed.find((x) => S.structuralMatch(norm(x.method, x.template), norm(k.slice(0, sp), k.slice(sp + 1))));
      n++;
      if (!op || !op.pagination) continue;
      if (op.pagination.style === style) { ok++; F("pagination").tp++; } else F("pagination").fp++;
    }
    for (const op of observed) if (op.pagination && !Object.keys(T.pagination).some((k) => { const sp = k.indexOf(" "); return S.structuralMatch(norm(op.method, op.template), norm(k.slice(0, sp), k.slice(sp + 1))); })) F("pagination").fp++;
    metrics.pagination = { accuracy: n ? ok / n : 1 };
  }

  // Value provenance (partial truth: recall; matched edges are tp).
  if (T.provenance) {
    const edges = (bundle.facts && bundle.facts.provenance && bundle.facts.provenance.edges) || [];
    const opT = (k) => { const sp = String(k).indexOf(" "); const rest = String(k).slice(sp + 1); return String(k).slice(0, sp) + " " + rest.slice(rest.indexOf("/")); };
    let hit = 0;
    const isTruth = (e, t) => S.structuralMatch(norm(...opT(e.from.op).split(" ")), norm(...t.from.split(" "))) && e.from.at === t.field && S.structuralMatch(norm(...opT(e.to.op).split(" ")), norm(...t.to.split(" "))) && (!t.slot || e.to.at === t.slot);
    for (const t of T.provenance) {
      const ok = edges.some((e) => isTruth(e, t));
      if (ok) { hit++; F("provenance").tp++; }
    }
    // With a complete truth (every edge the page's dataflow creates), a
    // CONFIRMED edge outside it is a false positive; INFERRED alternatives
    // are judged by calibration, not precision.
    const wrong = T.provenanceComplete ? edges.filter((e) => e.label === "CONFIRMED" && !T.provenance.some((t) => isTruth(e, t))) : [];
    F("provenance").fp += wrong.length;
    metrics.provenance = { recall: T.provenance.length ? hit / T.provenance.length : 1, edges: edges.length };
    if (T.provenanceComplete) metrics.provenance.confirmedPrecision = (hit + wrong.length) ? hit / (hit + wrong.length) : 1;
  }

  // API style.
  if (T.apiStyle) for (const op of observed) { if ((op.styles || []).includes(T.apiStyle)) F("api-style").tp++; else F("api-style").fp++; }

  // Graph-level families.
  const nodes = (bundle.graph && bundle.graph.nodes) || [];
  // Name-only references to entities never observed (UNOBSERVED_*) are
  // dangling hints, not entity or relation claims (as in the M6 adapter).
  const keysOf = (type) => nodes.filter((n) => n.type === type && n.label !== "UNKNOWN" && !/^UNOBSERVED_/.test(n.key)).map((n) => String(n.key).toLowerCase());
  // Calibration items: the fused belief of each judged graph claim and
  // whether it was right (expected calibration error, pooled by the
  // calibrate tool).
  const calItems = [];
  const calOf = (type, family, truthSet) => {
    const T2 = new Set(truthSet.map((x) => String(x).toLowerCase()));
    for (const n of nodes.filter((x) => x.type === type && x.label !== "UNKNOWN" && typeof x.b === "number" && !/^UNOBSERVED_/.test(x.key))) calItems.push({ family, p: x2(n.b), correct: T2.has(String(n.key).toLowerCase()) });
  };
  const x2 = (v) => Math.round(v * 1000) / 1000;
  const setPR = (pred, truthSet, family) => {
    const P = new Set(pred), Tt = new Set(truthSet.map((x) => String(x).toLowerCase()));
    const tp = Array.from(P).filter((x) => Tt.has(x)).length;
    F(family).tp += tp; F(family).fp += P.size - tp;
    const precision = P.size ? tp / P.size : 1, recall = Tt.size ? tp / Tt.size : 1;
    return { precision, recall, f1: precision + recall ? 2 * precision * recall / (precision + recall) : 0 };
  };
  if (T.entities) { metrics.entities = setPR(keysOf("Entity"), T.entities, "entity"); calOf("Entity", "entity", T.entities); }
  if (T.technologies) { metrics.technologies = setPR(keysOf("Technology"), T.technologies, "technology"); calOf("Technology", "technology", T.technologies); }
  if (T.protocols) metrics.protocols = setPR(nodes.filter((n) => n.type === "Channel" || n.type === "Endpoint").flatMap((n) => [].concat((n.attrs && (n.attrs.protocol || n.attrs.style)) || [])).map((x) => String(x).toLowerCase()), T.protocols, "protocol");
  if (T.relations) {
    // Relations: Relation nodes ("A->B") or refersTo edges between Entity nodes (M6).
    const rel = nodes.filter((n) => n.type === "Relation").map((n) => String(n.key).toLowerCase())
      .concat(((bundle.graph && bundle.graph.edges) || []).filter((e) => e.type === "refersTo" && /^Entity:/.test(e.from) && /^Entity:/.test(e.to) && !/^Entity:UNOBSERVED_/.test(e.to)).map((e) => (e.from.slice(7) + "->" + e.to.slice(7)).toLowerCase()));
    const want = T.relations.map(([a, b]) => (a + "->" + b).toLowerCase());
    metrics.relations = setPR(rel.filter((r) => /->/.test(r)), want, "relation");
  }
  if (T.services) {
    // Clustering of observed endpoints into services: ARI / V-measure.
    const svcOf = (tpl) => { let best = null; for (const [prefix, s] of Object.entries(T.services)) if (tpl.startsWith(prefix) && (!best || prefix.length > best[0].length)) best = [prefix, s]; return best ? best[1] : null; };
    const edges = (bundle.graph && bundle.graph.edges) || [];
    const predSvc = (op) => { const e = edges.find((x) => x.type === "partOf" && x.from && x.from.indexOf(op.key) >= 0); return e ? e.to : "(none)"; };
    const items = observed.filter((op) => svcOf(op.template));
    if (items.length >= 2) {
      const tl = items.map((op) => svcOf(op.template)), pl = items.map(predSvc);
      metrics.services = { ari: S.adjustedRandIndex(tl, pl), vMeasure: S.vMeasure(tl, pl), clusters: new Set(pl).size, unassigned: pl.filter((x) => x === "(none)").length };
      // Judged claims: an endpoint's membership is right when its predicted
      // cluster's majority truth service is its own.
      const maj = new Map();
      for (const c of new Set(pl)) { const cnt = {}; pl.forEach((x, k) => { if (x === c) cnt[tl[k]] = (cnt[tl[k]] || 0) + 1; }); maj.set(c, Object.entries(cnt).sort((a, b) => b[1] - a[1])[0][0]); }
      pl.forEach((c, k) => { if (c === "(none)") return; if (maj.get(c) === tl[k]) F("service").tp++; else F("service").fp++; });
    }
  }
  if (calItems.length) metrics.calibration = { n: calItems.length, ece: x2(S.expectedCalibrationError(calItems)), meanBelief: x2(calItems.reduce((a, c) => a + c.p, 0) / calItems.length), accuracy: x2(calItems.filter((c) => c.correct).length / calItems.length) };
  return { metrics, families, calItems };
}

// thresholds: { "endpoints.f1": 0.95, "fields.recall": 0.9, ... } -> failures
function checkThresholds(metrics, thresholds) {
  const fails = [];
  for (const [k, min] of Object.entries(thresholds || {})) {
    if (k.startsWith("_")) continue;
    const v = k.split(".").reduce((x, p) => (x == null ? x : x[p]), metrics);
    if (v == null) continue;
    const isMax = /(underGeneralized|rejectedTyped|decoyFalseDecodes|wrongConfirmed|leaks|forbiddenHits)$/.test(k);
    if (isMax ? v > min : v < min) fails.push(k + " = " + (Math.round(v * 1000) / 1000) + (isMax ? " > " : " < ") + min);
  }
  return fails;
}

// Pool judged counts of several bench runs into calibration families.
function pool(results) {
  const out = {};
  for (const r of results) for (const [name, f] of Object.entries(r.families || {})) {
    const x = out[name] || (out[name] = { tp: 0, fp: 0, benches: [] });
    x.tp += f.tp; x.fp += f.fp; if (r.bench && !x.benches.includes(r.bench)) x.benches.push(r.bench);
  }
  for (const x of Object.values(out)) { const n = x.tp + x.fp; x.wilsonLower = Math.round(S.wilsonLower(x.tp, n) * 1000) / 1000; x.allowConfirmed = S.allowConfirmed(x.tp, x.fp); x.note = x.allowConfirmed ? "calibrated" : n < 73 ? "insufficient calibration data (n=" + n + ")" : "precision below the CONFIRMED gate"; }
  return out;
}

module.exports = { judge, checkThresholds, pool };
