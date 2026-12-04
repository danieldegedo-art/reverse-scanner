"use strict";

// Scoring of facts.datamodel against a bench site's TRUTH (v3 M6): entity and
// relation precision / recall / F1, cardinality and ID-kind accuracy, decoy
// false decodes, published month buckets. Shared by the unit and e2e tests.

function f1(p, r) { return p + r ? (2 * p * r) / (p + r) : 0; }

function scoreDatamodel(dm, T) {
  const ents = (dm.entities || []).filter((e) => !/^UNOBSERVED_/.test(e.name));
  const names = new Set(ents.map((e) => e.name));
  const eTP = T.entities.filter((n) => names.has(n)).length;
  const entity = { precision: ents.length ? eTP / ents.length : 0, recall: eTP / T.entities.length };
  entity.f1 = f1(entity.precision, entity.recall);
  const pair = (a, b) => [a, b].sort().join("~");
  const rels = (dm.relations || []).filter((r) => !r.unobserved);
  const pred = new Set(rels.map((r) => pair(r.from, r.to)));
  const truth = new Set(T.relations.map((r) => pair(r.from, r.to)));
  const rTP = Array.from(truth).filter((x) => pred.has(x)).length;
  const relation = { precision: pred.size ? Array.from(pred).filter((x) => truth.has(x)).length / pred.size : 0, recall: rTP / truth.size };
  relation.f1 = f1(relation.precision, relation.recall);
  let cardOk = 0, cardN = 0; const cardMiss = [];
  for (const t of T.relations) {
    const r = rels.find((x) => x.from === t.from && x.to === t.to && (t.via == null || x.via === t.via || x.via == null));
    if (!r) continue;
    cardN++;
    if (r.cardinality === t.cardinality) cardOk++; else cardMiss.push(t.from + "->" + t.to + " " + r.cardinality + " vs " + t.cardinality);
  }
  let kindOk = 0; const kindMiss = [];
  for (const [n, k] of Object.entries(T.idKinds)) { const e = ents.find((x) => x.name === n); if (e && e.pk.kind === k) kindOk++; else kindMiss.push(n + ": " + (e ? e.pk.kind : "missing") + " vs " + k); }
  const decoyFalse = [];
  for (const [en, fn] of T.decoyFields || []) { const f = (dm.idFields || []).find((x) => x.entity === en && x.field === fn); if (f && f.kind !== "unknown") decoyFalse.push(en + "." + fn + "=" + f.kind); }
  const monthMiss = [];
  for (const [n, want] of Object.entries(T.months || {})) {
    const e = ents.find((x) => x.name === n);
    const got = e && e.created && e.created.published ? e.created.buckets : null;
    if (JSON.stringify(got) !== JSON.stringify(want)) monthMiss.push(n + ": " + JSON.stringify(got) + " vs " + JSON.stringify(want));
  }
  return { entity, relation, cardinality: { ok: cardOk, n: cardN, miss: cardMiss }, idKind: { accuracy: kindOk / Object.keys(T.idKinds).length, miss: kindMiss }, decoyFalse, monthMiss, predictedPairs: Array.from(pred), entities: Array.from(names) };
}

module.exports = { scoreDatamodel };
