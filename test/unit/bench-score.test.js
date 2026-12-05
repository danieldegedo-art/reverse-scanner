"use strict";

// Decoder Bench scorer: known answers (docs/research/v3/09 section 7).

const test = require("node:test");
const assert = require("node:assert");
const S = require("../bench/score");

const near = (a, b, eps) => Math.abs(a - b) <= (eps || 0.001);

test("endpoint templates: structural match, under-generalized counted, exercised recall", () => {
  const truth = ["GET /api/profiles/{}", "GET /api/articles", "POST /api/articles", "GET /api/articles/feed"];
  const pred = ["GET /api/profiles/jake", "GET /api/articles", "DELETE /api/x", "POST /api/articles"];
  const r = S.scoreEndpoints(pred, truth, ["GET /api/profiles/{}", "GET /api/articles", "POST /api/articles"]);
  assert.strictEqual(r.tp, 2); assert.strictEqual(r.underGeneralized, 1);
  assert.ok(near(r.precision, 0.5)); assert.ok(near(r.recallExercised, 2 / 3));
  assert.strictEqual(S.normTemplate("get", "/v1//users/{id}/", "/v1"), "GET /users/{}");
});

test("clustering: ARI and V-measure", () => {
  const truth = ["a", "a", "a", "b", "b", "b", "c", "c", "c"];
  assert.ok(near(S.adjustedRandIndex(truth, ["x", "x", "x", "y", "y", "y", "z", "z", "z"]), 1), "a relabelled identical partition");
  const merged = ["x", "x", "x", "y", "y", "y", "y", "y", "y"];
  // Hand-computed: sumIJ = 9, sumA = 9, sumB = 18, C(9,2) = 36 -> expected 4.5,
  // max 13.5 -> ARI = (9 - 4.5) / (13.5 - 4.5) = 0.5.
  assert.ok(near(S.adjustedRandIndex(truth, merged), 0.5, 0.001), String(S.adjustedRandIndex(truth, merged)));
  assert.ok(near(S.vMeasure(truth, merged), 0.734, 0.001), String(S.vMeasure(truth, merged)));
});

test("calibration: Wilson lower bounds, the CONFIRMED gate, ECE", () => {
  assert.ok(near(S.wilsonLower(97, 100), 0.915, 0.001), String(S.wilsonLower(97, 100)));
  assert.ok(near(S.wilsonLower(200, 200), 0.981, 0.001), String(S.wilsonLower(200, 200)));
  assert.ok(!S.allowConfirmed(50, 0), "n=50 can never reach CONFIRMED");
  assert.ok(S.allowConfirmed(73, 0) && !S.allowConfirmed(72, 0));
  const ece = S.expectedCalibrationError([{ p: 0.9, correct: true }, { p: 0.9, correct: false }, { p: 0.3, correct: false }, { p: 0.7, correct: true }, { p: 0.6, correct: true }]);
  assert.ok(ece > 0 && ece < 1);
  assert.ok(near(S.expectedCalibrationError([{ p: 1, correct: true }, { p: 1, correct: true }]), 0));
});

test("fields and flows", () => {
  const f = S.scoreFields([{ path: "$.a", type: "string" }, { path: "$.b", type: "integer" }, { path: "$.x", type: "string" }], [{ path: "$.a", type: "string" }, { path: "$.b", type: "number" }]);
  assert.ok(near(f.recall, 1) && near(f.precision, 2 / 3) && near(f.typeAccuracy, 0.5));
  assert.ok(near(S.edgeF1([["a", "b"], ["b", "c"]], [["a", "b"], ["b", "d"]]), 0.5));
});

test("trust table: labels per family + bench Wilson bound from the vendored calibration file", () => {
  const { trustTable } = require("../../src/model/trust");
  const cal = require("../../src/shared/vendor-data").loadJson("calibration/decoder-bench-v1.json");
  assert.ok(cal && cal.families && cal.families["template-merge"], "calibration file loads and verifies");
  const t = trustTable({ nodes: [{ type: "Endpoint", label: "CONFIRMED" }, { type: "Technology", label: "INFERRED" }, { type: "Entity", label: "INFERRED" }], edges: [{ type: "denies", label: "CONFIRMED" }] }, cal);
  const obs = t.find((r) => r.family === "observation");
  assert.strictEqual(obs.CONFIRMED, 1);
  const tech = t.find((r) => r.family === "technology");
  assert.strictEqual(tech.bench.allowConfirmed, false);
  const { allowConfirmed } = require("../bench/score");
  for (const [fam, c] of Object.entries(cal.families)) assert.strictEqual(!!c.allowConfirmed, allowConfirmed(c.tp, c.fp), fam + ": allowConfirmed must follow the Wilson rule");
});

// Gate mapping scorer (bench-gate-* scenarios).
test("gate scorer: verdict / type per scenario, accuracy per gate type, wrong CONFIRMED counted", () => {
  const { gate, gateAggregate } = require("../bench/adapters");
  const bundle = (verdict, type, vLabel, tLabel) => ({ facts: { meter: null, gate: { states: [{ label: "session-1-free", kind: "session", name: "free" }, { label: "session-2-pro", kind: "session", name: "pro" }, { label: "guest", kind: "guest" }],
    gates: [{ verdict: { id: verdict, label: vLabel }, type, typeLabel: tLabel, walled: ["session-1-free"], entitled: ["session-2-pro"], lifecycle: [] }] } } });
  const T = { type: "credit", verdict: "server-denial", walled: ["free"], entitled: ["pro"] };
  const ok = gate(bundle("server-denial", "credit", "CONFIRMED", "CONFIRMED"), T).item;
  assert.ok(ok.verdictOk && ok.typeOk && ok.walledOk && ok.entitledOk);
  assert.strictEqual(ok.wrongConfirmed, 0);
  const bad = gate(bundle("ui-only", "plan-feature", "CONFIRMED", "CONFIRMED"), T).item;
  assert.strictEqual(bad.wrongConfirmed, 2, "a CONFIRMED wrong verdict and a CONFIRMED wrong type");
  const agg = gateAggregate([ok, bad, Object.assign({}, ok, { truthType: null, truthVerdict: "variance", typeJudged: false })]);
  assert.strictEqual(agg.byType.credit.verdictAccuracy, 0.5);
  assert.strictEqual(agg.byType.variance.verdictAccuracy, 1);
  assert.strictEqual(agg.verdictAccuracyMin, 0.5);
  assert.strictEqual(agg.wrongConfirmed, 2);
  const { checkThresholds } = require("../bench/judge");
  assert.deepStrictEqual(checkThresholds({ gate: agg }, { "gate.wrongConfirmed": 0 }), ["gate.wrongConfirmed = 2 > 0"]);
});
