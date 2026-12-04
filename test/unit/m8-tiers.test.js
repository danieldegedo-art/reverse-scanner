"use strict";

// v3 M8 extension: plan-tier analysis over the authorization matrix.

const test = require("node:test");
const assert = require("node:assert");
const tiers = require("../../src/analyzers/tiers");

const row = (t, cells, gate) => ({ method: "GET", template: t, cells, gate: gate || null });
const run = (states, rows, extra) => tiers.run({ facts: Object.assign({ authz: { states, rows } }, extra || {}) }).facts.tiers;

test("plan ladder: nested allowed sets, each step unlocks operations", () => {
  const t = run(["guest", "session:free", "session:pro"], [
    row("/api/articles", { guest: "allow", "session:free": "allow", "session:pro": "allow" }),
    row("/api/library", { guest: "deny", "session:free": "allow", "session:pro": "allow" }),
    row("/api/downloads", { guest: "deny", "session:free": "deny", "session:pro": "allow" }),
    row("/api/only-pro-seen", { guest: "n/r", "session:free": "n/r", "session:pro": "allow" }),
  ]);
  assert.deepStrictEqual(t.models.map((m) => [m.model, m.status]), [["plan ladder", "CONFIRMED"]]);
  assert.match(t.models[0].detail, /guest < session:free < session:pro/);
  assert.deepStrictEqual(t.steps.map((s) => s.unlocks), [["GET /api/library"], ["GET /api/downloads"]]);
  assert.match(t.note, /1 operation\(s\) were seen in one state only/);
});

test("add-on entitlements, login only, field tiers, flag-gated, metered", () => {
  const t = run(["guest", "session:a", "session:b"], [
    row("/api/x", { guest: "deny", "session:a": "allow", "session:b": "deny" }),
    row("/api/y", { guest: "deny", "session:a": "deny", "session:b": "allow" }),
    row("/api/z", { guest: "allow", "session:a": "allow", "session:b": "allow" }, "G4"),
  ], { experiments: { differing: [{ name: "beta" }] }, meter: { rule: { limit: { value: 3, status: "CONFIRMED" } } } });
  const models = t.models.map((m) => m.model);
  assert.deepStrictEqual(models, ["add-on entitlements", "field tiers", "flag-gated", "metered"]);
  const l = run(["guest", "session"], [row("/api/me", { guest: "deny", session: "allow" })]);
  assert.deepStrictEqual(l.models.map((m) => m.model), ["login only"]);
});
