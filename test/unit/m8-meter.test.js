"use strict";

// v3 M8: meter-rule inference from counters across guest loads.

const test = require("node:test");
const assert = require("node:assert");
const meter = require("../../src/analyzers/meter");

const START = Date.parse("2026-12-04T10:00:00Z");
const bundleWith = (cookies) => ({ scan: { startedAt: new Date(START).toISOString() }, passes: [{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, storage: { cookies } } }] });
const series = (vals) => vals.map((v, i) => ({ step: i + 1, value: v }));

test("server-set cookie counting up, wall on load 4: limit 3 CONFIRMED, 30-day reset", () => {
  const facts = { paywall: { meters: [{ label: "guest-primary", walls: [{ step: 1, shown: false }, { step: 2, shown: false }, { step: 3, shown: false }, { step: 4, shown: true }], series: { apis: [], storage: [], cookies: [{ key: "mtr", values: series([1, 2, 3, 4]), changes: true, serverSet: true, httpOnly: true }] } }] } };
  const r = meter.run({ bundle: bundleWith([{ name: "mtr", session: false, expires: START / 1000 + 30 * 86400 }]), facts }).facts.meter.rule;
  assert.deepStrictEqual([r.limit.value, r.limit.status, r.step, r.direction, r.location], [3, "CONFIRMED", 1, "up", "server"]);
  assert.strictEqual(r.reset.window, "about 30 days");
});

test("client storage counter, no wall yet: limit only a lower bound; storage never resets; calendar month window", () => {
  const facts = { paywall: { meters: [{ label: "guest-primary", walls: [{ step: 1, shown: false }, { step: 2, shown: false }], series: { apis: [], cookies: [], storage: [{ key: "localStorage[views]", values: series([1, 2]), changes: true }] } }] } };
  const r = meter.run({ bundle: bundleWith([]), facts }).facts.meter.rule;
  assert.strictEqual(r.limit.status, "UNKNOWN"); assert.strictEqual(r.limit.atLeast, 2);
  assert.strictEqual(r.location, "client"); assert.match(r.reset.window, /never/);
  assert.match(meter.windowOf(Date.parse("2027-01-01T00:00:00Z") / 1000, START).window, /calendar month/);
});

test("server API remaining-views counter: down by 1, limit from the remaining count", () => {
  const facts = { paywall: { meters: [{ label: "guest-primary", walls: [{ step: 1, shown: false }, { step: 2, shown: false }], series: { cookies: [], storage: [], apis: [{ endpoint: "GET m.test/api/meter", path: "remaining", values: series([4, 3]), changes: true, numeric: true }, { endpoint: "GET m.test/api/meter", path: "resetAt", values: series(["x", "x"]), changes: false, numeric: false }] } }] } };
  const r = meter.run({ bundle: bundleWith([]), facts }).facts.meter.rule;
  assert.deepStrictEqual([r.direction, r.step, r.limit.value, r.limit.status], ["down", 1, 5, "INFERRED"]);
  assert.match(r.reset.window, /server-stated \(resetAt\)/);
});
