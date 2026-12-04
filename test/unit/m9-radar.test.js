"use strict";

// v3 M9: change radar (semantic diff of two decodes) and release cadence.

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf } = require("../../src/protocols/shapes");
const R = require("../../src/model/radar");
const { diffBundles, diffLines } = require("../../src/model/diff");

const KEY = "22".repeat(32);
const sh = (o) => shapeOf(o, { key: KEY });
const enf = (required) => ({ scheme: "enforcement", enforcement: { required, label: "CONFIRMED" } });
function op(key, extra) { const [method, rest] = key.split(" "); const host = rest.split("/")[0]; return Object.assign({ key, method, host, template: rest.slice(host.length), firstParty: true, codeOnly: false, responses: {}, auth: [], styles: ["rest"], count: 1, evidence: [] }, extra || {}); }
function bundle(id, at, ops, nodes, scripts) {
  return { schema: "rs.bundle/2", scan: { id, startedAt: at, target: "https://shop.test/" }, passes: [{ label: "guest", evidence: { requests: (scripts || []).map(([u, h]) => ({ url: u, resourceType: "script", bodySri384: h })) } }], findings: [], facts: { api: { operations: ops } }, graph: { nodes: nodes || [], edges: [] } };
}

test("radar: operations, fields, auth, services, technologies, prices, releases", () => {
  const base = bundle("a", "2026-01-01T00:00:00Z", [
    op("GET shop.test/api/orders/{int}", { responses: { 200: { count: 1, shape: sh({ id: 1, total: 2.5, coupon: "x", items: [{ sku: "a" }] }) } }, auth: [enf(true)] }),
    op("GET shop.test/api/legacy"),
    op("GET shop.test/api/promo"),
  ], [
    { id: "Service:orders", type: "Service", key: "orders", label: "INFERRED", attrs: {} },
    { id: "Technology:nextjs", type: "Technology", key: "nextjs", label: "CONFIRMED", attrs: { version: "14.2.0" } },
    { id: "Plan:pro-monthly", type: "Plan", key: "pro-monthly", label: "CONFIRMED", attrs: { amountMinor: 1900, currency: "USD", interval: "month" } },
  ], [["https://shop.test/_next/app.js", "sha384-aaa"], ["https://cdn.analytics.test/a.js", "sha384-zzz"]]);
  const cur = bundle("b", "2026-02-01T00:00:00Z", [
    op("GET shop.test/api/orders/{int}", { responses: { 200: { count: 1, shape: sh({ id: "1", total: 2.5, items: [{ sku: "a", qty: 1 }], tax: 0.2 }) } }, auth: [enf(false)] }),
    op("GET shop.test/api/promo", { codeOnly: true }),
    op("POST shop.test/api/checkout"),
  ], [
    { id: "Service:orders", type: "Service", key: "orders", label: "INFERRED", attrs: {} },
    { id: "Service:billing", type: "Service", key: "billing", label: "INFERRED", attrs: {} },
    { id: "Technology:nextjs", type: "Technology", key: "nextjs", label: "CONFIRMED", attrs: { version: "15.0.1" } },
    { id: "Plan:pro-monthly", type: "Plan", key: "pro-monthly", label: "CONFIRMED", attrs: { amountMinor: 2400, currency: "USD", interval: "month" } },
  ], [["https://shop.test/_next/app.js", "sha384-bbb"], ["https://cdn.analytics.test/a.js", "sha384-zzz"]]);
  const r = R.changeRadar(base, cur);
  const by = (k) => r.events.filter((e) => e.kind === k);
  assert.strictEqual(by("operation-added")[0].subject, "POST shop.test/api/checkout");
  assert.strictEqual(by("operation-removed")[0].subject, "GET shop.test/api/legacy");
  assert.strictEqual(by("operation-removed")[0].status, "INFERRED", "absence is never CONFIRMED");
  assert.match(by("fields-added")[0].detail, /tax/);
  assert.match(by("fields-added")[0].detail, /qty/);
  assert.match(by("fields-removed")[0].detail, /coupon/);
  assert.match(by("fields-retyped")[0].detail, /\$\.id: integer -> string/);
  assert.match(by("auth-changed")[0].detail, /no longer requires authentication/);
  assert.strictEqual(by("service-added")[0].subject, "billing");
  assert.strictEqual(by("technology-upgraded")[0].detail, "14.2.0 -> 15.0.1");
  assert.match(by("price-changed")[0].detail, /1900 USD\/month -> 2400 USD\/month/);
  assert.strictEqual(by("release").length, 1, "first-party script change is a release; third-party scripts are ignored");
  assert.strictEqual(r.events[0].severity, "major", "sorted most severe first");
  assert.ok(!by("operation-removed").some((e) => /promo/.test(e.subject)), "an operation still referenced in code is not removed");
  // Wired into the diff and its text.
  const d = diffBundles(base, cur, { history: [{ startedAt: "2025-12-01T00:00:00Z", release: { fingerprint: "x0" } }, { startedAt: "2026-01-01T00:00:00Z", release: R.releaseFingerprint(base) }] });
  assert.ok(d.radar && d.radar.total === r.total);
  assert.match(diffLines(d).join("\n"), /Change radar: \d+ semantic change/);
  assert.strictEqual(d.radar.cadence.releasesSeen, 2);
});

test("radar: value-free - unpublishable field names never appear", () => {
  const EMAIL = ["a", "b.test"].join("@");
  const base = bundle("a", "2026-01-01T00:00:00Z", [op("GET shop.test/api/x", { responses: { 200: { shape: sh({ ok: true }) } } })]);
  const cur = bundle("b", "2026-01-02T00:00:00Z", [op("GET shop.test/api/x", { responses: { 200: { shape: sh({ ok: true, [EMAIL]: 1, "u1234567890": 2 }) } } })]);
  const s = JSON.stringify(R.changeRadar(base, cur));
  assert.ok(!s.includes(EMAIL) && !s.includes("u1234567890"));
});

test("release cadence: lower bound from scan history; UNKNOWN with one scan", () => {
  assert.strictEqual(R.releaseCadence([{ startedAt: "2026-01-01T00:00:00Z", release: { fingerprint: "a" } }]).status, "UNKNOWN");
  const c = R.releaseCadence([
    { startedAt: "2026-01-01T00:00:00Z", release: { fingerprint: "a" } },
    { startedAt: "2026-01-08T00:00:00Z", release: { fingerprint: "b" } },
    { startedAt: "2026-01-15T00:00:00Z", release: { fingerprint: "b" } },
    { startedAt: "2026-01-22T00:00:00Z", release: { fingerprint: "c" } },
  ]);
  assert.strictEqual(c.releasesSeen, 2); assert.strictEqual(c.medianDaysBetween, 14); assert.strictEqual(c.status, "INFERRED");
  assert.match(c.text, /at least this frequent/);
});
