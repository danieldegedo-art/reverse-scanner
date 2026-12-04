"use strict";

// v3 M10 end-to-end: the in-app Backend Atlas viewer loads a scan's atlas,
// renders its views, and its lockdown holds (no network, no navigation, no
// Node in the page, no console errors).

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { runApp, e2eAvailable, tmpDir } = require("./harness");
const { renderAtlas } = require("../../src/report/atlas");

const avail = e2eAvailable();

test("Backend Atlas opens in the locked-down in-app viewer", { skip: avail.ok ? false : avail.reason, timeout: 120000 }, async () => {
  const bundle = { scan: { id: "s", target: "https://shop.test/", startedAt: "2026-01-01T00:00:00Z" }, findings: [], passes: [], facts: { api: { operations: [
    { key: "GET shop.test/api/me", method: "GET", host: "shop.test", template: "/api/me", firstParty: true, codeOnly: false, count: 2, styles: ["rest-json"], states: ["session", "guest"], statusByState: { session: [200], guest: [401] }, responses: {}, auth: [] },
    { key: "GET shop.test/api/tags", method: "GET", host: "shop.test", template: "/api/tags", firstParty: true, codeOnly: false, count: 1, styles: ["rest-json"], states: ["guest"], statusByState: { guest: [200] }, responses: {}, auth: [] },
  ] } }, graph: { nodes: [{ id: "Host:shop.test", type: "Host", key: "shop.test", label: "CONFIRMED", attrs: { firstParty: true } }], edges: [] } };
  const dir = tmpDir("rs-atlas-");
  const file = path.join(dir, "atlas.html");
  fs.writeFileSync(file, renderAtlas(bundle, {}));
  const res = await runApp({ env: { RS_ATLAS_PROBE: file } });
  const m = /\[atlasprobe\] (.+)/.exec(res.stdout);
  assert.ok(m, "probe output\n" + res.stdout.slice(-1500) + res.stderr.slice(-1500));
  const p = JSON.parse(m[1]);
  assert.deepStrictEqual(p.tabs, ["Overview", "Ask", "Service map", "Endpoints & access", "Data model", "Changes", "Evidence"]);
  assert.strictEqual(p.rows, 2);
  assert.strictEqual(p.fetchBlocked, true, "the page cannot reach the network");
  assert.strictEqual(p.node, false, "no Node in the page");
  assert.ok(p.urlAfterNavigationAttempt.startsWith("file:"), "navigation away is blocked: " + p.urlAfterNavigationAttempt);
  // The only console errors allowed are the CSP refusing the probe's own fetch.
  assert.ok(p.errors.some((e) => /example\.invalid/.test(e) && /Content Security Policy/.test(e)), "the CSP refused the probe's fetch");
  assert.deepStrictEqual(p.errors.filter((e) => !/example\.invalid/.test(e)), []);
});
