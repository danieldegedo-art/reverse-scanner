"use strict";

// v3 M5 end-to-end: the AST stage decodes the bench bundle's API clients and
// GraphQL documents; precision / recall against the fixture's TRUTH; called
// vs in-code-only joined with traffic; graph claims ingested; the scanner
// never requests an endpoint it only found in code; nothing value-like on disk.

const test = require("node:test");
const assert = require("node:assert");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/bench-jsclient");
const { runScan, e2eAvailable } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;
const norm = (t) => String(t).replace(/\{[^}]*\}/g, "{}");

test("M5 JS code intelligence on the bench bundle (precision / recall vs TRUTH)", { skip, timeout: 240000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("app.jsclient.test", "/"), timeoutMs: 220000 });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1000));
    const ji = res.bundle.facts.jsintel;
    assert.ok(ji, "facts.jsintel present");
    assert.strictEqual(ji.stage.status, "ran", JSON.stringify(ji.stage));
    assert.match(ji.stage.parser, /^acorn 8\.19\.0/);
    assert.ok(ji.stage.counts.parsed >= 1, JSON.stringify(ji.stage));

    // API surface: precision / recall on method + template.
    const truth = site.TRUTH.endpoints;
    const got = ji.endpoints.filter((e) => !e.host || e.host === "app.jsclient.test");
    const key = (m, t) => m + " " + norm(t);
    const truthKeys = new Set(truth.map((e) => key(e.method, e.template)));
    const gotKeys = new Set(got.map((e) => key(e.method, e.template)));
    const tp = Array.from(gotKeys).filter((k) => truthKeys.has(k));
    const precision = tp.length / Math.max(1, gotKeys.size), recall = tp.length / truthKeys.size;
    const diag = JSON.stringify({ fp: Array.from(gotKeys).filter((k) => !truthKeys.has(k)), fn: Array.from(truthKeys).filter((k) => !gotKeys.has(k)) });
    assert.ok(precision >= 0.9, "precision " + precision.toFixed(2) + " " + diag);
    assert.ok(recall >= 0.9, "recall " + recall.toFixed(2) + " " + diag);
    // Called vs in code only, operationIds, parameter / body names.
    for (const t of truth) {
      const e = got.find((x) => key(x.method, x.template) === key(t.method, t.template));
      if (!e) continue;
      assert.strictEqual(e.observed, t.called, key(t.method, t.template) + " observed=" + e.observed);
      if (t.op) assert.strictEqual(e.op, t.op, key(t.method, t.template));
      if (t.query) for (const q of t.query) assert.ok(e.query.includes(q), key(t.method, t.template) + " query " + q);
      if (t.body) assert.deepStrictEqual(e.body.keys, t.body);
    }
    assert.ok(ji.totals.called >= 4 && ji.totals.codeOnly >= 9, JSON.stringify(ji.totals));

    // GraphQL schema mirror.
    for (const t of site.TRUTH.graphql) {
      const o = ji.graphql.ops.find((x) => x.type === t.type && x.name === t.name);
      assert.ok(o, t.type + " " + t.name + " in " + JSON.stringify(ji.graphql.ops.map((x) => x.name)));
      assert.deepStrictEqual(o.vars.map((v) => v.name + ":" + v.type), t.vars);
      assert.deepStrictEqual(o.root, t.root);
      if (t.called !== null) assert.strictEqual(o.observed, t.called, t.name);
    }
    for (const [ty, fs] of Object.entries(site.TRUTH.types)) assert.deepStrictEqual(ji.graphql.typeFields[ty], fs);

    // Graph: code-only endpoints are INFERRED nodes with a code-reference claim.
    const g = res.bundle.graph || res.bundle.facts.bkg;
    assert.ok(g, "graph present");
    assert.ok(JSON.stringify(g).includes("graphql:StarMutation"), "Operation node for a code-only mutation");
    assert.ok(/code-reference/.test(JSON.stringify(g)));

    // Observe-only: no code-only endpoint was ever requested.
    const codeOnly = truth.filter((t) => !t.called);
    for (const r of server.log) {
      const hit = codeOnly.find((t) => r.method === t.method && new RegExp("^/?" + norm(t.template).replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{\}/g, "[^/]+") + "$").test(r.path));
      assert.ok(!hit, "the scanner requested a code-only endpoint: " + r.method + " " + r.path);
    }
    assert.ok(!server.log.some((r) => /^\/(api\/v2\/runs|api\/v3\/pets\/)/.test(r.path)), "export-map / per-pet endpoints never requested");

    // Report block.
    assert.match(res.report, /JS code intelligence \(AST of client code, acorn 8\.19\.0/);
    assert.match(res.report, /API calls decoded from client code: \d+ \(\d+ called in this scan, \d+ in code only\)/);
    assert.match(res.report, /DELETE \/api\/v3\/pets\/\{petId\}\s+\(in code only\)/);
    assert.match(res.report, /mutation StarMutation\(\$id: ID!\) \{ addStar \}/);
    assert.match(res.report, /GraphQL schema mirror: \d+ operation\(s\)/);
    assert.strictEqual(res.guardHits, 0);
  } finally { await server.stop(); }
});
