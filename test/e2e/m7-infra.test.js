"use strict";

// M7 end-to-end: the infrastructure bench (test/fixtures/sites/bench-infra.js).
//  - edge vendors and POPs decoded from the page's own responses;
//  - provider attribution UNKNOWN (every host resolves to loopback: proxy
//    guard), never a guess;
//  - tech stack precision / recall against the bench truth, CONFIRMED only
//    with two signal classes;
//  - service boundaries: adjusted Rand index >= 0.9 against the truth,
//    gateways attributed to the right services;
//  - value-free: no trace / request / ray id on disk; graph claims fused.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/bench-infra");
const { runScan, e2eAvailable } = require("./harness");
const { adjustedRand } = require("../../src/infra/services");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;
const T = site.TRUTH;

function grepTree(dir, needle) {
  const hits = [];
  const walk = (d) => {
    let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of ents) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else { try { const b = fs.readFileSync(p); if (b.includes(needle)) hits.push(p); else { try { if (require("zlib").gunzipSync(b).includes(needle)) hits.push(p + " (gzip)"); } catch (x) {} } } catch (x) {} }
    }
  };
  walk(dir);
  return hits;
}

test("infra bench: edges, stack precision / recall, service ARI, value-free", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("www.rsinfra.test", "/"), timeoutMs: 280000, env: { RS_SMOKE_LOADS: "1" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const b = res.bundle, I = b.facts.infra;
    assert.ok(I, "facts.infra present");

    // Edge vendors per host and POPs.
    for (const [host, vendor] of Object.entries(T.edge)) {
      const h = I.hosts.find((x) => x.host === host);
      assert.ok(h, "host " + host);
      assert.strictEqual(h.edge[0] && h.edge[0].vendor, vendor, host + ": " + JSON.stringify(h.edge));
      assert.strictEqual(h.provider && h.provider.label, "UNKNOWN", "loopback / one address: never attributed");
    }
    for (const [host, [vendor, code]] of Object.entries(T.pops)) {
      const h = I.hosts.find((x) => x.host === host);
      assert.ok(h.pops.some((p) => p.vendor === vendor && p.code === code && p.role === "edge" && /Frankfurt/.test(p.city || "")), host + " " + JSON.stringify(h.pops));
    }
    const app = I.hosts.find((x) => x.host === "app.rsinfra.test");
    assert.deepStrictEqual(app.pops.map((p) => p.code + ":" + p.role), ["fra1:edge", "iad1:function"]);
    const cat = I.hosts.find((x) => x.host === "cat.rsinfra.test");
    assert.ok(cat.pops.some((p) => p.code === "IAD" && p.role === "shield"));
    assert.ok(cat.timing.upstreamMs && cat.timing.upstreamMs.p50 === 11);

    // Tech stack: precision / recall against the truth.
    const detected = I.stack.filter((t) => t.label === "CONFIRMED" || t.label === "INFERRED").map((t) => t.tech);
    const ok = detected.filter((t) => T.acceptable.includes(t));
    const precision = detected.length ? ok.length / detected.length : 0;
    const recall = T.required.filter((t) => detected.includes(t)).length / T.required.length;
    const msg = "detected: " + JSON.stringify(I.stack.map((t) => t.tech + ":" + t.label));
    assert.ok(precision >= 0.8, "precision " + precision + " " + msg);
    assert.ok(recall >= 0.9, "recall " + recall + " " + msg);
    for (const t of I.stack.filter((x) => x.label === "CONFIRMED")) {
      assert.ok(T.acceptable.includes(t.tech), "CONFIRMED precision: " + t.tech);
      assert.ok(Object.values(t.classes).filter((c) => c.c >= 0.5).length >= 2, t.tech + " CONFIRMED with two classes");
    }
    for (const t of T.confirmed) assert.ok(I.stack.some((x) => x.tech === t && x.label === "CONFIRMED"), t + " CONFIRMED; " + msg);
    assert.ok(I.body.errorEnvelopes["spring-boot"] >= 2 && I.body.errorEnvelopes["fastapi-validation"] >= 1, JSON.stringify(I.body));
    assert.ok(I.body.errorPages["express-cannot"] >= 2);

    // Service boundaries: ARI against the truth.
    const truth = [], pred = [];
    I.services.forEach((s) => s.endpoints.forEach((k) => {
      const m = /^[A-Z]+ ([^/]+)(\/.*)$/.exec(k);
      truth.push(T.serviceOf(m[1], m[2])); pred.push(s.id);
    }));
    const ari = adjustedRand(truth, pred);
    assert.ok(ari >= 0.9, "ARI " + ari + " " + JSON.stringify(I.services.map((s) => [s.id, s.name, s.endpoints])));
    console.log("m7 bench: precision=" + precision.toFixed(2) + " recall=" + recall.toFixed(2) + " ARI=" + ari.toFixed(3) + " stack=" + I.stack.map((t) => t.tech + ":" + t.label).join(","));
    assert.strictEqual(I.services.length, T.services.length);
    for (const [svc, gw] of Object.entries(T.gateways)) {
      const s = I.services.find((x) => T.serviceOf(x.endpoints[0].split(" ")[1].split("/")[0], "/" + x.endpoints[0].split(" ")[1].split("/").slice(1).join("/")) === svc);
      assert.ok(s && s.layers.gateway.some((g) => g.gateway === gw), svc + " gateway " + gw + ": " + JSON.stringify(s && s.layers));
    }
    const web = I.services.find((s) => /^www\./.test(s.name));
    assert.ok(web && !web.layers.gateway.length, "the page has no gateway");

    // Graph: technologies and services fused by the knowledge graph.
    const g = b.graph;
    assert.ok(g.nodes.some((n) => n.id === "Technology:Express" && n.label === "CONFIRMED"));
    assert.ok(g.nodes.some((n) => n.type === "Service"));
    assert.ok(g.edges.some((e) => e.type === "partOf"));
    assert.ok(g.stats.sources.infra > 0);

    // Report section.
    assert.match(res.report, /7A\. INFRASTRUCTURE, EDGE, PROVIDERS & TECH STACK/);
    assert.match(res.report, /\[CONFIRMED\] Express/);

    // Value-free at rest: ray / request / trace ids never on disk.
    const scanDir = res.scanDir || path.dirname(res.reportPath);
    for (const needle of ["6f1e2d3c4b5a69788796a5b4c3d2e1f0", "k7f2q-", "kiad7000025", "8a1b2c3d4e5f"]) {
      assert.deepStrictEqual(grepTree(scanDir, needle), [], "id on disk: " + needle);
    }
    assert.deepStrictEqual(res.guardHits || [], []);
  } finally {
    await server.stop();
  }
});
