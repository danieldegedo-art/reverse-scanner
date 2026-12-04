"use strict";

// v3 M6 end-to-end: a real scan of the ID zoo (test/fixtures/sites/
// bench-ids.js). The data model decoded from the page's own traffic is scored
// against TRUTH (entity / relation F1, cardinality, ID-kind accuracy, zero
// false decodes on decoys, published month buckets), erd.mmd and schema.dbml
// are written, the opt-in volume estimate is disclosed, the scan stayed
// observe-only, and no ID value, exact timestamp or personal text reaches any
// file the scanner wrote (canary sweep).

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable } = require("./harness");
const { sweep } = require("../lib/canary");
const { scoreDatamodel } = require("../lib/dm-score");
const site = require("../fixtures/sites/bench-ids");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("data model and ID forensics decoded from the ID zoo match the ground truth; nothing raw at rest", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("ids.rsbench.test", "/"), timeoutMs: 280000, env: { RS_CAPS_JSON: JSON.stringify({ idVolumeEstimate: true }) } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const dm = res.bundle.facts.datamodel;
    assert.ok(dm, "facts.datamodel written");
    const s = scoreDatamodel(dm, site.TRUTH);
    assert.ok(s.entity.f1 >= 0.95, "entity F1 " + JSON.stringify(s.entity) + ": " + s.entities.join(", "));
    assert.ok(s.relation.f1 >= 0.9, "relation F1 " + JSON.stringify(s.relation) + ": " + s.predictedPairs.join(", "));
    assert.ok(s.cardinality.n >= 7 && s.cardinality.miss.length === 0, JSON.stringify(s.cardinality));
    assert.ok(s.idKind.accuracy >= 0.95, "ID kind accuracy " + s.idKind.accuracy + ": " + s.idKind.miss.join("; "));
    assert.deepStrictEqual(s.decoyFalse, [], "false decodes on decoys");
    assert.deepStrictEqual(s.monthMiss, [], "published month buckets");
    const user = dm.entities.find((e) => e.name === site.TRUTH.ownAccount);
    assert.ok(user && user.ownAccount && !user.created.published, "own account entity never dated");
    // Labels from the fusion; the server-stated FK is CONFIRMED; tech claims.
    assert.ok(res.bundle.graph.edges.some((e) => e.type === "refersTo" && e.from === "Entity:Order" && e.to === "Entity:User" && e.label === "CONFIRMED"));
    const techs = Object.fromEntries(dm.technologies.map((t) => [t.name, t.label]));
    for (const t of site.TRUTH.technologies) { assert.ok(techs[t.name], t.name + " fingerprinted: " + JSON.stringify(techs)); if (t.label) assert.strictEqual(techs[t.name], t.label); }
    // Opt-in volume estimate ran and is disclosed.
    assert.ok(dm.stats.volumeEstimate && dm.notes.some((n) => /Volume estimation: ON/.test(n)));
    assert.ok(dm.entities.find((e) => e.name === "Product").volume, "volume estimate for sequential integer IDs");
    // Outputs.
    const mmd = fs.readFileSync(path.join(res.scanDir, "erd.mmd"), "utf-8");
    const dbml = fs.readFileSync(path.join(res.scanDir, "schema.dbml"), "utf-8");
    assert.match(mmd, /^erDiagram$/m); assert.match(mmd, /Order }o--\|\| User/);
    assert.match(dbml, /^Table "?order"? \{/m); assert.match(dbml, /^Ref: /m);
    assert.match(res.report, /DECODED DATA MODEL & ID FORENSICS/);
    // Observe-only: only what the page requested (the DRF "next" link is never followed).
    assert.ok(!server.log.some((l) => /page=2/.test(l.search || "")), "no request the page did not make");
    // No ID value, exact timestamp, cursor or personal text anywhere.
    const hits = sweep({ canaries: site.CANARIES, dirs: [path.join(res.userData, "reverse-scanner"), res.outDir], texts: { stdout: res.stdout, stderr: res.stderr } });
    assert.deepStrictEqual(hits.slice(0, 10), [], hits.slice(0, 10).map((h) => h.canary + " [" + h.variant + "] in " + h.where).join("\n"));
  } finally { await server.stop(); }
});
