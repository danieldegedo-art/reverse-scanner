"use strict";

// v3 M10 end-to-end: the knowledge graph inside the app window. After a
// scan, the graph view loads a page of the scan's graph over IPC (with a
// precomputed layout), draws it as SVG under the window's strict CSP, shows
// a node's claims on click and drills into its neighbourhood.

const test = require("node:test");
const assert = require("node:assert");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, runApp, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("in-app knowledge graph: page, node details, neighbourhood, no CSP errors", { skip, timeout: 240000 }, async () => {
  const site = require("../fixtures/sites/bench-pocketbase");
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const userData = tmpDir("rs-graph-");
  try {
    const res = await runScan({ url: server.url(site.hosts[0], "/"), userData, timeoutMs: 180000 });
    assert.strictEqual(res.code, 0, res.stderr.slice(-1000));
    const app = await runApp({ userData, env: { RS_GRAPH_PROBE: path.basename(res.scanDir) } });
    const m = /\[graphprobe\] (.+)/.exec(app.stdout);
    assert.ok(m, "probe ran\n" + app.stdout.slice(-1500) + app.stderr.slice(-1500));
    const p = JSON.parse(m[1]);
    assert.ok(p.nodes >= 10 && p.edges >= 5, JSON.stringify(p));
    assert.ok(p.types >= 4, "type filter lists the node types");
    assert.match(p.pager, /page 1 \/ \d+ \(\d+ nodes\)/);
    assert.match(p.details, /(CONFIRMED|INFERRED|NOT DETERMINED|CONTRADICTED)/, "node details show the label");
    assert.match(p.focusBar, /neighbourhood of one node/);
    assert.ok(p.focusNodes >= 1);
    assert.deepStrictEqual(p.consoleErrors.filter((e) => /Content Security Policy|Refused/i.test(e)), []);
  } finally { await server.stop(); }
});
