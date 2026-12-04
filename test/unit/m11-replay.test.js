"use strict";

// v3 M11: recorded-journal fixtures. A real Conduit scan's (redacted)
// journals are replayed through every collector and analyzer without
// Electron; a canonical summary of the decode is compared to a golden
// (regenerate with RS_UPDATE=1 after an intended change).

const test = require("node:test");
const assert = require("node:assert");
const path = require("path");
const { replay } = require("../../tools/replay");
const { compareGolden } = require("../lib/golden");
const { flattenShape } = require("../../src/protocols/shapes");

const noPort = (s) => String(s).replace(/:\d+(?=\/|$| |#)/g, "");

function canonical(bundle) {
  const f = bundle.facts || {};
  const L = [];
  const ops = ((f.api && f.api.operations) || []).map((o) => noPort(o.method + " " + o.host + o.template) + (o.codeOnly ? " [code-only]" : "") + " styles=" + o.styles.join("+") + " states=" + JSON.stringify(o.statusByState || {}) + (o.pagination ? " pagination=" + o.pagination.style : "") + " auth=" + (((o.auth || []).find((a) => a.scheme === "enforcement") || {}).enforcement || {}).label + " fields=" + Object.entries(o.responses || {}).map(([st, r]) => st + ":" + (r.shape ? flattenShape(r.shape, { max: 40 }).map((x) => x.path + "/" + x.type).join(",") : "-")).join(";")).sort();
  L.push("# operations", ...ops);
  L.push("# authz gates", ...(((f.authz && f.authz.rows) || []).map((r) => noPort(r.key) + " " + (r.gate || "-") + " " + r.label).sort()));
  L.push("# value flows", ...(((f.provenance && f.provenance.edges) || []).map((e) => noPort(e.from.op) + " " + e.from.at + " -> " + noPort(e.to.op) + " " + e.to.at + " " + e.label).sort()));
  L.push("# part 0", ...(((f.decoded && f.decoded.sentences) || []).map((s) => s.status + " " + s.topic)));
  const g = bundle.graph || { stats: {} };
  L.push("# graph", "nodes by type " + JSON.stringify(g.stats.byType || {}), "labels " + JSON.stringify(g.stats.byLabel || {}));
  return L.join("\n") + "\n";
}

test("replaying the recorded Conduit journals reproduces the decode", () => {
  const { bundle, report } = replay(path.join(__dirname, "..", "fixtures", "journals", "conduit"));
  assert.match(report, /0\. DECODED BACKEND/);
  const ops = bundle.facts.api.operations;
  assert.ok(ops.some((o) => o.template === "/api/articles/{article_slug}"), "the slug template is rebuilt from the journal alone");
  const g = compareGolden("replay-conduit.txt", canonical(bundle));
  assert.ok(g.ok, g.message);
});
