"use strict";

// Golden test for the pure report builder over deterministic synthetic
// evidence. Any change to report wording/sections shows up as a reviewed diff
// of test/golden/synthetic-report.txt (regenerate with RS_UPDATE=1).

const test = require("node:test");
const assert = require("node:assert");
const { buildReport } = require("../../lib/report");
const { syntheticEvidence } = require("../fixtures/synthetic-evidence");
const { compareGolden, firstDiff } = require("../lib/golden");

test("synthetic report matches golden", () => {
  const report = buildReport(syntheticEvidence());
  const g = compareGolden("synthetic-report.txt", report);
  assert.ok(g.ok, "report differs from golden: " + firstDiff(g.expected, g.actual));
});

test("report builder is deterministic for identical evidence", () => {
  assert.strictEqual(buildReport(syntheticEvidence()), buildReport(syntheticEvidence()));
});
