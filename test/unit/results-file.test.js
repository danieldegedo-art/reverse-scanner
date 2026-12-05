"use strict";

// The all-in-one results file: self-contained (no script runs, nothing
// external loads), every section present, the data embedded and parseable,
// no session value in it, and a stable download name.

const test = require("node:test");
const assert = require("node:assert");
const R = require("../../src/report/results");
const { syntheticEvidence } = require("../fixtures/synthetic-evidence");

function bundle() {
  const b = syntheticEvidence();
  b.facts = Object.assign({}, b.facts, require("../../src/analyzers/gate").run({ bundle: b, facts: b.facts }).facts);
  return b;
}

test("results file: self-contained, all sections, embedded data, download name", () => {
  const b = bundle();
  const html = R.renderResults(b, { reportText: "PAYWALL MAP - example.com\n</script><script>alert(1)</script>" });
  for (const h of ["The answer", "The paywall flow", "All paywall endpoints", "How much we covered", "How the gate works, step by step", "What couldn't be checked", "Next step", "Full report and evidence"]) assert.ok(html.includes(">" + h), h);
  const csp = /Content-Security-Policy" content="([^"]+)"/.exec(html)[1].replace(/&#39;/g, "'");
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'none'/);
  assert.ok(!/<script(?! type="application\/json")/.test(html), "no executable script");
  assert.ok(!/(src|href)="https?:/.test(html), "nothing external loads");
  assert.ok(!html.includes("<script>alert(1)"), "report text is escaped");
  const m = /<script type="application\/json" id="rs-data">([\s\S]*?)<\/script>/.exec(html);
  const data = JSON.parse(m[1]);
  assert.strictEqual(data.schema, "rs.results/1");
  assert.ok(Array.isArray(data.answer) && data.answer.length === 8);
  assert.ok(data.flow && Array.isArray(data.flow.endpoints));
  assert.match(R.resultsFileName(b), /^[a-z0-9.-]+-paywall-map-\d{4}-\d{2}-\d{2}\.html$/);
});

test("results file: no cookie or token value from the scan appears in it", () => {
  const b = bundle();
  const html = R.renderResults(b, { reportText: "" });
  const values = [];
  for (const p of b.passes || []) for (const c of (p.evidence.cookies && p.evidence.cookies.list) || []) if (c.value) values.push(c.value);
  for (const v of values) assert.ok(!html.includes(v), "cookie value leaked");
  assert.ok(!/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/.test(html), "no token-shaped value");
});
