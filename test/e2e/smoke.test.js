"use strict";

// End-to-end: real Electron scan of the basic fixture site.
// - report matches the reviewed golden file (normalized)
// - observe-only: the scanner never submits the POST form and never follows
//   the logout link
// - the operator's real userData is never touched (isolated per run)

const test = require("node:test");
const assert = require("node:assert");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable } = require("./harness");
const { compareGolden, firstDiff } = require("../lib/golden");

const avail = e2eAvailable();

test("basic fixture scan", { skip: avail.ok ? false : avail.reason, timeout: 180000 }, async () => {
  const server = createFixtureServer({ sites: [require("../fixtures/sites/basic")] });
  await server.start();
  try {
    const url = server.url("news.rsfix.test", "/article");
    const res = await runScan({ url });
    assert.ok(res.report, "report was written\n" + res.stdout.slice(-2000) + "\n" + res.stderr.slice(-2000));
    assert.strictEqual(res.code, 0, "electron exited cleanly");

    const g = compareGolden("e2e-basic.txt", res.report);
    assert.ok(g.ok, "report differs from golden e2e-basic.txt: " + firstDiff(g.expected, g.actual));

    // Golden bundle facts (normalized): the finding list and the per-pass
    // evidence shape, so analyzer / collector regressions show up as a diff.
    const b = res.bundle;
    const facts = []
      .concat(b.findings.map((f) => "finding " + f.severity + "/" + f.confidence + " " + f.rule + " :: " + f.title))
      .concat(b.passes.map((p) => "pass " + p.label + " status=" + p.evidence.status + " requests=" + p.evidence.requests.length + " loads=" + p.evidence.loads.length + " frames=" + p.evidence.frames.length + " text=" + p.evidence.text.map((t) => t.ok).join(",")))
      .concat(["schema " + b.schema, "analyzers " + b.runs.analyzers.map((a) => a.id + ":" + a.status).join(",")]);
    const gb = compareGolden("e2e-basic-bundle.txt", facts.join("\n") + "\n");
    assert.ok(gb.ok, "bundle facts differ from golden e2e-basic-bundle.txt: " + firstDiff(gb.expected, gb.actual));

    // Observe-only guarantees, proven from the server's own request log.
    assert.strictEqual(server.requestsTo("news.rsfix.test", "/subscribe").length, 0, "form was never submitted");
    assert.strictEqual(server.requestsTo("news.rsfix.test", "/logout").length, 0, "logout link never followed");
    const nonGet = server.log.filter((e) => e.method !== "GET" && e.path !== "/__rs/probe");
    assert.deepStrictEqual(nonGet.map((e) => e.method + " " + e.path), [], "scanner issued only GET requests");
  } finally {
    await server.stop();
  }
});
