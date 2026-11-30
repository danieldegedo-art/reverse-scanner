"use strict";

// v3 M0d: canary sweep. Unique fake personal data and secrets are planted in
// every channel of test/fixtures/sites/canary.js (served only to the logged-in
// session). After a guest + session scan, no canary may appear - in any of 12
// encodings - in any file the scanner wrote (journals, bundle, reports, HAR,
// SARIF, diff, blobs, settings), in stdout/stderr, or in the progress stream.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable, tmpDir } = require("./harness");
const { sweep, allFiles } = require("../lib/canary");
const site = require("../fixtures/sites/canary");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("canary sweep: no planted personal datum or secret reaches any output", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-canary-");
  fs.writeFileSync(path.join(dir, "s.json"), JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("acct.rscanary.test", "/account"), seedStatePath: path.join(dir, "s.json"), timeoutMs: 280000, env: { RS_SEED_NAME: "Canary" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    assert.ok(res.bundle, "bundle written");
    // The session really saw the personal page (otherwise the sweep proves nothing).
    const sessionPass = res.bundle.passes.find((p) => p.evidence.role && p.evidence.role.state === "session");
    assert.ok(sessionPass, "a session pass ran");
    const reqs = sessionPass.evidence.requests || [];
    assert.ok(reqs.some((r) => /\/api\/u\/\[REDACTED:email:len=\d+\]\/profile/.test(r.url)), "personal API call observed (redacted): " + reqs.map((r) => r.url).join(" | ").slice(0, 600));
    assert.ok(reqs.some((r) => /\/graphql\?operationName=Me&variables=\{/.test(r.url)), "GraphQL GET observed with structure-only variables");
    const stateDir = path.join(res.userData, "reverse-scanner");
    const files = allFiles(stateDir);
    assert.ok(files.some((f) => /bundle\.json$/.test(f)) && files.some((f) => /events\.ndjson\.gz$/.test(f)) && files.some((f) => /\.har$/.test(f)) && files.length >= 10, "the sweep covers the real outputs (" + files.length + " files)");
    // Negative control: the sweep finds a canary that IS present.
    assert.ok(sweep({ canaries: { email: site.CANARIES.email }, dirs: [], texts: { control: "x " + Buffer.from(site.CANARIES.email).toString("base64") } }).length > 0, "sweep detects a base64-encoded canary");
    const hits = sweep({ canaries: site.CANARIES, dirs: [stateDir, res.outDir], texts: { stdout: res.stdout, stderr: res.stderr } });
    assert.deepStrictEqual(hits.slice(0, 20), [], "canaries found in outputs:\n" + hits.slice(0, 20).map((h) => h.canary + " [" + h.variant + "] in " + h.where).join("\n"));
    // Redaction upstream caught everything: the write-time guards had nothing to do.
    assert.strictEqual(res.bundle.guard.hits, 0, "secret guard hits: " + JSON.stringify(res.bundle.guard));
    assert.strictEqual(res.bundle.guard.piiHits || 0, 0, "PII guard hits: " + JSON.stringify(res.bundle.guard));
    // No session-pass screenshot was taken.
    assert.ok((sessionPass.evidence.screenshots || []).every((s) => !s.ok), "no screenshot of the logged-in page");
  } finally { await server.stop(); }
});
