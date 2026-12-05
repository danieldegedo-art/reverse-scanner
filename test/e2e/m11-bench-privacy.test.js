"use strict";

// v3 M11 end-to-end: the new bench fixtures carry planted personal-looking
// values (usernames in Next dynamic routes, emails and names inside
// protobuf messages and RPC params). No planted value may reach any file of
// the scan directory (bundle, journal, HAR, reports, exports, .proto).

const test = require("node:test");
const assert = require("node:assert");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable } = require("./harness");
const { sweep } = require("../lib/canary");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

for (const name of ["bench-next", "bench-connect", "bench-procrpc"]) {
  test("M11 privacy: " + name + " leaves no planted value in any output", { skip, timeout: 200000 }, async () => {
    const site = require("../fixtures/sites/" + name);
    const server = createFixtureServer({ sites: [site] });
    await server.start();
    try {
      const res = await runScan({ url: server.url(site.hosts[0], "/"), timeoutMs: 180000 });
      assert.strictEqual(res.code, 0, res.stdout.slice(-2000) + res.stderr.slice(-1000));
      const hits = sweep({ canaries: site.CANARIES, dirs: [res.scanDir], texts: { report: res.report || "" } });
      assert.deepStrictEqual(hits.slice(0, 10).map((h) => h.canary + " [" + h.variant + "] in " + h.where), []);
    } finally { await server.stop(); }
  });
}
