"use strict";

// M11 end-to-end: the opt-in bounded crawl follows GET links on the same host
// breadth-first to depth 2, honours robots.txt, skips logout / delete links,
// off-site links, assets and duplicate path templates, never submits forms,
// waits >= 2 s between pages, and re-scans the most interesting page in the
// other state. Without the opt-in nothing beyond the target is loaded.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/crawlsite");
const { runScan, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("bounded crawl: robots, denylist, depth, templates, delay, re-scan in other states", { skip, timeout: 400000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-crawl-");
  fs.writeFileSync(path.join(dir, "s.json"), JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("site.rscrawl.test", "/"), seedStatePath: path.join(dir, "s.json"), timeoutMs: 380000, env: { RS_SMOKE_CRAWL: "1", RS_CRAWL_RESCAN_TOP: "1", RS_SEED_NAME: "Sub" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1000));
    const c = res.bundle.crawl;
    assert.ok(c && !c.error, JSON.stringify(c));
    const pages = c.pages.map((p) => new URL(p.url).pathname).sort();
    assert.deepStrictEqual(pages, ["/a", "/a/deep", "/b", "/items/1"].sort(), JSON.stringify(c.pages));
    assert.ok(c.skipped.robots >= 1 && c.skipped.denylist >= 2 && c.skipped.offsite >= 1 && c.skipped.duplicateTemplate >= 1 && c.skipped.asset >= 1 && c.skipped.depth >= 1, JSON.stringify(c.skipped));
    const docs = server.log.filter((e) => e.host === "site.rscrawl.test" && e.method === "GET" && !/\.(txt|pdf|ico)$/.test(e.path));
    for (const bad of ["/admin", "/logout", "/account/delete", "/a/deep/deeper", "/items/2", "/doc.pdf"]) assert.ok(!server.log.some((e) => e.path === bad), bad + " was requested");
    assert.ok(!server.log.some((e) => e.path === "/form-target"), "forms are never submitted");
    assert.ok(server.log.every((e) => e.method === "GET" || e.method === "HEAD"), "GET only");
    // >= 2 s between consecutive crawl page loads.
    const crawlTimes = ["/a", "/b", "/items/1", "/a/deep"].map((p) => server.log.find((e) => e.path === p)).filter(Boolean).map((e) => e.t).sort((x, y) => x - y);
    for (let i = 1; i < crawlTimes.length; i++) assert.ok(crawlTimes[i] - crawlTimes[i - 1] >= 1900, "delay " + (crawlTimes[i] - crawlTimes[i - 1]) + " ms");
    // Most interesting page (/b: paywall overlay + markup) re-scanned in the guest state.
    assert.strictEqual(c.rescans.length, 1, JSON.stringify(c.rescans));
    const b = c.pages.find((p) => /\/b$/.test(p.url));
    assert.strictEqual(c.rescans[0].of, b.label);
    assert.strictEqual(c.rescans[0].state, "guest");
    assert.ok(res.bundle.passes.some((p) => p.label === b.label + "-guest"));
    assert.ok(res.bundle.activeRequests.some((a) => /robots\.txt/.test(a.url)));
    assert.match(res.report, /Bounded crawl \(opt-in\): 4 page\(s\)/);
  } finally { await server.stop(); }
});

test("no crawl without the opt-in", { skip, timeout: 120000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("site.rscrawl.test", "/") });
    assert.strictEqual(res.code, 0);
    assert.strictEqual(res.bundle.crawl, null);
    assert.deepStrictEqual(Array.from(new Set(server.log.filter((e) => e.host === "site.rscrawl.test").map((e) => e.path))), ["/"]);
  } finally { await server.stop(); }
});
