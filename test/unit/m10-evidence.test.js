"use strict";

// v3 M10: evidence pane - refs resolve to the (redacted) journal records of
// the scan; bounded; pass labels cannot escape the scan directory.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const { evidenceLines } = require("../../src/store/evidence-lines");

test("evidence lines: request refs (with and without a session prefix), bounds, traversal refused", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-ev-"));
  const pdir = path.join(dir, "passes", "guest-primary");
  fs.mkdirSync(pdir, { recursive: true });
  const evs = [
    { t: 1, m: "Network.requestWillBeSent", p: { requestId: "11", request: { url: "https://a.test/api/x", method: "GET" } } },
    { t: 2, m: "Network.responseReceived", p: { requestId: "11", response: { status: 200 } } },
    { t: 3, sid: "S1", m: "Network.requestWillBeSent", p: { requestId: "7", request: { url: "https://a.test/frame" } } },
    { t: 4, m: "rs.cookies", p: { cookies: [{ name: "sid" }] } },
  ];
  fs.writeFileSync(path.join(pdir, "events.ndjson.gz"), zlib.gzipSync(evs.map((e) => JSON.stringify(e)).join("\n")));
  const r = evidenceLines(dir, [{ t: "req", pass: "guest-primary", id: "11" }, { t: "req", pass: "guest-primary", id: "S1|7" }, { t: "cookie", pass: "guest-primary", id: "sid" }, { t: "req", pass: "../../etc", id: "1" }, { t: "zzz", pass: "guest-primary", id: "1" }]);
  assert.strictEqual(r[0].lines.length, 2); assert.match(r[0].lines[0], /requestWillBeSent/);
  assert.strictEqual(r[1].lines.length, 1);
  assert.strictEqual(r[2].lines.length, 1);
  assert.strictEqual(r[3].error, "no journal for this pass");
  assert.strictEqual(r[4].error, "unsupported reference");
  assert.strictEqual(evidenceLines(dir, Array.from({ length: 50 }, () => ({ t: "req", pass: "guest-primary", id: "11" }))).length, 10, "at most 10 refs");
});
