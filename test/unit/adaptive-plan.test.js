"use strict";

// The automatic plan's load policy (src/engine/adaptive.js): when to load
// again, back off, visit another article, or stop - always within a cap.

const test = require("node:test");
const assert = require("node:assert");
const { createPolicy, siblingLinks } = require("../../src/engine/adaptive");

// Feed a sequence of load summaries; return the decisions until a stop.
function play(policy, loads) {
  const out = [];
  for (let i = 0; i < loads.length; i++) {
    const d = policy.after(i + 1, loads[i]);
    out.push(d);
    if (d.stop) break;
  }
  return out;
}
const L = (wall, extra) => Object.assign({ wall, docStatus: 200, counters: {} }, extra || {});

test("guest: a meter is followed until the wall appears and stays", () => {
  const d = play(createPolicy({ kind: "guest" }), [L(false, { counters: { "c:pv": 1 } }), L(false, { counters: { "c:pv": 2 } }), L(false, { counters: { "c:pv": 3 } }), L(true, { counters: { "c:pv": 4 } }), L(true), L(true)]);
  assert.strictEqual(d.length, 5, "load 5 confirms the wall of load 4");
  assert.strictEqual(d[4].reason, "wall");
});

test("guest: a wall on the first load is confirmed by one more load", () => {
  const d = play(createPolicy({ kind: "guest" }), [L(true), L(true), L(true)]);
  assert.strictEqual(d.length, 2);
  assert.strictEqual(d[1].reason, "wall");
});

test("guest: no wall and no moving counter stops after 4 loads", () => {
  const d = play(createPolicy({ kind: "guest" }), Array.from({ length: 12 }, () => L(false)));
  assert.strictEqual(d.length, 4);
  assert.strictEqual(d[3].reason, "no-wall");
});

test("guest: a moving counter keeps loading, within the cap", () => {
  const d = play(createPolicy({ kind: "guest", maxLoads: 12 }), Array.from({ length: 20 }, (_, i) => L(false, { counters: { "s:views": i } })));
  assert.strictEqual(d.length, 12);
  assert.strictEqual(d[11].reason, "cap");
});

test("guest: a wall that comes and goes is followed until the pattern is clear (variance)", () => {
  const d = play(createPolicy({ kind: "guest" }), [L(true), L(false), L(true), L(false), L(true)]);
  assert.strictEqual(d.length, 4);
  assert.strictEqual(d[3].reason, "variance");
});

test("guest: counter still on reloads -> other articles of the site, until the wall", () => {
  const p = createPolicy({ kind: "guest" });
  p.setSiblings(["https://a.test/story/2", "https://a.test/story/3", "https://a.test/story/4"]);
  const d = play(p, [L(false, { articleLike: true }), L(false, { articleLike: true }), L(false, { articleLike: true }), L(false, { articleLike: true }), L(false), L(true), L(true)]);
  assert.strictEqual(d[3].nextUrl, "https://a.test/story/2", "load 5 visits another article");
  assert.strictEqual(d[4].nextUrl, "https://a.test/story/3");
  assert.strictEqual(d[5].nextUrl, "https://a.test/story/4", "the wall is confirmed on one more article");
  assert.strictEqual(d[6].reason, "wall");
});

test("guest: no probe without allowance (no authorization or robots.txt says no)", () => {
  const p = createPolicy({ kind: "guest", allowProbe: false });
  p.setSiblings(["https://a.test/story/2"]);
  const d = play(p, Array.from({ length: 6 }, () => L(false, { articleLike: true })));
  assert.strictEqual(d.length, 4);
  assert.ok(!d.some((x) => x.nextUrl));
});

test("a bot challenge stops at once; nothing is retried", () => {
  const d = play(createPolicy({ kind: "guest" }), [L(false, { challenged: true }), L(false)]);
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].reason, "bot-challenge");
});

test("429 / 5xx: wait Retry-After once (at most 30 s), then stop", () => {
  const d = play(createPolicy({ kind: "guest" }), [L(false, { docStatus: 429, retryAfterSec: 10 }), L(false, { docStatus: 429, retryAfterSec: 10 })]);
  assert.strictEqual(d[0].waitMs, 10000);
  assert.strictEqual(d[1].reason, "site-busy");
  const long = play(createPolicy({ kind: "guest" }), [L(false, { docStatus: 503, retryAfterSec: 120 })]);
  assert.strictEqual(long[0].reason, "site-busy", "a wait longer than 30 s is not honoured by waiting: we stop");
});

test("session: a logged-out first load means the login expired; otherwise two loads", () => {
  assert.strictEqual(play(createPolicy({ kind: "session" }), [L(false, { loginVerdict: "logged-out" })])[0].reason, "expired");
  const d = play(createPolicy({ kind: "session" }), [L(false, { loginVerdict: "logged-in" }), L(false), L(false)]);
  assert.strictEqual(d.length, 2);
});

test("sibling articles: same shape, same host, robots-allowed, never destructive links", () => {
  const links = ["https://a.test/story/2", "https://a.test/story/2#x", "https://b.test/story/3", "https://a.test/about", "https://a.test/story/9/comments", "https://a.test/story/logout", "https://a.test/story/7", "https://a.test/story/private"];
  const out = siblingLinks("https://a.test/story/1", links, (p) => !/private/.test(p), 8);
  assert.deepStrictEqual(out, ["https://a.test/story/2", "https://a.test/story/7"]);
});
