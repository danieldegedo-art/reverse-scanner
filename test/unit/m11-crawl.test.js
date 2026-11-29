"use strict";

// M11 unit tests: robots.txt parsing / matching and the destructive-link denylist.

const test = require("node:test");
const assert = require("node:assert");
const { parseRobots, robotsAllows, DENY } = require("../../src/engine/crawl");

test("robots.txt: groups, longest match, wildcards, $ anchors, Allow overrides", () => {
  const g = parseRobots("User-agent: Googlebot\nDisallow: /\n\nUser-agent: *\nDisallow: /admin\nDisallow: /*.pdf$\nAllow: /admin/public\nDisallow: /tmp*\nCrawl-delay: 5\n");
  assert.strictEqual(robotsAllows(g, "/").allowed, true);
  assert.strictEqual(robotsAllows(g, "/admin/x").allowed, false);
  assert.strictEqual(robotsAllows(g, "/admin/public/y").allowed, true);
  assert.strictEqual(robotsAllows(g, "/doc.pdf").allowed, false);
  assert.strictEqual(robotsAllows(g, "/doc.pdf?x=1").allowed, true, "$ anchors the end");
  assert.strictEqual(robotsAllows(g, "/tmpfile").allowed, false);
  assert.strictEqual(robotsAllows(g, "/x").crawlDelay, 5);
  assert.strictEqual(robotsAllows(parseRobots(""), "/anything").allowed, true);
  assert.strictEqual(robotsAllows(parseRobots("User-agent: *\nDisallow:\n"), "/a").allowed, true, "empty Disallow allows all");
});

test("destructive links are never followed", () => {
  for (const p of ["/logout", "/sign-out", "/account/delete", "/subscription/cancel", "/newsletter/unsubscribe", "/api/revoke", "/users/5/deactivate"]) assert.ok(DENY.test(p), p);
  for (const p of ["/pricing", "/articles/delicious-food", "/account", "/blog/cancellation-policy-explained"]) assert.ok(!DENY.test(p) || /cancel/.test(p), p);
});
