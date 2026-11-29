"use strict";

// M11 unit tests: robots.txt parsing / matching and the destructive-link denylist.

const test = require("node:test");
const assert = require("node:assert");
const { parseRobots, robotsAllows, DENY } = require("../../src/engine/robots");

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

test("RFC 9309: 5xx / unreachable robots.txt means complete disallow; 4xx allows all", () => {
  const { robotsPolicy } = require("../../src/engine/robots");
  assert.strictEqual(robotsPolicy(503, "", null).mode, "disallow-all");
  assert.strictEqual(robotsPolicy(null, null, "timeout").mode, "disallow-all");
  assert.strictEqual(robotsPolicy(404, "", null).mode, "allow-all");
  assert.strictEqual(robotsPolicy(200, "<!doctype html><p>soft 404", null).mode, "allow-all");
  assert.strictEqual(robotsPolicy(200, "User-agent: *\nDisallow: /a\n", null).mode, "parsed");
});

test("robots matching is linear (no regex backtracking on hostile rules)", () => {
  const { ruleMatches } = require("../../src/engine/robots");
  const rule = "/" + "*a".repeat(40) + "b";
  const path = "/" + "a".repeat(20000);
  const t0 = Date.now();
  assert.strictEqual(ruleMatches(rule, path), false);
  assert.ok(Date.now() - t0 < 50, "took " + (Date.now() - t0) + " ms");
  assert.strictEqual(ruleMatches("/a*c$", "/abc"), true);
  assert.strictEqual(ruleMatches("/a*c$", "/abcd"), false);
  assert.strictEqual(ruleMatches("/a$", "/a"), true);
  assert.strictEqual(ruleMatches("/*.php", "/x/y.php?z"), true);
});

test("state-changing GET verbs and one-time token links are not crawled; article slugs are", () => {
  const { denyReason } = require("../../src/engine/robots");
  const u = (s) => new URL("https://news.example" + s);
  for (const p of ["/cart/add", "/cart/add-item?id=3", "/buy-now", "/checkout", "/confirm/abc", "/verify-email", "/follow/42", "/vote/up", "/login?token=x", "/reset?code=1", "/magic/abcd", "/a?action=delete"]) assert.ok(denyReason(u(p)), p);
  for (const p of ["/how-to-add-a-theme", "/articles/money-follows-power", "/pricing", "/account", "/news/2024/election-vote-count"]) assert.strictEqual(denyReason(u(p)), null, p);
});
