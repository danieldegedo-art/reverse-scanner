"use strict";

// The upgrade path and the site's own code hosts:
//   - which links lead along the upgrade flow (and which never are followed),
//   - the walk itself (redirects, depth, caps, back-off, bot challenge stop,
//     off-site continuations recorded but never visited),
//   - the adaptive "path" policy (one load, one back-off retry),
//   - code-host detection (a separate asset domain counts as the site's own
//     code; vendors and public CDNs never do).

const test = require("node:test");
const assert = require("node:assert");
const { pathLinks, classify } = require("../../src/engine/paywall-path");
const { walkUpgradePath, clsOf } = require("../../src/engine/upgrade-walk");
const { createPolicy } = require("../../src/engine/adaptive");
const { detectCodeHosts, ownHostsOf } = require("../../src/shared/codehosts");

const START = "https://app.example.com/upgrade/ultra?from=menu";

test("pathLinks: upgrade, plan, pricing, billing and checkout pages are followed; acting links, data addresses and other domains are not", () => {
  const r = pathLinks(START, [
    "/upgrade/max?plan=max_5x", "/upgrade/max?plan=max_20x", "/pricing", "/settings/billing", "/checkout?plan=pro", "/subscribe",
    "/checkout/confirm", "/logout", "/start-trial", "/account/delete", "/billing/cancel", "/buy?plan=pro",
    "/api/billing/x", "/edge-api/bootstrap", "/pricing.json",
    "https://checkout.stripe.com/c/pay/cs_123", "https://billing.stripe.com/p/session/x",
    "/new", "/chat/abc", "mailto:x@example.com", "/upgrade/ultra?from=menu", "/pricing#faq",
  ]);
  assert.deepStrictEqual(r.visit.map((x) => new URL(x.url).pathname + new URL(x.url).search), ["/upgrade/max?plan=max_5x", "/upgrade/max?plan=max_20x", "/pricing", "/settings/billing", "/checkout?plan=pro", "/subscribe"]);
  assert.deepStrictEqual(r.visit.map((x) => x.cls), ["upgrade", "upgrade", "plans", "billing", "checkout", "subscribe"]);
  // Acting links on the path (confirm, start a trial, cancel, buy) are counted;
  // logout / delete links are not part of the path at all.
  assert.strictEqual(r.skipped.acts, 4, JSON.stringify(r.skipped));
  assert.strictEqual(r.skipped.data, 2, "/api/billing/x and /pricing.json");
  assert.deepStrictEqual(r.offsite.map((x) => [x.host, x.cls, x.payment]), [["checkout.stripe.com", "checkout", true], ["billing.stripe.com", "checkout", true]]);
});

test("pathLinks: an action in the query (name or value) is never followed", () => {
  const r = pathLinks(START, ["/billing?action=cancel", "/upgrade?step=confirm", "/checkout?intent=pay", "/pricing?do=x", "/plans?cmd=buy", "/upgrade?plan=pro&from=menu"]);
  assert.deepStrictEqual(r.visit.map((x) => new URL(x.url).pathname + new URL(x.url).search), ["/upgrade?plan=pro&from=menu"]);
  assert.strictEqual(r.skipped.acts, 5);
});

test("pathLinks: robots.txt rules and the shared seen-set are honoured", () => {
  const seen = new Set();
  const allows = (p) => !/^\/settings/.test(p);
  const a = pathLinks(START, ["/pricing", "/settings/billing"], { allows, seen });
  assert.deepStrictEqual(a.visit.map((x) => new URL(x.url).pathname), ["/pricing"]);
  assert.strictEqual(a.skipped.robots, 1);
  const b = pathLinks("https://app.example.com/pricing", ["/pricing", "/upgrade/pro"], { allows, seen });
  assert.deepStrictEqual(b.visit.map((x) => new URL(x.url).pathname), ["/upgrade/pro"], "a page already queued is not queued twice");
});

test("classify: plan variants by path or by plan parameter", () => {
  const c = (u) => classify(new URL(u, "https://x.test"));
  assert.strictEqual(c("/plans"), "plans");
  assert.strictEqual(c("/x?plan=pro"), "plans");
  assert.strictEqual(c("/x?from=menu"), null);
  assert.strictEqual(c("/account/billing"), "billing");
  assert.strictEqual(c("/blog/how-we-build"), null);
  assert.strictEqual(clsOf("https://x.test/login?returnTo=/upgrade"), "login");
  assert.strictEqual(clsOf("https://checkout.stripe.com/c/pay/cs_1"), "checkout");
});

// A fake site: page -> { status, final (after redirects), links }.
function fakeSite(pages, opts) {
  const visits = [];
  const runPage = async (S, url, label) => {
    visits.push({ state: S.label, url, label });
    const p = pages[new URL(url).pathname + new URL(url).search] || pages[new URL(url).pathname] || { status: 404, links: [] };
    if (p.throws) throw new Error(p.throws);
    const fin = p.final ? new URL(p.final, url).href : url;
    return { pass: { evidence: { status: p.status || 200 } }, raw: { finalUrl: fin, links: (p.links || []).map((l) => new URL(l, url).href) }, stop: p.stop || null };
  };
  return { visits, runPage: (opts && opts.wrap) ? opts.wrap(runPage) : runPage };
}
const ctx = () => ({ signal: { aborted: false } });
const quick = { delayMs: 0, busyWaitMs: 0 };

test("walk: follows the upgrade path per state, records redirects, plan variants and the off-site checkout", async () => {
  const site = fakeSite({
    "/upgrade/max?plan=max_5x": { links: ["/checkout?plan=max_5x", "/settings/billing"] },
    "/upgrade/max?plan=max_20x": { links: ["/checkout?plan=max_20x"] },
    "/pricing": { links: ["/upgrade/max?plan=max_5x", "/upgrade/team"] },
    "/checkout?plan=max_5x": { final: "https://checkout.stripe.com/c/pay/cs_live_x", links: [] },
    "/checkout?plan=max_20x": { links: ["/checkout/confirm"] },
    "/settings/billing": { links: [] },
    "/upgrade/team": { final: "/login?returnTo=%2Fupgrade%2Fteam", links: [] },
  });
  const info = await walkUpgradePath(ctx(), Object.assign({
    states: [
      { state: "session", label: "session", targetUrl: START, finalUrl: "https://app.example.com/upgrade/max?plan=max_20x", status: 200, links: ["https://app.example.com/upgrade/max?plan=max_5x", "https://app.example.com/pricing", "https://app.example.com/logout", "https://app.example.com/upgrade/confirm"] },
      { state: "guest", label: "guest", targetUrl: START, finalUrl: "https://app.example.com/login?returnTo=%2Fupgrade%2Fultra", status: 200, links: ["https://app.example.com/pricing"] },
    ],
    runPage: site.runPage, sameSite: (h) => /(^|\.)example\.com$/.test(h),
  }, quick));
  const s = info.states[0];
  assert.strictEqual(s.entry.redirected, true);
  assert.strictEqual(s.entry.finalCls, "upgrade");
  const paths = s.steps.map((x) => new URL(x.url).pathname + new URL(x.url).search);
  assert.deepStrictEqual(paths, ["/upgrade/max?plan=max_5x", "/pricing", "/checkout?plan=max_5x", "/settings/billing", "/upgrade/team"]);
  assert.ok(s.steps.every((x) => x.depth <= 2));
  assert.strictEqual(s.skipped.depth, 0);
  assert.strictEqual(s.skipped.acts, 1, "the confirm link is never followed");
  const team = s.steps.find((x) => /team/.test(x.url));
  assert.strictEqual(team.finalCls, "login");
  assert.strictEqual(team.redirected, true);
  assert.deepStrictEqual(s.offsite.map((x) => [x.host, x.via, x.payment]), [["checkout.stripe.com", "redirect", true]]);
  // The guest landed on the login page and follows the pricing page it links to.
  const g = info.states[1];
  assert.strictEqual(g.entry.finalCls, "login");
  assert.ok(g.steps.some((x) => /pricing/.test(x.url)));
  assert.ok(site.visits.every((v) => !/confirm|logout|stripe/.test(v.url)), "never visited: " + site.visits.map((v) => v.url).join(", "));
  assert.strictEqual(info.visited, site.visits.length);
});

test("walk: page and depth limits are counted, not silent", async () => {
  const links = Array.from({ length: 30 }, (_, i) => "/upgrade/p" + i);
  const pages = { "/upgrade/p0": { links: ["/plans/deep"] }, "/plans/deep": { links: ["/plans/deeper"] } };
  for (let i = 1; i < 30; i++) pages["/upgrade/p" + i] = { links: [] };
  const site = fakeSite(pages);
  const info = await walkUpgradePath(ctx(), Object.assign({ states: [{ state: "guest", label: "guest", targetUrl: START, finalUrl: START, links: links.map((l) => "https://app.example.com" + l) }], runPage: site.runPage, perState: 15, depth: 2 }, quick));
  const s = info.states[0];
  assert.strictEqual(s.visited, 15);
  assert.strictEqual(s.linked, 31, "30 linked at depth 1 + 1 at depth 2 (/plans/deep); depth 3 counted separately");
  assert.strictEqual(s.skipped.cap, 16);
  assert.strictEqual(s.stop, "cap");
  const t = await walkUpgradePath(ctx(), Object.assign({ states: [{ state: "guest", label: "guest", targetUrl: START, finalUrl: START, links: ["https://app.example.com/upgrade/p0"] }], runPage: fakeSite(pages).runPage, depth: 2 }, quick));
  assert.strictEqual(t.states[0].visited, 2);
  assert.strictEqual(t.states[0].skipped.depth, 1, "/plans/deeper is beyond the depth limit and counted");
});

test("walk: a bot challenge stops the whole walk; a busy site stops the state after one back-off", async () => {
  const chal = fakeSite({ "/pricing": { status: 403, stop: { reason: "bot-challenge", plain: "challenge" }, links: ["/upgrade/x"] }, "/upgrade/x": {} });
  const a = await walkUpgradePath(ctx(), Object.assign({ states: [
    { state: "session", label: "session", targetUrl: START, finalUrl: START, links: ["https://app.example.com/pricing", "https://app.example.com/upgrade/y"] },
    { state: "guest", label: "guest", targetUrl: START, finalUrl: START, links: ["https://app.example.com/pricing"] },
  ], runPage: chal.runPage }, quick));
  assert.strictEqual(a.stopped.reason, "bot-challenge");
  assert.strictEqual(chal.visits.length, 1, "nothing is loaded after a challenge");
  assert.strictEqual(a.states.length, 1);
  const busy = fakeSite({ "/pricing": { status: 503, stop: { reason: "site-busy" } }, "/upgrade/y": { status: 429, stop: { reason: "site-busy" } }, "/upgrade/z": {} });
  const b = await walkUpgradePath(ctx(), Object.assign({ states: [{ state: "guest", label: "guest", targetUrl: START, finalUrl: START, links: ["/pricing", "/upgrade/y", "/upgrade/z"].map((l) => "https://app.example.com" + l) }], runPage: busy.runPage }, quick));
  assert.strictEqual(b.states[0].stop, "site-busy");
  assert.strictEqual(busy.visits.length, 2);
});

test("walk: a page that fails is recorded with its error and the walk goes on", async () => {
  const site = fakeSite({ "/pricing": { throws: "navigation failed" }, "/upgrade/y": {} });
  const r = await walkUpgradePath(ctx(), Object.assign({ states: [{ state: "guest", label: "guest", targetUrl: START, finalUrl: START, links: ["https://app.example.com/pricing", "https://app.example.com/upgrade/y"] }], runPage: site.runPage }, quick));
  assert.strictEqual(r.states[0].steps.length, 2);
  assert.match(r.states[0].steps[0].error, /navigation failed/);
});

test("adaptive path policy: one load; one back-off on 429 / 5xx; a challenge stops", () => {
  const p = createPolicy({ kind: "path", maxLoads: 2 });
  assert.deepStrictEqual(p.after(1, { docStatus: 200 }).reason, "done");
  const q = createPolicy({ kind: "path", maxLoads: 2 });
  const d = q.after(1, { docStatus: 429, retryAfterSec: 2 });
  assert.strictEqual(d.stop, false); assert.strictEqual(d.reason, "backoff");
  assert.strictEqual(q.after(2, { docStatus: 429 }).reason, "site-busy");
  assert.strictEqual(createPolicy({ kind: "path" }).after(1, { challenged: true }).reason, "bot-challenge");
});

const scripts = (host, n) => Array.from({ length: n }, (_, i) => ({ url: "https://" + host + "/_app/c" + i + ".js", resourceType: "script" }));

test("code hosts: the site's separate asset domain counts as its own code; vendors and public CDNs never do", () => {
  const reqs = scripts("assets-proxy.vendorless.com", 120).concat(scripts("js.stripe.com", 40), scripts("www.gstatic.com", 20), scripts("cdnjs.cloudflare.com", 30), scripts("app.example.com", 2), [{ url: "https://assets-proxy.vendorless.com/style.css", resourceType: "stylesheet" }]);
  const hosts = detectCodeHosts(reqs, "app.example.com");
  assert.deepStrictEqual(hosts.map((h) => h.host), ["assets-proxy.vendorless.com"]);
  assert.strictEqual(hosts[0].scripts, 120);
  // A minor third-party host is not promoted.
  assert.deepStrictEqual(detectCodeHosts(scripts("app.example.com", 50).concat(scripts("widgets.other.com", 12)), "app.example.com"), []);
  // A page with no script of its own: its one real code host counts.
  assert.deepStrictEqual(detectCodeHosts(scripts("d111.cloudfront.net", 6), "app.example.com").map((h) => h.host), ["d111.cloudfront.net"]);
  assert.deepStrictEqual(ownHostsOf({ scan: { codeHosts: hosts, config: { scope: { extraFirstPartyHosts: ["api.partner.com"] } } } }).sort(), ["api.partner.com", "assets-proxy.vendorless.com"]);
});
