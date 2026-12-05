"use strict";

// Fixes from the first real scan (an upgrade page of an app):
//   - a guest sent to the login page is a "login required" gate, not an
//     article wall; the login screen's text is not article text
//   - the crawler check (a challenge for a load that claims to be Google's
//     crawler) is an expected finding, not something that could not be checked
//   - feature switches and interface text never decide access
//   - an upgrade page is framed as the upgrade path; the next step is the
//     walk-through
//   - a page that never goes quiet is not a failed capture
//   - "the page offers none" instead of "did not run"

const test = require("node:test");
const assert = require("node:assert");
const V = require("../../src/analyzers/gate-vocab");
const R = require("../../src/analyzers/gate/rules");
const N = require("../../src/analyzers/gate/narrate");
const G = require("../../src/analyzers/gate");

let n = 0;
const ref = () => ({ t: "req", pass: "x", id: "r" + (++n) });
const load = (o) => Object.assign({ step: 1, wall: false, wallSignals: [], words: { all: 2, VISIBLE: 2 }, textOk: true, visibleRatio: null, visibleShingles: 0, delivered: null, hiddenShingles: 0, deliveredShingles: 0, doc: { ref: ref(), status: 200, tStart: 1000, variantHeaders: [], setCookies: [], redirects: 0 }, assign: [] }, o || {});
const call = (template, o) => Object.assign({ method: "GET", template, key: "GET h" + template, host: "h", path: template, firstParty: true, status: 200, cell: "allow", errClasses: [], fields: [], postKeys: [], postClasses: [], rateLimitHeaders: [], cookiesSent: ["sid"], authHeaders: [], step: 1, ref: ref() }, o || {});
const state = (label, kind, o) => Object.assign({ label, kind, name: kind === "guest" ? null : label, loggedIn: kind === "guest" ? "logged-out" : "undetermined", challenged: false, loads: [load()], calls: [], client: [], ui: { ctas: {}, links: [], locked: {} }, redirects: 0, landed: "other", loginRedirect: null, finalUrl: "https://app.test/upgrade/max?plan=pro" }, o || {});
const obs = (states, o) => Object.assign({ target: { path: "/upgrade/ultra" }, site: "app.test", reference: null, states, article: { likely: false }, meter: null, delivery: null, coverageGaps: [], vendors: [], edgeSignals: [], code: { gating: {}, codeOnly: [] }, pricing: [], botwall: { challenged: [], vendors: [] }, upgradePage: { cls: "upgrade", where: "target" }, flow: null }, o || {});

const guestOnLogin = (how) => state("guest", "guest", { landed: "login", finalUrl: "https://app.test/login?returnTo=x", loginRedirect: how === "server" ? { how: "server", status: 302, ref: ref() } : { how: "page", reason: "scriptInitiated", ref: ref() },
  loads: [load({ wall: true, wallSignals: ["58 of 58 article words hidden"], words: { all: 58, HIDDEN_CSS: 58 } })], calls: [call("/edge-api/bootstrap")] });
const sessionOnUpgrade = () => state("pro", "session", { landed: "upgrade", loads: [load({ wall: true, wallSignals: ["1 wall mutation(s) (first: lock <body>)"] })], calls: [call("/api/billing/{uuid}/pricing", { method: "POST" })] });

test("login gate: a guest moved to the login page by the page itself -> login required, server-issued decision, never an article wall", () => {
  const o = obs([sessionOnUpgrade(), guestOnLogin("page")]);
  const d = R.decide(o);
  assert.strictEqual(d.gates[0].kind, "login");
  assert.strictEqual(d.gates[0].verdict.id, "server-decision");
  assert.strictEqual(d.gates[0].verdict.label, "INFERRED");
  assert.deepStrictEqual(d.gates[0].entitled, ["pro"]);
  assert.ok(!d.gates.some((g) => g.kind === "page"), "the login screen's hidden text is not a wall over the page");
  for (const g of d.gates) g.lifecycle = N.lifecycle(o, g);
  assert.strictEqual(d.gates[0].lifecycle.length, 8);
  assert.match(d.gates[0].lifecycle[0].plain, /moved itself to the login page/);
  assert.match(d.gates[0].lifecycle[7].plain, /reached the upgrade page/);
  const card = N.answerCard(o, d, { hidden: N.hiddenEndpoints(o), couldNotCheck: N.couldNotCheck(o, d, {}) });
  assert.match(card[0].answer, /^Login required/);
  assert.match(card[0].answer, /part of the upgrade path, not content behind a wall/);
  assert.match(card[1].answer, /sent to the login page first/);
  assert.match(card[2].answer, /the upgrade page itself/);
  assert.strictEqual(N.nextStep(o, d).kind, "record-upgrade");
});

test("login gate: a server redirect to the login page -> server-side denial, confirmed with the account's view", () => {
  const d = R.decide(obs([sessionOnUpgrade(), guestOnLogin("server")]));
  assert.strictEqual(d.gates[0].verdict.id, "server-denial");
  assert.strictEqual(d.gates[0].verdict.label, "CONFIRMED");
});

test("crawler check: a challenge to the load that claims to be Google's crawler is expected, not a blocked state", () => {
  const o = obs([sessionOnUpgrade(), guestOnLogin("page")], { botwall: { challenged: [{ pass: "leak-crawler-ua", state: "guest", status: 403, why: "cf-mitigated: challenge" }], vendors: [] } });
  const d = R.decide(o);
  assert.deepStrictEqual(d.risk.map((r) => r.kind), ["crawler-check"]);
  assert.match(d.risk[0].plain, /expected/);
  assert.strictEqual(d.gates[0].kind, "login", "the crawler check never becomes the answer");
  assert.ok(!N.couldNotCheck(o, d, {}).some((x) => /challenge/.test(x.key)));
  // A check for every state the scan uses is still risk control.
  const all = obs([state("guest", "guest", { challenged: true, landed: "other" })], { upgradePage: null, botwall: { challenged: [{ pass: "guest", state: "guest", status: 403, why: "challenge page title" }], vendors: [] } });
  assert.strictEqual(R.decide(all).gates[0].kind, "risk");
});

test("feature switches and interface text are never decision fields", () => {
  for (const p of ["growthbook.features.123.defaultValue.seat_pool.enabled", "served_copy.web.admin.members_max_row_label", "feature_gates.x.value"]) assert.ok(V.isNonDecisionPath(p), p);
  assert.ok(!V.isNonDecisionPath("account.memberships[].organization.rate_limit_tier"));
});

test("extra checks: the crawler check and a page without alternatives read as done", () => {
  const bundle = { scan: { config: { leakChannels: { requested: ["crawlerUa", "alternates"], authorized: true } } }, content: { leakChannels: [{ label: "leak-crawler-ua", channel: "crawler-ua", ok: true }], alternates: { advertised: 0 } }, passes: [] };
  const checks = G.extraChecks(bundle, { botwall: { challenged: [{ pass: "leak-crawler-ua" }] } });
  const by = (id) => checks.find((c) => c.id === id);
  assert.deepStrictEqual([by("crawlerUa").ran, by("crawlerUa").ok], [true, true]);
  assert.match(by("crawlerUa").detail, /as expected/);
  assert.deepStrictEqual([by("alternates").ran, by("alternates").detail], [true, "the page offers none"]);
  assert.strictEqual(by("upgradePath").why, "not part of this scan");
});

test("a page that never goes quiet is watched for the full time, not a failed capture", () => {
  const cov = require("../../src/analyzers/coverage");
  const r = cov.run({ bundle: { passes: [{ label: "session", coverage: { steps: { settle: { status: "timeout", waitedMs: 15000, pendingAtEnd: 40, longLived: 3 }, "settle#2": { status: "ok" } } }, collectors: {}, journal: {} }], scan: {}, guard: {} }, facts: {} });
  const f = r.findings.filter((x) => /settle/.test(JSON.stringify(x.evidence)));
  assert.strictEqual(f.length, 1);
  assert.strictEqual(f[0].severity, "info");
  assert.match(f[0].title, /kept loading in the background .*not a failure/);
  assert.ok(!/NOT DETERMINED/.test(f[0].title));
});
