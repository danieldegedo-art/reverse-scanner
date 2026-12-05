"use strict";

// The paywall flow (src/analyzers/gate/flow.js): every paywall-related
// endpoint (called / code-only / payment provider), the page-by-page path per
// state, payment services, coverage numbers, and the plain-language text.

const test = require("node:test");
const assert = require("node:assert");
const F = require("../../src/analyzers/gate/flow");
const V = require("../../src/analyzers/gate-vocab");

let rid = 0;
const req = (url, o) => Object.assign({ requestId: "r" + (++rid), url, method: "GET", resourceType: "fetch", status: 200, mimeType: "application/json" }, o || {});
const script = (url, read, status) => req(url, { resourceType: "script", mimeType: "application/javascript", bodyCaptured: !!read, bodyStatus: read ? "captured" : status || "skipped (code budget of the pass reached)" });
const pass = (label, role, requests, extra) => ({ label, evidence: Object.assign({ role, requests, requestedUrl: "https://app.example.com/upgrade/ultra", status: 200, finalUrl: "https://app.example.com/upgrade/ultra", redirectChain: [], capLedger: [] }, extra || {}) });
const op = (method, host, template, o) => Object.assign({ key: method + " " + host + template, method, host, template, firstParty: !/stripe/.test(host), codeOnly: false, count: 1, states: ["session"], statusByState: { session: [200] }, responses: {}, evidence: [] }, o || {});
const shape = (paths) => { const k = {}; for (const p of paths) { let cur = k; const segs = p.split("."); segs.forEach((s, i) => { cur[s] = cur[s] || (i === segs.length - 1 ? { t: "string" } : { t: "object", k: {} }); cur = cur[s].k || {}; }); } return { t: "object", k }; };

function bundle() {
  rid = 0;
  const session = pass("session", { state: "session", kind: "primary" }, [
    req("https://app.example.com/api/bootstrap", { }),
    req("https://app.example.com/api/billing/org1/pricing", { method: "POST" }),
    req("https://app.example.com/api/chats"),
    req("https://api.stripe.com/v1/elements/sessions"),
    script("https://assets.examplecdn.net/a.js", true), script("https://assets.examplecdn.net/b.js", false), script("https://app.example.com/main.js", true),
    script("https://js.stripe.com/v3/", true),
  ], { finalUrl: "https://app.example.com/upgrade/max?plan=max_20x", spaNavigations: [{ url: "x" }] });
  const guest = pass("guest", { state: "guest", kind: "compare" }, [req("https://app.example.com/api/bootstrap")], { finalUrl: "https://app.example.com/login?returnTo=%2Fupgrade" });
  const path1 = pass("path-session-1", { state: "session", kind: "path" }, [req("https://app.example.com/api/orgs/o1/checkout_session", { method: "POST" }), script("https://assets.examplecdn.net/b.js", true)]);
  const ops = [
    op("GET", "app.example.com", "/api/bootstrap", { responses: { 200: { shape: shape(["account.plan_tier", "features.pro_banner.defaultValue", "served_copy.billing.upgrade_cta"]) } }, evidence: [{ t: "req", pass: "session", id: "r1" }] }),
    op("POST", "app.example.com", "/api/billing/{token}/pricing", { evidence: [{ t: "req", pass: "session", id: "r2" }] }),
    op("GET", "app.example.com", "/api/chats", { responses: { 200: { shape: shape(["data.settings.preview_feature_x"]) } }, evidence: [{ t: "req", pass: "session", id: "r3" }] }),
    op("GET", "api.stripe.com", "/v1/elements/sessions", { evidence: [{ t: "req", pass: "session", id: "r4" }] }),
    op("POST", "app.example.com", "/api/orgs/{token}/checkout_session", { evidence: [{ t: "req", pass: "path-session-1", id: "r10" }] }),
    op("GET", "app.example.com", "/api/billing/{param}/gift/{token}", { codeOnly: true, count: 0, states: [], statusByState: {} }),
    op("GET", "app.example.com", "/api/feed", { codeOnly: true, count: 0, states: [], statusByState: {} }),
    op("GET", "app.example.com", "/images/promo-box.webm", { codeOnly: true, count: 0 }),
    op("GET", "app.example.com", "/admin/billing", { codeOnly: true, count: 0 }),
  ];
  return {
    scan: { target: "https://app.example.com/upgrade/ultra", codeHosts: [{ host: "assets.examplecdn.net" }] },
    passes: [session, guest, path1],
    chunks: { info: { candidates: 10, fetched: 6, failed: 1, skipped: { alreadyLoaded: 2, thirdParty: 0, badExtension: 0, overCap: 1 } } },
    sourceMaps: { results: [{ url: "m1", ok: true }], overCap: 0, skippedThirdParty: [] },
    paywallPath: { visited: 1, caps: { perState: 15 }, states: [
      { label: "session", state: "session", entry: { finalCls: "upgrade" }, linked: 3, visited: 1, steps: [{ n: 1, label: "path-session-1", url: "https://app.example.com/checkout?plan=pro", cls: "checkout", from: "session", depth: 1, status: 200, finalUrl: null, redirected: false }], offsite: [{ host: "checkout.stripe.com", cls: "checkout", payment: true, from: "path-session-1", via: "link" }], skipped: { acts: 2, robots: 0, data: 0, other: 0, cap: 2, depth: 0 }, stop: "cap" },
      { label: "guest", state: "guest", entry: { finalCls: "login" }, linked: 0, visited: 0, steps: [], offsite: [], skipped: { acts: 0, robots: 0, data: 0, other: 0, cap: 0, depth: 0 }, stop: null },
    ] },
    facts: { api: { operations: ops, stats: { codeOnlyDropped: 0 } } },
  };
}

test("flow: paywall endpoints are found by address or by the plan fields their answer carries; feature switches, interface text and media are not", () => {
  const fl = F.buildFlow(bundle(), bundle().facts);
  const keys = fl.endpoints.map((e) => e.seen + " " + e.key);
  assert.ok(keys.includes("called POST app.example.com/api/orgs/{token}/checkout_session"), keys.join("\n"));
  assert.ok(keys.includes("called POST app.example.com/api/billing/{token}/pricing"));
  assert.ok(keys.includes("called GET app.example.com/api/bootstrap"), "bootstrap carries account.plan_tier");
  const boot = fl.endpoints.find((e) => /bootstrap/.test(e.key));
  assert.deepStrictEqual(boot.fields, ["account.plan_tier"], "flags and interface text are not plan fields");
  assert.ok(!keys.some((k) => /chats/.test(k)), "a preview_feature setting is not a paywall field");
  assert.ok(keys.includes("called GET api.stripe.com/v1/elements/sessions"));
  assert.strictEqual(fl.endpoints.find((e) => /stripe/.test(e.key)).vendor, "Stripe");
  assert.ok(keys.includes("code-only GET app.example.com/api/billing/{param}/gift/{token}"));
  assert.ok(!keys.some((k) => /feed|webm|admin\/billing/.test(k)), keys.join("\n"));
  assert.deepStrictEqual(fl.codePages.map((p) => p.path), ["/admin/billing"]);
  // Called first, checkout before billing.
  assert.strictEqual(fl.endpoints[0].area, "checkout");
  assert.strictEqual(fl.endpoints[fl.endpoints.length - 1].seen, "code-only");
});

test("flow: the path per state with the paywall requests each page made, and the off-site checkout", () => {
  const fl = F.buildFlow(bundle(), bundle().facts);
  const s = fl.states.find((x) => x.label === "session");
  assert.strictEqual(s.entry.finalCls, "upgrade");
  assert.ok(s.entry.calls.some((c) => /pricing/.test(c.template)));
  assert.ok(!s.entry.calls.some((c) => /chats/.test(c.template)));
  assert.strictEqual(s.entry.other, 1);
  assert.deepStrictEqual(s.steps[0].calls.map((c) => c.method + " " + c.template), ["POST /api/orgs/{token}/checkout_session"]);
  assert.deepStrictEqual(fl.offsite.map((o) => o.host), ["checkout.stripe.com"]);
  assert.deepStrictEqual(fl.services.map((x) => x.name), ["Stripe"]);
  assert.ok(fl.endpoints.find((e) => /checkout_session/.test(e.key)).pages.includes("path-session-1"));
});

test("flow coverage: code read of found by host (code files read once count once), lazy code, maps, pages, and what may be missed", () => {
  const c = F.buildFlow(bundle(), bundle().facts).coverage;
  assert.deepStrictEqual(c.code.loaded, { found: 3, read: 3 }, "b.js was read on the upgrade page; the Stripe script is not the site's code");
  assert.deepStrictEqual(c.code.byHost.map((h) => [h.host, h.read, h.found]), [["assets.examplecdn.net", 2, 2], ["app.example.com", 1, 1]]);
  assert.strictEqual(c.code.lazy.found, 8);
  assert.strictEqual(c.code.lazy.read, 6);
  assert.strictEqual(c.code.unread, 2);
  assert.deepStrictEqual(c.code.unreadWhy, { "a reading limit was reached": 1, "the file could not be read": 1 });
  assert.strictEqual(c.pages.visited, 1);
  assert.strictEqual(c.pages.linked, 3);
  assert.strictEqual(c.possiblyMissed.unvisitedPages, 2);
  assert.strictEqual(c.complete, false);
});

test("flow text: plain words, labelled pages, numbers, nothing sent to code-only addresses", () => {
  const fl = F.buildFlow(bundle(), bundle().facts);
  const text = F.flowPlain(fl, { session: "Max" }).join("\n");
  assert.match(text, /With your saved login "Max":/);
  assert.match(text, /the page moved itself to https:\/\/app\.example\.com\/upgrade\/max\?plan=max_20x \(the upgrade page\)/);
  assert.match(text, /\(a checkout page, linked from step 1\)/);
  assert.match(text, /"POST \/api\/orgs\/\{token\}\/checkout_session" \(checkout, answered normally\)/);
  assert.match(text, /continues at "checkout\.stripe\.com" \(a payment provider's hosted checkout\)/);
  assert.match(text, /As a guest:/);
  assert.match(text, /named only in the site's code \(listed, never sent\)/);
  const cov = F.coveragePlain(fl).join("\n");
  assert.match(cov, /The site's code: read 9 of 11 files\. Loaded by the pages: 3 of 3 \("assets\.examplecdn\.net" 2 of 2; "app\.example\.com" 1 of 1\)\. Loaded later by the page: 6 of 8\. Not read: 1 because a reading limit was reached, 1 because the file could not be read\./);
  assert.match(cov, /visited 1 of 3 linked; not opened: 2 over the page limit, 2 that would buy, confirm or cancel/);
  assert.match(cov, /Possibly missed: up to 2 code files we could not read may name more requests; 2 linked upgrade pages we did not open/);
});

test("vocabulary: feature switches and interface text are never decision fields; a weak word alone is not a plan field", () => {
  for (const p of ["features.x.defaultValue", "feature_gates.y.value", "statsig.dynamic_configs.z", "growthbook.features", "flags.pro_banner"]) assert.ok(V.isFlagPath(p), p);
  for (const p of ["account.plan_tier", "subscription.status", "credits.remaining", "user.is_pro"]) assert.ok(!V.isNonDecisionPath(p) && V.strongGatePath(p), p);
  assert.ok(V.isCopyPath("served_copy.web.billing.upgrade_cta"));
  assert.ok(!V.strongGatePath("data.settings.preview_feature_uses_latex"));
  assert.ok(!V.strongGatePath("product.name"));
});
