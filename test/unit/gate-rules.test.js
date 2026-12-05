"use strict";

// Gate model (paywall mapping): one test per decision rule. Observations are
// built directly (see src/analyzers/gate/observe.js for their shape), so each
// rule is exercised without Electron or a recorded scan.

const test = require("node:test");
const assert = require("node:assert");
const V = require("../../src/analyzers/gate-vocab");
const R = require("../../src/analyzers/gate/rules");
const N = require("../../src/analyzers/gate/narrate");
const T = require("../../src/analyzers/content/text");

// ---------------------------------------------------------------- builders
let rid = 0;
const ref = (pass) => ({ t: "req", pass, id: "r" + (++rid) });
function load(step, o) {
  return Object.assign({ step, wall: false, wallSignals: [], firstWall: null, firstWallMs: null, lockMs: null, removedChars: 0, textOk: true, words: { all: 500, VISIBLE: 500 },
    visibleRatio: 1, visibleShingles: 200, delivered: { ratio: 1, channel: "raw server HTML" }, hiddenShingles: 0,
    doc: { ref: ref("x"), status: 200, tStart: 1000, cacheHit: false, variantHeaders: [], setCookies: [], redirects: 0 }, assign: [] }, o || {});
}
function call(template, o) {
  const x = Object.assign({ method: "GET", template, host: "app.example.test", path: template, firstParty: true, status: 200, cell: "allow", errClasses: [], fields: [], postKeys: [], postClasses: [], rateLimitHeaders: [], retryAfter: false, cookiesSent: ["sid"], authScheme: null, authHeaders: [], step: 1, tStart: 1010, tEnd: 1020, prose: 0, vendor: null, challenge: false }, o || {});
  x.key = x.key || x.method + " " + x.host + x.template;
  x.ref = x.ref || ref(o && o.pass || "x");
  return x;
}
const field = (path, type, value) => ({ path, classes: V.pathClasses(path), type, value });
function state(label, kind, o) {
  return Object.assign({ label, kind, name: kind === "guest" ? null : label, loggedIn: kind === "guest" ? "logged-out" : "logged-in", sessionApplied: kind !== "guest", challenged: false, reachable: true, status: 200, passError: null,
    loads: [load(1)], calls: [], client: [], ui: { ctas: {}, links: [], locked: {}, wallTokens: [], login: kind === "guest" ? 1 : 0, logout: kind === "guest" ? 0 : 1, account: 0, subscribe: 0 }, redirects: 0, finalUrl: null }, o || {});
}
function obs(states, o) {
  return Object.assign({ target: { host: "app.example.test", path: "/page" }, site: "example.test", reference: { label: "pro", shingles: 200 }, states, article: { likely: false, types: [] },
    meter: null, delivery: null, structuredData: null, coverageGaps: [], vendors: [], wallKinds: [], edgeSignals: [], code: { gating: {}, codeOnly: [] }, pricing: [],
    botwall: { challenged: [], vendors: [], rateLimit: null }, experiments: null }, o || {});
}
const primary = (o) => R.decide(o).gates[0];

// ------------------------------------------------------------- vocabulary
test("vocabulary: field names map to gate classes (names only)", () => {
  const c = (n) => V.pathClasses(n).sort().join(",");
  assert.strictEqual(c("viewsLeft"), "counter,meter");
  assert.strictEqual(c("creditsRemaining"), "counter,credit");
  assert.strictEqual(c("isSubscriber"), "attribute,plan");
  assert.strictEqual(c("models[].locked"), "model,verdict");
  assert.strictEqual(c("seats.used"), "counter,seat");
  assert.strictEqual(c("workspace.role"), "attribute,role");
  assert.strictEqual(c("trialEndsAt"), "attribute,trial");
  assert.strictEqual(c("hasAccess"), "verdict");
  assert.strictEqual(c("title"), "");
  assert.strictEqual(c("user.name"), "");
});

test("vocabulary: error codes and messages become one closed class", () => {
  const cases = { insufficient_credits: "credit", model_not_in_plan: "model", seat_limit_reached: "seat", no_seats_available: "seat", insufficient_permissions: "role", trial_expired: "trial", monthly_quota_exceeded: "quota", usage_limit_reached: "quota", rate_limited: "rate", upgrade_required: "plan", feature_not_in_plan: "plan", login_required: "auth", "Not found": null };
  for (const [v, cls] of Object.entries(cases)) assert.strictEqual(V.errorClass(v), cls, v);
});

test("worker: error envelopes keep the class, never the string", () => {
  const msg = "You have run out of credits, zqcanaryname";
  const r = T.analyzeJson(JSON.stringify({ error: { code: "insufficient_credits", message: msg } }), { key: "k" }).out;
  assert.deepStrictEqual(r.gateErrors.map((e) => e.class), ["credit", "credit"]);
  assert.ok(!JSON.stringify(r).includes("zqcanaryname"), "no message text");
  assert.ok(!JSON.stringify(r).includes("insufficient_credits"), "no error code text");
  const k = T.analyzeJson(JSON.stringify({ credits: { remaining: 0 }, seats: { used: 5, limit: 5 }, role: "viewer", plan: "zqcanaryplan" }), { key: "k" }).out.keys;
  assert.ok(k.some((x) => x.path === "credits.remaining" && x.value === 0));
  assert.ok(k.some((x) => x.path === "role" && x.value === "viewer"));
  assert.ok(!JSON.stringify(k).includes("zqcanaryplan"), "enum values outside the closed list are not kept");
});

// ------------------------------------------------------------------ labels
test("labels: CONFIRMED needs two independent signals, one direct", () => {
  const s = (src, direct) => ({ text: "x", src, direct });
  assert.strictEqual(R.labelOf([s("a", true), s("b", false)]), "CONFIRMED");
  assert.strictEqual(R.labelOf([s("a", true), s("a", true)]), "INFERRED", "same source twice is one signal");
  assert.strictEqual(R.labelOf([s("a", false), s("b", false)]), "INFERRED", "no direct signal");
  assert.strictEqual(R.labelOf([s("a", true)]), "INFERRED");
  assert.strictEqual(R.labelOf([]), "UNKNOWN");
});

// ------------------------------------------------------------- page gates
test("page gate: full text in the guest's page + wall -> UI-only CONFIRMED", () => {
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["1 overlay element(s)"], words: { all: 500, VISIBLE: 40, OBSCURED: 460 }, visibleRatio: 0.05, delivered: { ratio: 1, channel: "raw server HTML" } })] });
  const g = primary(obs([state("pro", "session"), guest], { article: { likely: true } }));
  assert.strictEqual(g.verdict.id, "ui-only");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
  assert.strictEqual(g.guestAccess, "yes");
  assert.strictEqual(g.type.type, "metered-article");
});

test("page gate: teaser only, every channel observed -> server-side denial CONFIRMED", () => {
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["1 overlay element(s)"], words: { all: 60, VISIBLE: 60 }, visibleRatio: 0.1, delivered: { ratio: 0.1, channel: "raw server HTML" } })] });
  const g = primary(obs([state("pro", "session"), guest], { article: { likely: true } }));
  assert.strictEqual(g.verdict.id, "server-denial");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
  assert.strictEqual(g.guestAccess, "no");
});

test("page gate: unobserved channels cap a denial at INFERRED", () => {
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["x"], visibleRatio: 0.1, delivered: { ratio: 0.1, channel: "raw server HTML" } })] });
  const g = primary(obs([state("pro", "session"), guest], { article: { likely: true }, coverageGaps: ["2 response bodies skipped by caps"] }));
  assert.strictEqual(g.verdict.id, "server-denial");
  assert.strictEqual(g.verdict.label, "INFERRED");
});

test("page gate: content loaded separately, never asked for, server said no -> server-issued decision", () => {
  const no = call("/api/entitlement", { pass: "guest", fields: [field("access.allowed", "boolean", false)] });
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["1 overlay element(s)"], visibleRatio: 0.1, delivered: { ratio: 0.05, channel: "raw server HTML" } })], calls: [no] });
  const pro = state("pro", "session", { calls: [call("/api/articles/{int}/body", { pass: "pro" })] });
  const g = primary(obs([pro, guest], { article: { likely: true }, delivery: { value: "fetched by page scripts from GET app.example.test/api/articles/{int}/body", apis: [{ endpoint: "GET app.example.test/api/articles/{int}/body" }] } }));
  assert.strictEqual(g.verdict.id, "server-decision");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
});

test("page gate: content never asked for, only a plan flag in page data -> client-side entitlement", () => {
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["x"], visibleRatio: 0.1, delivered: { ratio: 0.05, channel: "raw server HTML" } })], client: [{ where: "page data (__NEXT_DATA__)", path: "user.plan", classes: ["plan", "attribute"], type: "enum", value: "free", ref: ref("guest") }] });
  const pro = state("pro", "session", { calls: [call("/api/articles/{int}/body", { pass: "pro" })] });
  const g = primary(obs([pro, guest], { article: { likely: true }, delivery: { value: "fetched by page scripts", apis: [{ endpoint: "GET app.example.test/api/articles/{int}/body" }] }, code: { gating: { "plan / tier comparison": 2 }, codeOnly: [] } }));
  assert.strictEqual(g.verdict.id, "client-entitlement");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
});

test("page gate without a paid session: hidden text reaching the guest -> UI-only, INFERRED at most", () => {
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["x"], words: { all: 500, VISIBLE: 50, HIDDEN_CSS: 450 }, visibleRatio: null, delivered: null, visibleShingles: 20, hiddenShingles: 180 })] });
  const g = primary(obs([guest], { reference: null, article: { likely: true } }));
  assert.strictEqual(g.verdict.id, "ui-only");
  assert.strictEqual(g.verdict.label, "INFERRED");
  assert.match(g.verdict.settle, /paid session/);
});

test("meter: wall only from load 4 -> metered article, 3 free views", () => {
  const loads = [1, 2, 3].map((i) => load(i, { visibleRatio: 1 })).concat([load(4, { wall: true, wallSignals: ["x"], words: { all: 60, VISIBLE: 60 }, visibleRatio: 0.1, delivered: { ratio: 0.1, channel: "raw server HTML" } })]);
  const o = obs([state("pro", "session"), state("guest", "guest", { loads })], { article: { likely: true }, meter: { wallAt: 4, counters: [{ counter: "pv" }], rule: { limit: { value: 3, status: "CONFIRMED" }, reset: { window: "about 30 days", status: "INFERRED" } } } });
  const d = R.decide(o);
  assert.strictEqual(d.gates[0].type.type, "metered-article");
  assert.strictEqual(d.variance.length, 0, "a meter only ever closes: not variance");
  d.gates[0].lifecycle = N.lifecycle(o, d.gates[0]);
  assert.match(N.whenText(o, d.gates[0]).text, /After 3 free article views; the count resets after about 30 days/);
});

// ---------------------------------------------------- variance and risk
test("variance: wall on, then off, with an experiment cookie in step -> Variance CONFIRMED", () => {
  const w = (step, on, fp) => load(step, on ? { wall: true, wallSignals: ["x"], visibleRatio: 0.1, delivered: { ratio: 0.1, channel: "raw server HTML" }, assign: [{ name: "exp_paywall", fp }] } : { assign: [{ name: "exp_paywall", fp }] });
  const guest = state("guest", "guest", { loads: [w(1, true, "aaa"), w(2, false, "bbb"), w(3, true, "aaa")] });
  const g = primary(obs([state("pro", "session"), guest], { article: { likely: true } }));
  assert.strictEqual(g.verdict.id, "variance");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
});

test("risk: a bot challenge for every state is risk control, never a paywall", () => {
  const ch = { pass: "guest", state: "guest", status: 403, why: "challenge page title" };
  const guest = state("guest", "guest", { challenged: true, loads: [load(1, { wall: true, wallSignals: ["x"], visibleRatio: 0 })] });
  const g = primary(obs([guest], { reference: null, botwall: { challenged: [ch], vendors: [{ id: "cloudflare-bot", name: "Cloudflare", kind: "bot", status: "CONFIRMED", evidence: [ref("guest")] }] } }));
  assert.strictEqual(g.verdict.id, "risk-control");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
  assert.strictEqual(g.type.type, null);
});

test("risk: 429 without plan meaning for every state is rate limiting, not a quota wall", () => {
  const c = (p) => call("/api/article/body", { pass: p, status: 429, cell: "challenge", retryAfter: true, errClasses: ["rate"] });
  const o = obs([state("pro", "session", { calls: [c("pro")] }), state("guest", "guest", { calls: [c("guest")] })], { reference: null });
  const d = R.decide(o);
  assert.ok(d.risk.some((r) => r.kind === "rate-limit"));
  assert.strictEqual(d.gates[0].verdict.id, "risk-control");
});

// ------------------------------------------------------- operation gates
test("credit wall: 402 with a credit error for free, 200 for pro -> server-side denial CONFIRMED", () => {
  const free = state("free", "session", { calls: [call("/api/me", { pass: "free", fields: [field("credits.remaining", "number", 0)] }), call("/api/generate", { method: "POST", pass: "free", status: 402, cell: "deny", errClasses: ["credit"] })], ui: { ctas: { credits: 1 }, links: [], locked: {}, wallTokens: [] } });
  const pro = state("pro", "session", { calls: [call("/api/me", { pass: "pro", fields: [field("credits.remaining", "number", 40)] }), call("/api/generate", { method: "POST", pass: "pro" })] });
  const g = primary(obs([free, pro, state("guest", "guest", { calls: [call("/api/me", { pass: "guest", status: 401, cell: "deny" })] })], { reference: null }));
  assert.strictEqual(g.type.type, "credit");
  assert.strictEqual(g.verdict.id, "server-denial");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
  assert.deepStrictEqual(g.walled, ["free"]);
  assert.deepStrictEqual(g.entitled, ["pro"]);
});

test("login only: a guest refused an account request is identity, not a gate", () => {
  const o = obs([state("pro", "session", { calls: [call("/api/me", { pass: "pro" })] }), state("guest", "guest", { calls: [call("/api/me", { pass: "guest", status: 401, cell: "deny", errClasses: ["auth"] })] })], { reference: null });
  const d = R.decide(o);
  assert.strictEqual(d.gates.length, 0);
  assert.strictEqual(d.identity.length, 1);
});

test("credit wall, decided by the server: credits at 0, the free page never generates -> server-issued decision", () => {
  const free = state("free", "session", { calls: [call("/api/me", { pass: "free", fields: [field("credits.remaining", "number", 0)] })], ui: { ctas: { credits: 1 }, links: [], locked: {}, wallTokens: [] } });
  const pro = state("pro", "session", { calls: [call("/api/me", { pass: "pro", fields: [field("credits.remaining", "number", 40)] }), call("/api/generate", { method: "POST", pass: "pro" })] });
  const g = primary(obs([free, pro], { reference: null }));
  assert.strictEqual(g.type.type, "credit");
  assert.strictEqual(g.verdict.id, "server-decision");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
});

test("role wall decided in the browser: role differs, admin-only call, code compares the role -> client-side entitlement", () => {
  const viewer = state("viewer", "session", { calls: [call("/api/me", { pass: "viewer", fields: [field("role", "enum", "viewer")] })], ui: { ctas: { access: 1 }, links: [], locked: {}, wallTokens: [] } });
  const admin = state("admin", "session", { calls: [call("/api/me", { pass: "admin", fields: [field("role", "enum", "admin")] }), call("/api/workspaces/{id}/audit-log", { pass: "admin" })] });
  const g = primary(obs([viewer, admin], { reference: null, code: { gating: { "role comparison": 1 }, codeOnly: [] } }));
  assert.strictEqual(g.type.type, "workspace-role");
  assert.strictEqual(g.verdict.id, "client-entitlement");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
});

test("AI model wall: the server marks models locked for free only -> AI model-access, server-issued decision", () => {
  const free = state("free", "session", { calls: [call("/api/models", { pass: "free", fields: [field("models[].locked", "boolean", true), field("models[].locked", "boolean", false)] }), call("/api/chat", { method: "POST", pass: "free", postKeys: ["model", "messages"], postClasses: ["model"] })], ui: { ctas: { upgrade: 1 }, links: [], locked: { lockMarked: 2 }, wallTokens: [] } });
  const pro = state("pro", "session", { calls: [call("/api/models", { pass: "pro", fields: [field("models[].locked", "boolean", false)] }), call("/api/chat", { method: "POST", pass: "pro", postKeys: ["model"], postClasses: ["model"] })] });
  const g = primary(obs([free, pro], { reference: null }));
  assert.strictEqual(g.type.type, "ai-model");
  assert.strictEqual(g.verdict.id, "server-decision");
  assert.strictEqual(g.verdict.label, "CONFIRMED");
});

test("quota: rate-limit headers on a versioned API make it an API-quota wall; without them a usage wall", () => {
  const mk = (tpl, rl) => {
    const free = state("free", "session", { calls: [call(tpl, { pass: "free", status: 429, cell: "challenge", errClasses: ["quota"], rateLimitHeaders: rl ? ["x-ratelimit-limit", "x-ratelimit-remaining"] : [] })] });
    const pro = state("pro", "session", { calls: [call(tpl, { pass: "pro", rateLimitHeaders: rl ? ["x-ratelimit-limit"] : [] })] });
    return primary(obs([free, pro], { reference: null }));
  };
  const api = mk("/api/v1/reports", true), usage = mk("/api/messages", false);
  assert.strictEqual(api.type.type, "api-quota");
  assert.strictEqual(api.verdict.id, "server-denial");
  assert.strictEqual(usage.type.type, "usage-quota");
});

test("seat, role and trial walls are told apart by the error class", () => {
  const mk = (cls, tpl) => primary(obs([state("a", "session", { calls: [call(tpl, { pass: "a", status: 403, cell: "deny", errClasses: [cls] })] }), state("b", "session", { calls: [call(tpl, { pass: "b" })] })], { reference: null }));
  assert.strictEqual(mk("seat", "/api/workspaces/{id}").type.type, "seat");
  assert.strictEqual(mk("role", "/api/workspaces/{id}/members").type.type, "workspace-role");
  assert.strictEqual(mk("trial", "/api/projects").type.type, "trial-expiry");
  assert.strictEqual(mk("plan", "/api/export/pdf").type.type, "plan-feature");
});

// ------------------------------------------------------------- narration
test("answer card: eight questions, every answer labelled, one next step", () => {
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["1 overlay element(s)"], visibleRatio: 0.05, delivered: { ratio: 1, channel: "raw server HTML" } })], ui: { ctas: { subscribe: 1 }, links: [{ cls: "subscribe", path: "/subscribe" }], locked: {}, wallTokens: [] } });
  const o = obs([state("pro", "session"), guest], { article: { likely: true }, pricing: [{ display: "9.99 USD / month", label: "INFERRED", displayed: true }] });
  const d = R.decide(o);
  for (const g of d.gates) g.lifecycle = N.lifecycle(o, g);
  const card = N.answerCard(o, d, { hidden: { total: 0, gate: [] }, couldNotCheck: [] });
  assert.deepStrictEqual(card.map((c) => c.key), ["enforced", "guest", "unlocks", "when", "decides", "restore", "hidden", "unchecked"]);
  for (const c of card) assert.ok(/^(CONFIRMED|INFERRED|UNKNOWN)$/.test(c.status), c.key);
  assert.strictEqual(d.gates[0].lifecycle.length, 8);
  assert.match(card.find((c) => c.key === "restore").answer, /Subscribe/);
  const next = N.nextStep(o, d, []);
  assert.ok(next && next.plain);
});

test("next step: no session -> add one; a logged-out session -> log in again", () => {
  const guest = state("guest", "guest", { loads: [load(1, { wall: true, wallSignals: ["x"], visibleRatio: null, delivered: null, hiddenShingles: 0 })] });
  const o1 = obs([guest], { reference: null, article: { likely: true } });
  assert.strictEqual(N.nextStep(o1, R.decide(o1)).kind, "add-session");
  const o2 = obs([state("old", "session", { loggedIn: "logged-out" }), guest], { reference: null, article: { likely: true } });
  assert.strictEqual(N.nextStep(o2, R.decide(o2)).kind, "login-again");
});

test("wall met on another article (meter probe): compared with the free articles, INFERRED", () => {
  const free = (step) => load(step, { visibleRatio: null, delivered: null, deliveredShingles: 180, visibleShingles: 180, sibling: step > 1 });
  const walled = (step, n) => load(step, { wall: true, wallSignals: ["1 overlay element(s)"], visibleRatio: null, delivered: null, deliveredShingles: n, visibleShingles: 0, hiddenShingles: n, sibling: true });
  const den = primary(obs([state("pro", "session"), state("guest", "guest", { loads: [free(1), free(2), free(3), walled(4, 22)] })], { article: { likely: true } }));
  assert.strictEqual(den.verdict.id, "server-denial", "a teaser covered by an overlay is not 'hidden text delivered'");
  assert.strictEqual(den.verdict.label, "INFERRED");
  const ui = primary(obs([state("pro", "session"), state("guest", "guest", { loads: [free(1), free(2), free(3), walled(4, 175)] })], { article: { likely: true } }));
  assert.strictEqual(ui.verdict.id, "ui-only");
  assert.strictEqual(ui.verdict.label, "INFERRED");
});
