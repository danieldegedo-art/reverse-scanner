"use strict";

// The front of the report (header, answer, step by step, what the scan did,
// next step) and the in-app answer card are in plain language: technical
// terms appear only in the expert sections, where the glossary explains
// them. Quoted identifiers ("GET /api/meter", "isSubscriber") are evidence
// names and are allowed. Also: every glossary term is defined, the report
// opens with the answer, and every answer is labelled.

const test = require("node:test");
const assert = require("node:assert");
const { buildReportModel } = require("../../src/report/txt");
const { syntheticEvidence } = require("../fixtures/synthetic-evidence");
const { GLOSSARY } = require("../../src/report/gate-section");
const V = require("../../src/analyzers/gate-vocab");
const R = require("../../src/analyzers/gate/rules");
const N = require("../../src/analyzers/gate/narrate");

const JARGON = /\b(api|apis|endpoints?|json|hydration|dom|cdn|http|https|html|headers?|payload|schema|xhr|shingles?|cdp|graphql|ssr|csr|jwt|tokens?|regex|status code|query string|entitlement|middleware|bundle|5xx|4xx|401|402|403|429)\b/i;
// The nine gate-type names are the defined vocabulary (explained in the glossary).
const TYPE_NAMES = V.GATE_TYPES.map((t) => t.name);
const unquote = (s) => TYPE_NAMES.reduce((x, n) => x.split(n).join("<type>"), String(s)).replace(/"[^"]*"/g, '"…"').replace(/https?:\/\/\S+/g, "<url>");
const jargonIn = (text) => { const m = JARGON.exec(unquote(text)); return m ? m[0] : null; };

test("report front part: plain words only; technical detail starts at EXPERT DETAIL", () => {
  const b = syntheticEvidence();
  const m = buildReportModel(b, {});
  assert.match(m.title, /^PAYWALL MAP - /);
  const plain = m.sections.filter((s) => s.kind === "answer");
  assert.deepStrictEqual(plain.map((s) => s.title), ["THE ANSWER", "HOW THE GATE WORKS, STEP BY STEP", "THE PAYWALL FLOW", "WHAT THIS SCAN DID", "NEXT STEP"]);
  const firstExpert = m.sections.findIndex((s) => s.kind !== "answer");
  assert.ok(m.sections.slice(0, firstExpert).every((s) => s.kind === "answer"), "the answer comes first");
  for (const line of m.header.concat(...plain.map((s) => s.lines))) assert.strictEqual(jargonIn(line), null, "jargon in: " + line);
  assert.strictEqual(m.sections[m.sections.length - 1].kind, "glossary", "the glossary closes the report");
});

test("glossary: every technical term of the front-part check is explained", () => {
  const terms = GLOSSARY.map(([t]) => t.toLowerCase()).join(" | ");
  for (const t of ["api", "endpoint", "http status", "cookie", "header", "json", "html", "dom", "hydration", "shingle", "cdn", "source map", "meter", "entitlement", "confirmed", "inferred", "not determined"]) assert.ok(terms.includes(t), "glossary defines " + t);
  for (const [, def] of GLOSSARY) assert.ok(def.length > 20);
});

// Answer cards for every gate type and verdict, built from observations.
let n = 0;
const ref = () => ({ t: "req", pass: "x", id: "r" + (++n) });
const load = (o) => Object.assign({ step: 1, wall: false, wallSignals: [], words: { all: 500, VISIBLE: 500 }, textOk: true, visibleRatio: 1, visibleShingles: 200, delivered: { ratio: 1, channel: "page as the server sent it" }, hiddenShingles: 0, doc: { ref: ref(), status: 200, tStart: 1000, variantHeaders: [], setCookies: [], redirects: 0 }, assign: [] }, o || {});
const call = (template, o) => Object.assign({ method: "GET", template, key: "GET h" + template, host: "h", path: template, firstParty: true, status: 200, cell: "allow", errClasses: [], fields: [], postKeys: [], postClasses: [], rateLimitHeaders: [], cookiesSent: ["sid"], authHeaders: [], step: 1, ref: ref() }, o || {});
const field = (path, type, value) => ({ path, classes: V.pathClasses(path), type, value });
const state = (label, kind, o) => Object.assign({ label, kind, name: kind === "guest" ? null : label, loggedIn: kind === "guest" ? "logged-out" : "logged-in", challenged: false, loads: [load()], calls: [], client: [], ui: { ctas: {}, links: [], locked: {} }, redirects: 0 }, o || {});
const obs = (states, o) => Object.assign({ target: { path: "/p" }, site: "example.test", reference: { label: "pro", shingles: 200 }, states, article: { likely: false }, meter: null, delivery: null, coverageGaps: [], vendors: [], edgeSignals: [], code: { gating: {}, codeOnly: [{ method: "POST", template: "/api/billing/upgrade", evidence: [] }] }, pricing: [{ display: "9.99 USD / month" }], botwall: { challenged: [], vendors: [] } }, o || {});

const SCENARIOS = {
  "ui-only article": obs([state("pro", "session"), state("guest", "guest", { loads: [load({ wall: true, wallSignals: ["1 overlay element(s)"], visibleRatio: 0.05 })], ui: { ctas: { subscribe: 1 }, links: [], locked: {} } })], { article: { likely: true } }),
  "server-side article": obs([state("pro", "session"), state("guest", "guest", { loads: [load({ wall: true, wallSignals: ["x"], visibleRatio: 0.1, delivered: { ratio: 0.1, channel: "page as the server sent it" }, doc: { ref: ref(), status: 402, variantHeaders: [], redirects: 1 } })] })], { article: { likely: true } }),
  "credit denial": obs([state("free", "session", { calls: [call("/api/me", { fields: [field("credits.remaining", "number", 0)] }), call("/api/generate", { method: "POST", status: 402, cell: "deny", errClasses: ["credit"] })], ui: { ctas: { credits: 1 }, links: [], locked: {} } }), state("pro", "session", { calls: [call("/api/me", { fields: [field("credits.remaining", "number", 9)] }), call("/api/generate", { method: "POST" })] })], { reference: null }),
  "model decision": obs([state("free", "session", { calls: [call("/api/models", { fields: [field("models[].locked", "boolean", true)] })], ui: { ctas: { upgrade: 1 }, links: [], locked: { lockMarked: 1 } } }), state("pro", "session", { calls: [call("/api/models", { fields: [field("models[].locked", "boolean", false)] })] })], { reference: null }),
  "role client": obs([state("viewer", "session", { calls: [call("/api/me", { fields: [field("role", "enum", "viewer")] })], ui: { ctas: { access: 1 }, links: [], locked: {} } }), state("admin", "session", { calls: [call("/api/me", { fields: [field("role", "enum", "admin")] }), call("/api/audit")] })], { reference: null, code: { gating: { "role comparison": 1 }, codeOnly: [] } }),
  "quota 429": obs([state("free", "session", { calls: [call("/api/v1/x", { status: 429, cell: "challenge", errClasses: ["quota"], rateLimitHeaders: ["x-ratelimit-limit"] })] }), state("pro", "session", { calls: [call("/api/v1/x", { rateLimitHeaders: ["x-ratelimit-limit"] })] })], { reference: null }),
  "bot challenge": obs([state("guest", "guest", { challenged: true })], { reference: null, botwall: { challenged: [{ pass: "guest", state: "guest", status: 403, why: "challenge page title" }], vendors: [] } }),
  "no session, no wall": obs([state("guest", "guest", { loads: [load(), load({ step: 2 })] })], { reference: null }),
};

for (const [name, o] of Object.entries(SCENARIOS)) {
  test("answer card in plain words: " + name, () => {
    const d = R.decide(o);
    for (const g of d.gates) g.lifecycle = N.lifecycle(o, g);
    const unchecked = N.couldNotCheck(o, d, {});
    const card = N.answerCard(o, d, { hidden: N.hiddenEndpoints(o), couldNotCheck: unchecked });
    assert.strictEqual(card.length, 8);
    for (const c of card) { assert.ok(/^(CONFIRMED|INFERRED|UNKNOWN)$/.test(c.status), c.key); assert.strictEqual(jargonIn(c.answer), null, c.key + ": " + c.answer); }
    for (const g of d.gates) for (const s of g.lifecycle) assert.strictEqual(jargonIn(s.plain), null, "stage " + s.n + ": " + s.plain);
    for (const u of unchecked) assert.strictEqual(jargonIn(u.plain), null, u.plain);
    assert.strictEqual(jargonIn(N.nextStep(o, d).plain), null);
  });
}

test("report front part with gate facts: four plain sections, labelled answers, evidence links", () => {
  const b = syntheticEvidence();
  b.facts = Object.assign({}, b.facts, require("../../src/analyzers/gate").run({ bundle: b, facts: b.facts }).facts);
  const m = buildReportModel(b, {});
  const plain = m.sections.filter((s) => s.kind === "answer");
  assert.deepStrictEqual(plain.map((s) => s.title), ["THE ANSWER", "HOW THE GATE WORKS, STEP BY STEP", "THE PAYWALL FLOW", "WHAT THIS SCAN DID", "NEXT STEP"]);
  const answer = plain[0].lines.filter((l) => /^    (Confirmed|Likely|Not determined):/.test(l));
  assert.strictEqual(answer.length, 8, plain[0].lines.join("\n"));
  for (const line of m.header.concat(...plain.map((s) => s.lines))) assert.strictEqual(jargonIn(line), null, "jargon in: " + line);
});
