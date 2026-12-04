"use strict";

// v3 M10: observation planner (coverage-guided Record Flow suggestions).

const test = require("node:test");
const assert = require("node:assert");
const { plan, routeHint } = require("../../src/analyzers/planner");

const op = (method, template, states, extra) => Object.assign({ key: method + " a.test" + template, method, host: "a.test", template, firstParty: true, codeOnly: false, states }, extra || {});
const bundle = (states, extra) => Object.assign({ passes: states.map((s) => ({ label: s, evidence: { role: { state: s, kind: s === "guest" ? "compare" : "primary" }, channels: [] } })), graph: { nodes: [] } }, extra || {});

test("route hints: the code route sharing the most literal segments", () => {
  const routes = ["/", "/library", "/settings/profile", "/articles/:slug", "/u/123456789"];
  assert.strictEqual(routeHint("/api/v1/library/downloads", routes), "/library");
  assert.strictEqual(routeHint("/api/articles/{article_slug}/comments", routes), "/articles/:slug");
  assert.strictEqual(routeHint("/api/billing", routes), null);
});

test("planner: missing guest state, session-only and code-only operations, quiet channels", () => {
  const p1 = plan({ bundle: bundle(["session"]), facts: { api: { operations: [op("GET", "/api/me", ["session"])] } } });
  assert.strictEqual(p1.suggestions[0].kind, "add-state"); assert.strictEqual(p1.suggestions[0].state, "guest");
  const b = bundle(["session", "guest"]);
  b.passes[0].evidence.channels = [{ url: "wss://a.test/ws", sent: 0, received: 0 }];
  const p2 = plan({ bundle: b, facts: { static: { routes: ["/library", "/feed"] }, api: { operations: [
    op("GET", "/api/library/downloads", ["session"]),
    op("GET", "/api/articles/feed", [], { codeOnly: true }),
    op("DELETE", "/api/library/{int}", [], { codeOnly: true }),
    op("GET", "/api/tags", ["guest"]),
  ] } } });
  const kinds = p2.suggestions.map((s) => s.kind + ":" + s.priority);
  assert.strictEqual(p2.suggestions[0].priority, "high");
  assert.match(p2.suggestions[0].action, /Record Flow as guest: open \/library/);
  assert.ok(p2.suggestions.some((s) => s.route === "/feed" && /never called/.test(s.why)));
  assert.ok(p2.suggestions.some((s) => /only perform actions you are allowed to/.test(s.action)), "write operations come with a warning");
  assert.ok(kinds.includes("dwell:low"));
  assert.ok(p2.suggestions.some((s) => s.state === "session" && /only as a guest/.test(s.why)));
  assert.match(p2.note, /never navigates/);
});
