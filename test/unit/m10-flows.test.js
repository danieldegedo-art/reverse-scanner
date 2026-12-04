"use strict";

// v3 M10: multi-session Record Flow alignment, per-step API differences,
// directly-follows graph and Mermaid diagram.

const test = require("node:test");
const assert = require("node:assert");
const api = require("../../src/analyzers/api");
const flows = require("../../src/analyzers/flows");

const req = (id, method, url, status, step) => ({ requestId: id, method, url, status, step, resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] });
const steps = (...xs) => xs.map(([step, via, url, extra]) => Object.assign({ step, via, url }, extra || {}));

function decode() {
  const pro = { label: "session-1-pro", evidence: { role: { state: "session", kind: "record" }, recordSteps: steps([1, "start", "https://app.test/"], [2, "navigation", "https://app.test/library"], [3, "spa", "https://app.test/library/42", { soft: true }], [4, "mark", "https://app.test/library/42", { label: "Download" }]), requests: [
    req("1", "GET", "https://app.test/api/me", 200, 1), req("2", "GET", "https://app.test/api/library", 200, 2), req("3", "GET", "https://app.test/api/library/42", 200, 3), req("4", "GET", "https://app.test/api/downloads/42", 200, 4)] } };
  const free = { label: "session-2-free", evidence: { role: { state: "session", kind: "record" }, recordSteps: steps([1, "start", "https://app.test/"], [2, "navigation", "https://app.test/library"], [3, "spa", "https://app.test/library/77", { soft: true }], [4, "mark", "https://app.test/library/77", { label: "download" }]), requests: [
    req("5", "GET", "https://app.test/api/me", 200, 1), req("6", "GET", "https://app.test/api/library", 200, 2), req("7", "GET", "https://app.test/api/library/77", 200, 3), req("8", "GET", "https://app.test/api/downloads/77", 403, 4)] } };
  const guest = { label: "guest", evidence: { role: { state: "guest", kind: "record" }, recordSteps: steps([1, "start", "https://app.test/"], [2, "navigation", "https://app.test/login"]), requests: [req("9", "GET", "https://app.test/api/me", 401, 1)] } };
  const bundle = { scan: { target: "https://app.test/", config: {} }, passes: [pro, free, guest] };
  const facts = { api: api.run({ bundle, facts: {} }).facts.api };
  return flows.run({ bundle, facts }).facts.flows;
}

test("alignment: needleman-wunsch keeps order and gaps", () => {
  const pairs = flows.align(["/", "/a", "/b", "/c"], ["/", "/b", "/x", "/c"]);
  assert.deepStrictEqual(pairs.filter(([i, j]) => i != null && j != null), [[0, 0], [2, 1], [3, 3]]);
});

test("multi-session flows: steps aligned across states, step-level API differences, soft SPA steps", () => {
  const f = decode();
  assert.strictEqual(f.passes.length, 3);
  assert.deepStrictEqual(f.rows.map((r) => r.signature), ["/", "/library", "/library/{int}", "mark: download"]);
  const dl = f.rows[3];
  assert.deepStrictEqual(dl.reachedBy, ["session-1-pro", "session-2-free"]);
  assert.deepStrictEqual(dl.differences, [{ op: "GET /api/downloads/{int}", outcomes: { "session-1-pro": "2xx", "session-2-free": "403" } }]);
  assert.deepStrictEqual(f.rows[0].differences[0].outcomes, { "session-1-pro": "2xx", "session-2-free": "2xx", guest: "401" });
  assert.deepStrictEqual(f.extra.guest, ["/login"]);
  assert.strictEqual(f.passes[0].soft, 1);
  assert.match(f.mermaid, /^stateDiagram-v2\n/);
  assert.match(f.mermaid, /\[\*\] --> s0/);
  assert.ok(!/[{}]/.test(f.mermaid.split("\n").slice(1).join("\n")), "mermaid labels have no braces");
  assert.ok(f.graph.edges.some((e) => e.type === "transitions"));
  const s = JSON.stringify(f);
  assert.ok(!s.includes("/42") && !s.includes("/77"), "no literal ids");
});
