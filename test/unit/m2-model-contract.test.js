"use strict";

// M2: Finding schema, collectors as pure reducers, analyzers on partial or
// failed evidence (must say "unknown", never "none"), bundle schema, and the
// architectural contract that pure modules never reach for I/O.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { makeFinding } = require("../../src/model/finding");
const { reduceEvents } = require("../../src/collectors");
const { passEvidence, reduceScanEvents } = require("../../src/model/evidence");
const { finishBundle, renderReport } = require("../../src/model/pipeline");
const { validateBundle } = require("../../src/model/schema");

const ROOT = path.resolve(__dirname, "..", "..");

test("makeFinding validates and produces stable ids", () => {
  const base = { analyzer: "x@1", rule: "r", category: "network", severity: "low", confidence: "confirmed", title: "T", evidence: [{ t: "req", id: "1" }], fingerprint: "fp" };
  assert.strictEqual(makeFinding(base).id, makeFinding(Object.assign({}, base, { title: "other wording" })).id);
  assert.throws(() => makeFinding(Object.assign({}, base, { severity: "huge" })));
  assert.throws(() => makeFinding(Object.assign({}, base, { confidence: "maybe" })));
  const noEv = makeFinding(Object.assign({}, base, { evidence: [] }));
  assert.ok(noEv.tags.includes("no-evidence-ref"));
  process.env.RS_STRICT_FINDINGS = "1";
  try { assert.throws(() => makeFinding(Object.assign({}, base, { evidence: [] }))); }
  finally { delete process.env.RS_STRICT_FINDINGS; }
  assert.doesNotThrow(() => makeFinding(Object.assign({}, base, { confidence: "unknown", evidence: [] })));
});

function ev(m, p, t) { return { m, p, t: t || 1 }; }

test("network collector: redirects, iframe documents, ExtraInfo fallback, body outcomes", () => {
  const events = [
    ev("rs.pass.start", { label: "p", url: "https://a.test/start" }),
    ev("rs.frameTree", { mainFrameId: "MAIN" }),
    ev("Network.requestWillBeSent", { requestId: "D", type: "Document", frameId: "MAIN", request: { url: "https://a.test/start", method: "GET", headers: {} } }),
    ev("Network.requestWillBeSent", { requestId: "D", type: "Document", frameId: "MAIN", request: { url: "https://a.test/page", method: "GET", headers: {} }, redirectResponse: { url: "https://a.test/start", status: 302 } }),
    ev("Network.responseReceived", { requestId: "D", response: { url: "https://a.test/page", status: 200, mimeType: "text/html", headers: {} } }),
    ev("Network.requestWillBeSent", { requestId: "F", type: "Document", frameId: "CHILD", request: { url: "https://a.test/missing", method: "GET", headers: {} } }),
    ev("Network.responseReceived", { requestId: "F", response: { url: "https://a.test/missing", status: 404, mimeType: "text/html", headers: {} } }),
    ev("Network.requestWillBeSent", { requestId: "S", type: "Script", frameId: "MAIN", request: { url: "https://a.test/app.js", method: "GET", headers: {} } }),
    ev("Network.responseReceivedExtraInfo", { requestId: "S", statusCode: 200, headers: { "content-type": "application/javascript", sourcemap: "/app.js.map" } }),
    ev("rs.body", { requestId: "D", outcome: "captured", bodyStatus: "captured", sha256: "a".repeat(64) }),
    ev("rs.body", { requestId: "F", outcome: "failed", bodyStatus: "fetch failed" }),
    ev("rs.step", { name: "navigation", status: "ok" }),
    ev("rs.pass.end", { label: "p", navOk: true }),
  ];
  const out = reduceEvents(events, {});
  const n = out.network.data;
  assert.strictEqual(n.mainStatus, 200, "iframe 404 does not overwrite the main status");
  assert.deepStrictEqual(n.redirectChain, [{ url: "https://a.test/start", status: 302 }]);
  assert.strictEqual(n.requests.length, 3, "redirect continuation is not a new request");
  const s = n.requests.find((r) => r.requestId === "S");
  assert.strictEqual(s.status, 200); assert.strictEqual(s.statusSource, "responseReceivedExtraInfo");
  assert.strictEqual(s.respHeaders.sourcemap, "/app.js.map");
  assert.strictEqual(n.bodyStats.captured, 1); assert.strictEqual(n.bodyStats.failed, 1);
  const pe = passEvidence("p", out, { events: events.length });
  assert.ok(pe.evidence.reachable);
});

function emptyScan() {
  return reduceScanEvents([
    ev("rs.scan.start", { meta: { id: "s1", tool: { name: "reverse-scanner", version: "t" }, target: "https://a.test/", startedAt: "2026-01-01T00:00:00.000Z", sessionPresent: false, caps: null } }),
    ev("rs.scan.end", { finishedAt: "2026-01-01T00:00:05.000Z", durationMs: 5000, notes: [] }),
  ]);
}

test("analyzers on failed evidence report NOT DETERMINED, never absence", () => {
  const events = [
    ev("rs.pass.start", { label: "guest-primary", url: "https://a.test/" }),
    ev("rs.step", { name: "debugger", status: "ok" }),
    ev("rs.step", { name: "navigation", status: "failed: ERR_CONNECTION_REFUSED (-102)" }),
    ev("rs.step", { name: "domscan", status: "failed: injected" }),
    ev("rs.pass.end", { label: "guest-primary", navOk: false, navError: "ERR_CONNECTION_REFUSED (-102)" }),
  ];
  const pe = passEvidence("guest-primary", reduceEvents(events, {}), { events: events.length });
  const bundle = finishBundle(emptyScan(), [pe], { guard: { hits: 0, byPattern: {} } });
  assert.deepStrictEqual(validateBundle(bundle), []);
  const unknown = bundle.findings.filter((f) => f.confidence === "unknown").map((f) => f.rule);
  assert.ok(unknown.includes("coverage.step.navigation"));
  assert.ok(unknown.includes("coverage.step.domscan"));
  const report = renderReport(bundle);
  assert.ok(!/No paywall-indicator keywords matched/.test(report), "no 'none found' wording for a failed DOM scan");
  assert.match(report, /NOT CAPTURED \(DOM scan failed: injected\)/);
  assert.match(report, /Target reachable \(no session\): NO - ERR_CONNECTION_REFUSED/);
});

test("a throwing analyzer is recorded and surfaces as an unknown finding", () => {
  const analyzers = require("../../src/analyzers");
  const orig = analyzers.ANALYZERS[0].run;
  analyzers.ANALYZERS[0].run = () => { throw new Error("boom"); };
  try {
    const pe = passEvidence("guest-primary", reduceEvents([ev("rs.pass.end", { navOk: true })], {}), { events: 1 });
    const b = finishBundle(emptyScan(), [pe], {});
    assert.ok(b.runs.analyzers.some((r) => r.status === "failed" && r.error === "boom"));
    assert.ok(b.findings.some((f) => f.rule === "coverage.analyzer-failed" && f.confidence === "unknown"));
  } finally { analyzers.ANALYZERS[0].run = orig; }
});

// ---- architectural contract ------------------------------------------------
const PURE_DIRS = ["analyzers", "model", "report", "collectors", "redact", "shared"];
const FORBIDDEN = /require\(\s*["'](electron|net|http|https|child_process|worker_threads|dgram|tls)["']\s*\)/;
const FS_REQ = /require\(\s*["'](fs|fs\/promises)["']\s*\)/;
const FS_ALLOWED = new Set(["src/shared/psl.js", "src/shared/vendor-data.js"]);

function walk(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p)); else if (e.name.endsWith(".js")) out.push(p);
  }
  return out;
}

test("pure modules never require Electron, network, process or (except PSL) filesystem APIs", () => {
  const bad = [];
  for (const d of PURE_DIRS) {
    for (const f of walk(path.join(ROOT, "src", d))) {
      const rel = path.relative(ROOT, f).split(path.sep).join("/");
      const src = fs.readFileSync(f, "utf-8");
      if (FORBIDDEN.test(src)) bad.push(rel + " (I/O module)");
      if (FS_REQ.test(src) && !FS_ALLOWED.has(rel)) bad.push(rel + " (fs)");
    }
  }
  assert.deepStrictEqual(bad, []);
});
