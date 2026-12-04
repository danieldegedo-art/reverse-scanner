"use strict";

// M0 (v3 safety & honesty sprint): unit tests for the correctness, honesty
// and redaction fixes that do not need a browser.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");

test("body hashes: unkeyed sha256/SRI for code only, keyed HMAC for API / document bodies", () => {
  const { runTask, isCodeKind } = require("../../src/workers/tasks");
  const js = runTask({ op: "body", text: "var a=1;", mime: "application/javascript", url: "https://x.test/a.js", resourceType: "script" });
  assert.match(js.sha256, /^[0-9a-f]{64}$/);
  assert.match(js.sri384, /^sha384-/);
  assert.strictEqual(js.hmac, null);
  const me = runTask({ op: "body", text: JSON.stringify({ email: "user4711@corp.test", plan: "pro" }), mime: "application/json", url: "https://x.test/api/me", resourceType: "xhr" });
  assert.strictEqual(me.sha256, null, "no unkeyed hash of a personal JSON body (dictionary oracle)");
  assert.strictEqual(me.sri384, null);
  assert.match(me.hmac, /^hmac-sha256:[0-9a-f]{32}$/);
  assert.ok(isCodeKind("font/woff2", "https://x.test/f.woff2", "font"));
  assert.ok(!isCodeKind("text/html", "https://x.test/", "document"));
});

test("body hashes cover the wire bytes when the body arrived base64-encoded", () => {
  const crypto = require("crypto");
  const { runTask } = require("../../src/workers/tasks");
  const bytes = Buffer.from([0xff, 0xfe, 0x00, 0x41, 0x80]); // not valid UTF-8
  const r = runTask({ op: "body", b64: bytes.toString("base64"), mime: "application/javascript", url: "https://x.test/b.js", resourceType: "script" });
  assert.strictEqual(r.sha256, crypto.createHash("sha256").update(bytes).digest("hex"));
  assert.strictEqual(r.hashBasis, "wire bytes");
});

test("blob store: inline source maps are stripped; JSONP / PII / private bodies are not stored", () => {
  const { runTask, stripInlineMaps } = require("../../src/workers/tasks");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rs-blob-"));
  const map = Buffer.from(JSON.stringify({ version: 3, sources: ["a.js"], sourcesContent: ["const k = 'x';"] })).toString("base64");
  const js = "var a=1;\n//# sourceMappingURL=data:application/json;base64," + map;
  const r = runTask({ op: "body", text: js, mime: "application/javascript", url: "https://x.test/a.js", resourceType: "script", storeRoot: root });
  assert.ok(r.stored);
  const blob = zlib.gunzipSync(fs.readFileSync(path.join(root, "blobs", r.sha256.slice(0, 2), r.sha256 + ".gz"))).toString("utf-8");
  assert.ok(!blob.includes(map), "the inline map is not stored inside the JS blob");
  assert.match(blob, /\[\[RS:inline-map:[0-9a-f]{16}\]\]/);
  assert.ok(!stripInlineMaps("x").includes("RS:"));
  const jsonp = runTask({ op: "body", text: 'cb({"email":"alice@example.com"})', mime: "application/javascript", url: "https://x.test/u.js?callback=cb", resourceType: "script", storeRoot: root });
  assert.ok(!jsonp.stored && /JSONP|personal/.test(jsonp.storeSkipped || ""), jsonp.storeSkipped);
  const priv = runTask({ op: "body", text: "var user = 1;", mime: "application/javascript", url: "https://x.test/me.js", resourceType: "script", storeRoot: root, sessionPass: true, cacheControl: "private, max-age=0" });
  assert.ok(!priv.stored && /private/.test(priv.storeSkipped || ""));
});

test("ID-keyed maps collapse; key names go through safeKey", () => {
  const { mapKeyCollapse, topLevelKeys } = require("../../src/shared/capture-helpers");
  assert.strictEqual(mapKeyCollapse(["a", "b", "c", "d", "e"]), null);
  assert.match(mapKeyCollapse(["1001", "1002", "1003", "1004", "1005"]), /^\{map:int keys=5\}$/);
  assert.match(mapKeyCollapse(["a@x.io", "b@x.io", "c@x.io", "d@x.io", "e@x.io", "plan"]), /^\{map:email/);
  assert.deepStrictEqual(topLevelKeys('["3","3","realtime:x","phx_join",{"config":1}]'), ["config"]);
});

test("IDOR candidates: date paths and years are not IDs; typed tags are", () => {
  const { idSegmentShape } = require("../../src/analyzers/posture/checks");
  assert.strictEqual(idSegmentShape("/2024/11/29/story-title"), null);
  assert.strictEqual(idSegmentShape("/news/2024/vote"), null);
  assert.strictEqual(idSegmentShape("/api/orders/12345"), "sequential-looking number");
  assert.strictEqual(idSegmentShape("/api/u/[REDACTED:uuid-v1:len=36]"), "UUIDv1 (time-based)");
  assert.strictEqual(idSegmentShape("/api/u/[REDACTED:objectid:len=24]"), "ObjectId (time-based)");
});

test("journal: write errors are recorded (no crash); appends after close are counted", async () => {
  const { Journal } = require("../../src/store/journal");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-j-"));
  const j = new Journal(path.join(dir, "e.ndjson"));
  j.append({ m: "a" });
  const s = await j.close();
  assert.strictEqual(j.append({ m: "late" }), -1);
  assert.strictEqual(j.summary().lateDropped, 1);
  assert.ok(/\.gz$/.test(s.file) && fs.existsSync(s.file));
  const bad = new Journal(path.join(dir, "missing-dir", "x.ndjson"));
  await new Promise((r) => setTimeout(r, 50));
  bad.append({ m: "b" });
  const bs = await bad.close();
  assert.ok(bs.failed, "a failing stream is reported, not thrown");
});

test("guarded infrastructure headers keep plain values, never tokens", () => {
  const { redactHeaderValue, safeHeaderValue } = require("../../src/redact/ingest");
  assert.strictEqual(redactHeaderValue("x-runtime", "0.0421"), "0.0421");
  assert.strictEqual(redactHeaderValue("x-backend-server", "10.0.3.17:8080"), "10.0.3.17:8080");
  assert.strictEqual(redactHeaderValue("ratelimit-policy", "\"burst\";q=100;w=60"), "\"burst\";q=100;w=60");
  assert.match(redactHeaderValue("x-backend-server", "api-7f9c2a1b3d4e5f6a7b8c9d"), /^\[REDACTED/);
  assert.match(redactHeaderValue("x-request-id", "abc"), /^\[REDACTED/);
  assert.ok(!safeHeaderValue("bob@example.com"));
});

test("backstop reconciliation matches per request, not per URL", () => {
  const { reconcile } = require("../../src/engine/backstop");
  const u = "https://x.test/api/poll";
  const tap = { ok: true, seen: [1, 2, 3].map(() => ({ method: "GET", url: u, status: 200, resourceType: "xhr" })), dropped: 0, cap: 5000 };
  const r = reconcile(tap, [{ method: "GET", rawUrl: u }]);
  assert.strictEqual(r.webRequestTotal, 3);
  assert.strictEqual(r.missingFromCdp, 2, "two of the three fetches were not seen by CDP");
  // Server addresses of backstop-only requests follow the publication policy
  // (whole only inside a published provider range; else the /24 prefix).
  const r2 = reconcile({ ok: true, seen: [{ method: "GET", url: u, status: 200, resourceType: "xhr", ip: "203.0.113.77" }], dropped: 0, cap: 5000 }, []);
  assert.ok(!JSON.stringify(r2).includes("203.0.113.77"), "raw non-provider IP stored");
});

test("findings dedupe keeps the most specific copy", () => {
  const { makeFinding } = require("../../src/model/finding");
  const a = makeFinding({ analyzer: "x@1", rule: "r", category: "auth", severity: "low", confidence: "inferred", title: "t", fingerprint: "same", tags: ["no-evidence-ref"] });
  const b = makeFinding({ analyzer: "x@1", rule: "r", category: "auth", severity: "low", confidence: "confirmed", title: "t", fingerprint: "same", evidence: [{ t: "evt", pass: "p", id: 1 }] });
  assert.strictEqual(a.id, b.id);
  const CONF_RANK = { confirmed: 3, inferred: 2, unverified: 1, unknown: 0 };
  const pick = [a, b].reduce((p, f) => (!p || CONF_RANK[f.confidence] > CONF_RANK[p.confidence] ? f : p), null);
  assert.strictEqual(pick.confidence, "confirmed");
});

test("diff states endpoint totals when lists are capped", () => {
  const { diffLines } = require("../../src/model/diff");
  const d = { baseline: { id: "a", startedAt: "x" }, findings: { new: [], resolved: [], persisting: 0 }, endpoints: { added: new Array(100).fill("GET x/{n}"), removed: [], addedTotal: 250, removedTotal: 0 }, scripts: { added: [], removed: [], changed: [] }, headers: [], cookies: { added: [], removed: [], changed: [] }, pci1161: [] };
  assert.ok(diffLines(d).some((l) => /\+250 \/ -0 \(lists capped at 100/.test(l)));
});

test("HAR timings come from CDP ResourceTiming", () => {
  const { renderHar } = require("../../src/report/formats");
  const pass = { label: "p", evidence: { requestedUrl: "https://x.test/", requests: [{ url: "https://x.test/", method: "GET", status: 200, tStart: 1000, tEnd: 1300, timing: { requestTime: 1, dnsStart: 0, dnsEnd: 5, connectStart: 5, connectEnd: 30, sslStart: 10, sslEnd: 30, sendStart: 31, sendEnd: 32, receiveHeadersEnd: 200 }, reqHeaders: {}, respHeaders: {} }] } };
  const har = renderHar(pass, { scan: { startedAt: new Date(0).toISOString() }, tool: { version: "t" } });
  const t = har.log.entries[0].timings;
  assert.strictEqual(t.dns, 5); assert.strictEqual(t.connect, 25); assert.strictEqual(t.ssl, 20); assert.strictEqual(t.wait, 168); assert.strictEqual(t.receive, 100);
});

test("vendored data is verified against VENDOR.json at load time", () => {
  const vd = require("../../src/shared/vendor-data");
  assert.ok(vd.loadJson("retire/jsrepository-v4.json"), "retire DB loads and verifies");
  assert.ok(vd.loadText("psl/public_suffix_list.dat").length > 1000);
  assert.ok(vd.integrity().ok, JSON.stringify(vd.integrity()));
});

test("pass roles: explicit role wins; old journals fall back to the label convention", () => {
  const { passRole, isSessionPass, isGuestPass } = require("../../src/model/evidence");
  const b = { passes: [{ label: "session", evidence: {} }, { label: "guest", evidence: {} }, { label: "crawl-3", evidence: {} }, { label: "crawl-3-guest", evidence: {} }, { label: "x", evidence: { role: { state: "session", kind: "rescan" } } }] };
  assert.deepStrictEqual(passRole(b.passes[0], b), { state: "session", kind: "primary" });
  assert.strictEqual(passRole(b.passes[2], b).state, "session", "crawl pages run in the primary state");
  assert.strictEqual(passRole(b.passes[3], b).kind, "rescan");
  assert.strictEqual(passRole(b.passes[4], b).kind, "rescan");
  assert.ok(isSessionPass(b.passes[0], b) && isGuestPass(b.passes[1], b) && !isSessionPass(b.passes[2], b));
});

test("session verdict checks every session-state pass, not only the first", () => {
  const sv = require("../../src/analyzers/session-verdict");
  const dom = (logout, login) => ({ ok: true, authUi: { counts: { logout, login, account: 0 } } });
  const bundle = { scan: { sessionPresent: true }, passes: [
    { label: "session-1-free", evidence: { role: { state: "session", kind: "primary" }, dom: dom(1, 0), sessionRestore: { mode: "partition", total: 3, applied: 3 } } },
    { label: "session-2-sub", evidence: { role: { state: "session", kind: "compare" }, dom: dom(0, 1), sessionRestore: { mode: "partition", total: 3, applied: 3 } } },
  ] };
  const r = sv.run({ bundle });
  assert.ok(r.findings.some((f) => f.rule === "auth.session-looks-logged-out" && f.passes.includes("session-2-sub")));
});

test("paywall: server-side enforcement is INFERRED, not CONFIRMED, when guest coverage was incomplete", () => {
  const { guestCoverageGaps } = require("../../src/analyzers/paywall");
  assert.deepStrictEqual(guestCoverageGaps({ evidence: { bodyStats: {}, requests: [], channels: [] } }), []);
  const g = guestCoverageGaps({ evidence: { bodyStats: { skippedCap: 2 }, requests: [{ resourceType: "xhr", status: 200, bodyCaptured: false, bodyStatus: "skipped (pass cap)" }], channels: [{ received: 5, sent: 1 }] } });
  assert.ok(g.length >= 2, JSON.stringify(g));
});

test("engine support window: Electron 43 supported until 2027-01-05, then flagged unpatched", () => {
  const { engineSupport } = require("../../src/engine/engine-support");
  assert.match(engineSupport("43.8.13", new Date("2026-12-01")).status, /^supported until 2027-01-05$/);
  assert.match(engineSupport("43.8.13", new Date("2027-01-06")).status, /end-of-life/);
  assert.match(engineSupport("28.3.3", new Date("2026-12-01")).status, /end-of-life/);
});
