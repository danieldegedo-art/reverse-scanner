"use strict";

// M2: journal, blob store, ingest redaction, leak guard, worker tasks.
// Secret-shaped fixtures are assembled at runtime.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { Journal, readJournal } = require("../../src/store/journal");
const { BlobStore } = require("../../src/store/blobstore");
const { redactCdpEvent, redactDomResult, redactSetCookieLine } = require("../../src/redact/ingest");
const { guardValue, guardStats, resetGuardStats } = require("../../src/redact/guard");
const { runTask, scrub } = require("../../src/workers/tasks");

const J = (...p) => p.join("");
const SK = J("sk", "_live_", "UNIT1111aaaa2222bbbb3333cc");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "rs-unit-"));

test("journal appends NDJSON, gzips on close, reads back, guards every line", async () => {
  const d = tmp();
  const j = new Journal(path.join(d, "e.ndjson"));
  j.append({ m: "a", p: { x: 1 } });
  j.append({ m: "leak", p: { s: "token " + SK } });
  const sum = await j.close();
  assert.ok(sum.file.endsWith(".gz"));
  const ev = readJournal(sum.file);
  assert.deepStrictEqual(ev.map((e) => e.seq), [1, 2]);
  assert.ok(!JSON.stringify(ev).includes(SK), "guard masked the secret in the journal");
  assert.ok(JSON.stringify(ev).includes("RS-GUARD:stripe_secret_key"));
});

test("journal truncates past its cap with an explicit marker", async () => {
  const d = tmp();
  const j = new Journal(path.join(d, "e.ndjson"), { maxBytes: 300 });
  for (let i = 0; i < 50; i++) j.append({ m: "x", p: { pad: "y".repeat(40) } });
  const sum = await j.close();
  assert.ok(sum.truncated && sum.dropped > 0);
  const ev = readJournal(sum.file);
  assert.strictEqual(ev[ev.length - 1].m, "rs.journal.truncated");
});

test("blob store keeps scrubbed code under the raw hash", () => {
  const store = new BlobStore(tmp());
  const code = 'var k="' + SK + '";';
  const r = runTask({ op: "body", text: code, label: "t.js", mime: "application/javascript", url: "https://x.test/t.js", storeRoot: store.root });
  assert.ok(r.stored && /^[0-9a-f]{64}$/.test(r.sha256) && r.sri384.startsWith("sha384-"));
  const back = store.get(r.sha256);
  assert.ok(back.includes("[[RS:R:") && !back.includes(SK), "stored copy is scrubbed");
  assert.ok(!JSON.stringify(r).includes(SK), "task result carries no raw value");
  assert.ok(r.hits.length >= 1 && r.hits.every((h) => !("span" in h)));
});

test("HTML and JSON bodies are never stored", () => {
  const root = tmp();
  const h = runTask({ op: "body", text: "<!doctype html><p>article</p>", label: "p", mime: "text/html", storeRoot: root });
  const j = runTask({ op: "body", text: '{"a":1,"body":"article text"}', label: "j", mime: "application/json", storeRoot: root });
  assert.strictEqual(h.stored, false);
  assert.strictEqual(j.stored, false);
  assert.deepStrictEqual(j.topKeys, ["a", "body"]);
});

test("inline data: source maps are decoded and scanned in the worker", () => {
  const gh = J("gh", "p_", "UNITT0KEN0000000000000000000000000ab");
  const map = { version: 3, sources: ["src/a.js"], sourcesContent: ["const t='" + gh + "';"] };
  const js = "x();\n//# sourceMappingURL=data:application/json;base64," + Buffer.from(JSON.stringify(map)).toString("base64");
  const r = runTask({ op: "body", text: js, label: "b.js", mime: "application/javascript" });
  assert.strictEqual(r.sourceMapRef, "data:[inline]");
  assert.strictEqual(r.inlineMap.sourceCount, 1);
  assert.ok(r.hits.some((x) => x.patternId === "github_token"));
  assert.ok(!JSON.stringify(r).includes(gh));
});

test("scrub replaces every span, overlapping spans once", () => {
  assert.strictEqual(scrub("abcdef", [{ span: [1, 3], fp: "f1" }, { span: [2, 4], fp: "f2" }]), "a[[RS:R:f1]]def");
});

test("ingest redaction: URLs, cookies, authorization, bodies, unknown headers", () => {
  const ev = redactCdpEvent("Network.requestWillBeSent", {
    requestId: "1", type: "Fetch",
    request: { url: "https://a.test/cb?code=" + J("abcdefgh", "ijklmnop1234"), method: "POST",
      headers: { Cookie: "sid=" + J("secret", "cookie1"), Authorization: "Bearer " + J("tok", "en123456"), "Content-Type": "application/x-www-form-urlencoded", "X-Custom": "abc" },
      postData: "user=alice&password=" + J("hunt", "er2!") },
    initiator: { type: "script", stack: { callFrames: [{ url: "https://a.test/app.js?sig=" + J("zz", "1234567890123456") }] } },
  });
  const s = JSON.stringify(ev);
  for (const raw of ["secretcookie1", "token123456", "hunter2!", "abcdefghijklmnop1234", "1234567890123456"]) assert.ok(!s.includes(raw), raw);
  assert.strictEqual(ev.request.headers.Cookie.split("=")[0], "sid");
  assert.ok(ev.request.headers.Authorization.startsWith("Bearer [REDACTED"));
  assert.deepStrictEqual(ev.request.postKeys, ["user", "password"]);
  assert.ok(ev.request.headers["X-Custom"].startsWith("[REDACTED"));
  assert.strictEqual(ev.request.headers["Content-Type"], "application/x-www-form-urlencoded");
});

test("ingest redaction keeps security headers, reduces Set-Cookie to attributes", () => {
  const ev = redactCdpEvent("Network.responseReceived", { requestId: "1", response: { url: "https://a.test/", status: 200, headers: {
    "content-security-policy": "default-src 'self'", "set-cookie": "sid=" + J("abc", "def123") + "; Path=/; Secure; HttpOnly; SameSite=Lax",
    "strict-transport-security": "max-age=31536000", "x-request-id": "abcdef", location: "https://a.test/next?token=" + J("tok", "123456789012345678") } } });
  const h = ev.response.headers;
  assert.strictEqual(h["content-security-policy"], "default-src 'self'");
  assert.strictEqual(h["strict-transport-security"], "max-age=31536000");
  assert.ok(/^sid=\[REDACTED:len=9\]; Path=\/; Secure; HttpOnly; SameSite=Lax$/.test(h["set-cookie"]), h["set-cookie"]);
  assert.ok(h["x-request-id"].startsWith("[REDACTED"));
  assert.ok(!h.location.includes("123456789012345678"));
  assert.ok(redactSetCookieLine("a=b; Domain=.x.test; Max-Age=60").includes("Domain=.x.test"));
});

test("ingest redaction: ExtraInfo cookies, WebSocket and EventSource payloads", () => {
  const ex = redactCdpEvent("Network.requestWillBeSentExtraInfo", { requestId: "1", headers: { cookie: "a=" + J("v", "alue12345") }, associatedCookies: [{ blockedReasons: [], cookie: { name: "a", value: J("v", "alue12345"), domain: "x.test" } }] });
  assert.ok(!JSON.stringify(ex).includes("value12345"));
  assert.strictEqual(ex.associatedCookies[0].cookie.valueLength, 10);
  const ws = redactCdpEvent("Network.webSocketFrameReceived", { requestId: "w", response: { opcode: 1, payloadData: '{"token":"' + SK + '"}' } });
  assert.ok(!JSON.stringify(ws).includes(SK) && ws.response.payloadShape === "json");
  const es = redactCdpEvent("Network.eventSourceMessageReceived", { requestId: "e", data: "secret-data-here" });
  assert.ok(!JSON.stringify(es).includes("secret-data-here") && es.dataLength === 16);
});

test("DOM result redaction drops inline script text and storage values", () => {
  const d = redactDomResult({ ok: true, location: { href: "https://a.test/p?token=" + J("t", "0123456789abcdefghij"), origin: "https://a.test" },
    inlineScripts: [{ index: 3, length: 20, content: 'var k="' + SK + '"' }], storageValues: [{ kind: "localStorage", key: "auth", value: SK }],
    forms: [{ action: "https://a.test/s?sig=" + J("s", "0123456789abcdefghij"), method: "POST", inputs: [] }] });
  const s = JSON.stringify(d);
  assert.ok(!s.includes(SK) && !s.includes("0123456789abcdefghij"));
  assert.deepStrictEqual(d.inlineScripts, [{ index: 3, length: 20 }]);
  assert.deepStrictEqual(d.storageShapes, [{ kind: "localStorage", key: "auth", length: SK.length, shape: "base64-like" }]);
});

test("leak guard masks known secret shapes and counts hits", () => {
  resetGuardStats();
  const out = guardValue("config " + SK + " end");
  assert.ok(!out.includes(SK));
  assert.strictEqual(guardStats().hits, 1);
  assert.strictEqual(guardValue("nothing to see here, plain text only"), "nothing to see here, plain text only");
  resetGuardStats();
});
