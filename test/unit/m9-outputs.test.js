"use strict";

// M9 unit tests: HTML (escaping + CSP hashes), SARIF 2.1.0, HAR 1.2,
// Markdown summary, evidence index, scan diff (incl. PCI 11.6.1 tags),
// baselines and retention.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { renderHtml, STYLE, SCRIPT } = require("../../src/report/html");
const { renderSarif, renderHar, renderMarkdown } = require("../../src/report/formats");
const { buildEvidenceIndex } = require("../../src/report/evidence-index");
const { diffBundles, diffLines } = require("../../src/model/diff");
const history = require("../../src/store/history");

function bundle(o) {
  const x = o || {};
  return {
    schema: "rs.bundle/1", tool: { name: "reverse-scanner", version: "9.9.9" },
    scan: { id: x.id || "2026-01-01T00-00-00_shop.example_aaaaaa", target: "https://shop.example/checkout", startedAt: x.startedAt || "2026-01-01T00:00:00.000Z", profile: "standard" },
    passes: [{ label: "guest-primary", evidence: { requestedUrl: "https://shop.example/checkout", requests: (x.requests || [
      { requestId: "1", url: "https://shop.example/checkout", method: "GET", status: 200, resourceType: "document", isDocument: true, respHeaders: x.docHeaders || { "x-frame-options": "DENY" }, reqHeaders: {}, cookiesSent: [] },
      { requestId: "2", url: "https://api.shop.example/v1/orders/123?token=[REDACTED:len=20]", method: "GET", status: 200, resourceType: "xhr", respHeaders: {}, reqHeaders: { authorization: "[REDACTED:len=40]" }, cookiesSent: ["sid"] },
    ]), storage: { cookies: x.cookies || [{ name: "sid", domain: "shop.example", secure: true, httpOnly: true, sameSite: "lax", hostOnly: true }] } } }],
    findings: x.findings || [
      { id: "posture:aaa", analyzer: "posture@1", rule: "posture.csp.missing", category: "csp", severity: "high", confidence: "confirmed", title: "No CSP <script>alert(1)</script>", evidence: [{ t: "req", pass: "guest-primary", id: "1" }], tags: [] },
      { id: "secrets:bbb", analyzer: "secrets", rule: "secret.jwt", category: "secrets", severity: "medium", confidence: "unverified", title: "JWT", evidence: [{ t: "req", pass: "guest-primary", id: "2" }, { t: "req", pass: "guest-primary", id: "1" }], tags: [] },
      { id: "coverage:ccc", analyzer: "coverage@1", rule: "coverage.x", category: "coverage", severity: "medium", confidence: "unknown", title: "NOT DETERMINED thing", evidence: [], tags: [] },
    ],
    facts: x.facts || { posture: { grade: { grade: "B", score: 70 }, risk: { rating: "medium", points: 30 }, pageClass: { payment: x.payment ? ["card input"] : [], account: [] }, notTested: ["forced browsing"], baseline: { headers: x.baselineHeaders || { "content-security-policy": null, "x-frame-options": "DENY" }, scripts: x.scripts || [{ url: "https://cdn.x.example/a.js", sri384: "sha384-AAA" }] } }, paywall: { claims: [{ id: "C1", title: "Paywall present", status: "INFERRED", value: "likely" }] } },
  };
}

test("evidence index numbers every cited ref once and marks NOT DETERMINED", () => {
  const ev = buildEvidenceIndex(bundle());
  assert.strictEqual(ev.index.length, 2);
  assert.strictEqual(ev.cite("posture:aaa"), "[E1]");
  assert.strictEqual(ev.cite("secrets:bbb"), "[E2,E1]");
  assert.strictEqual(ev.cite("coverage:ccc"), "[no evidence: NOT DETERMINED]");
  assert.match(ev.index[0].what, /GET https:\/\/shop\.example\/checkout +-> HTTP 200/);
});

test("HTML: everything escaped, CSP allows only the hashed inline style and script", () => {
  const model = { title: "T <b>", header: ["h <i>"], sections: [{ n: 1, title: "1. A & B", lines: ["<img src=x onerror=alert(1)>"] }], footer: ["f"] };
  const html = renderHtml(model, bundle());
  assert.ok(!/<script>alert|<img src=x|<b>|<i>/.test(html), "no unescaped markup from data");
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1].replace(/&#39;/g, "'");
  const h = (s) => "'sha256-" + crypto.createHash("sha256").update(s, "utf-8").digest("base64") + "'";
  assert.ok(csp.includes("default-src 'none'") && csp.includes("style-src " + h(STYLE)) && csp.includes("script-src " + h(SCRIPT)));
  assert.strictEqual((html.match(/<script>/g) || []).length, 1, "exactly one inline script (the hashed filter)");
  assert.ok(html.includes("<script>" + SCRIPT + "</script>") && html.includes("<style>" + STYLE + "</style>"));
});

test("SARIF 2.1.0 and HAR 1.2 shapes; values stay redacted", () => {
  const s = renderSarif(bundle(), "9.9.9");
  assert.strictEqual(s.version, "2.1.0");
  const run = s.runs[0];
  assert.strictEqual(run.results.length, 3);
  assert.deepStrictEqual(run.results.map((r) => r.level), ["error", "warning", "none"]);
  for (const r of run.results) assert.strictEqual(run.tool.driver.rules[r.ruleIndex].id, r.ruleId);
  assert.deepStrictEqual(run.results[1].properties.evidence, ["E2", "E1"]);
  const har = renderHar(bundle().passes[0], bundle());
  assert.strictEqual(har.log.version, "1.2");
  assert.strictEqual(har.log.entries.length, 2);
  const e = har.log.entries[1];
  assert.ok(/REDACTED/.test(e.request.url) && e.request.cookies[0].value === "[REDACTED]" && /REDACTED/.test(e.request.headers.find((x) => x.name === "authorization").value));
  const md = renderMarkdown(bundle());
  assert.match(md, /\| C1 Paywall present \| INFERRED \| likely \|/);
  assert.match(md, /\[E2,E1\]/);
  assert.ok(!md.includes("<script>"), "markdown escapes angle brackets");
});

test("diff: findings new / resolved, scripts, headers, cookies; PCI 11.6.1 tags on payment pages", () => {
  const base = bundle({ id: "2026-01-01T00-00-00_shop.example_aaaaaa" });
  const cur = bundle({ id: "2026-01-02T00-00-00_shop.example_bbbbbb", payment: true, findings: [base.findings[0], { id: "posture:new", rule: "x", category: "csp", severity: "low", confidence: "confirmed", title: "New thing", evidence: [] }],
    baselineHeaders: { "content-security-policy": "default-src 'self'", "x-frame-options": "DENY" }, scripts: [{ url: "https://cdn.x.example/a.js", sri384: "sha384-BBB" }, { url: "https://skim.example/s.js", sri384: "sha384-CCC" }],
    cookies: [{ name: "sid", domain: "shop.example", secure: true, httpOnly: false, sameSite: "lax", hostOnly: true }],
    requests: bundle().passes[0].evidence.requests.concat([{ requestId: "3", url: "https://api.shop.example/v1/orders/456/refund", method: "POST", resourceType: "fetch" }]) });
  const d = diffBundles(base, cur);
  assert.deepStrictEqual(d.findings.new.map((f) => f.id), ["posture:new"]);
  assert.deepStrictEqual(d.findings.resolved.map((f) => f.id).sort(), ["coverage:ccc", "secrets:bbb"]);
  assert.strictEqual(d.findings.persisting, 1);
  assert.deepStrictEqual(d.scripts.added, ["skim.example/s.js"]);
  assert.strictEqual(d.scripts.changed[0].script, "cdn.x.example/a.js");
  assert.deepStrictEqual(d.headers.map((h) => h.header), ["content-security-policy"]);
  assert.deepStrictEqual(d.cookies.changed[0].attributes, ["httpOnly: true -> false"]);
  assert.deepStrictEqual(d.endpoints.added, ["POST api.shop.example/v1/orders/{int}/refund"]);
  assert.ok(d.pci1161.some((x) => /NEW script skim\.example/.test(x)) && d.pci1161.some((x) => /header changed content-security-policy/.test(x)));
  assert.ok(diffLines(d).some((l) => /PCI DSS 11\.6\.1/.test(l)));
});

test("history: pinned baseline wins; retention keeps 10 per target, pinned and protected scans; GC removes orphan blobs", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rs-hist-"));
  const mk = (i, host) => { const id = "2026-01-" + String(i).padStart(2, "0") + "T00-00-00_" + host + "_" + crypto.randomBytes(3).toString("hex"); const dir = path.join(root, "scans", id); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, "bundle.json"), JSON.stringify(bundle({ id, requests: [{ requestId: "1", url: "https://" + host + "/", isDocument: true, bodySha256: "a".repeat(63) + (i % 10) }] }))); return id; };
  const ids = []; for (let i = 1; i <= 13; i++) ids.push(mk(i, "shop.example"));
  const other = mk(14, "other.example");
  assert.strictEqual(history.hostOf(ids[0]), "shop.example");
  assert.strictEqual(history.findBaseline(root, "shop.example", ids[12]).id, ids[11], "previous scan");
  history.setBaseline(root, "shop.example", ids[0]);
  assert.strictEqual(history.findBaseline(root, "shop.example", ids[12]).id, ids[0], "pinned baseline");
  fs.mkdirSync(path.join(root, "store", "blobs", "aa"), { recursive: true });
  fs.writeFileSync(path.join(root, "store", "blobs", "aa", "b".repeat(64) + ".gz"), "orphan");
  fs.writeFileSync(path.join(root, "store", "blobs", "aa", "a".repeat(63) + "9.gz"), "kept");
  const r = history.applyRetention(root, { protect: [ids[12]] });
  const left = history.scanIds(root);
  assert.ok(left.includes(ids[0]), "pinned kept");
  assert.ok(left.includes(other), "other target untouched");
  assert.strictEqual(left.filter((d) => history.hostOf(d) === "shop.example").length, 10);
  assert.deepStrictEqual(r.deleted.sort(), [ids[1], ids[2], ids[3]].sort());
  assert.ok(!fs.existsSync(path.join(root, "store", "blobs", "aa", "b".repeat(64) + ".gz")), "orphan blob collected");
  assert.ok(fs.existsSync(path.join(root, "store", "blobs", "aa", "a".repeat(63) + "9.gz")), "referenced blob kept");
  const r2 = history.applyRetention(root, { maxBytes: 1, protect: [ids[12]] });
  assert.ok(r2.deleted.length >= 1 && history.scanIds(root).includes(ids[0]) && history.scanIds(root).includes(ids[12]), "size cap never deletes pinned / protected scans");
});
