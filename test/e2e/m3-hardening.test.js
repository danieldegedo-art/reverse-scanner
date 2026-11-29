"use strict";

// M3 end-to-end: authorization preflight, isolated-world DOM scan against a
// hostile page, permissions denied and downloads cancelled (recorded),
// live-partition sessions, and the hardened app:// UI.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { makeCert } = require("../fixtures/certs");
const { runScan, runApp, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

function section(report, n) {
  const lines = report.split("\n");
  const start = lines.findIndex((l) => l.startsWith(n + ". "));
  const end = lines.findIndex((l, i) => i > start && /^\d+\. [A-Z]/.test(l));
  return lines.slice(start, end === -1 ? undefined : end).join("\n");
}

test("scan is refused without an authorization acknowledgement", { skip, timeout: 120000 }, async () => {
  const server = createFixtureServer({ sites: [require("../fixtures/sites/basic")] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("news.rsfix.test", "/article"), env: { RS_SMOKE_NO_ACK: "1" } });
    assert.strictEqual(res.code, 3, "exit code 3 = authorization required\n" + res.stderr.slice(-800));
    assert.match(res.stdout + res.stderr, /authorization-required/); // xvfb-run may merge stderr into stdout
    assert.strictEqual(server.requestsTo("news.rsfix.test").length, 0, "the target was never contacted");
  } finally { await server.stop(); }
});

test("hostile page cannot falsify the DOM scan; permissions and downloads are denied and recorded", { skip, timeout: 180000 }, async () => {
  const server = createFixtureServer({ sites: [require("../fixtures/sites/tamper")] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("tamper.rsfix.test", "/") });
    assert.strictEqual(res.code, 0, res.stderr.slice(-1500));
    const r = res.report;
    assert.match(section(r, 4), /paywall\s+\d/, "paywall tokens still counted despite sabotaged querySelectorAll");
    assert.match(section(r, 4), /Overlay\/blocking elements \(fixed, high z-index, >40% viewport\): 1/);
    assert.match(section(r, 5), /Logged-in verdict \(INFERRED from UI controls\): logged-in - logout control present/);
    assert.match(section(r, 6), /Browser permissions requested by the page \(all denied\)/);
    assert.match(section(r, 6), /notifications \(request\)/); // Electron has no geolocation provider, so only notifications reach the handler
    assert.match(section(r, 6), /Downloads started by the page \(cancelled, nothing saved\): 1/);
    const down = path.join(res.userData, "Downloads");
    assert.ok(!fs.existsSync(path.join(down, "report.zip")), "nothing was saved");
    for (const p of ["/logout", "/account"]) assert.strictEqual(server.requestsTo("tamper.rsfix.test", p).length, 0, p + " never requested");
  } finally { await server.stop(); }
});

test("live session partition: scans run inside the named session's partition", { skip, timeout: 240000 }, async (t) => {
  const tls = makeCert();
  if (!tls) { t.skip("openssl unavailable"); return; }
  const site = require("../fixtures/sites/cookies");
  const server = createFixtureServer({ sites: [site], tls });
  await server.start();
  const seed = path.join(tmpDir("rs-seed-"), "state.json");
  fs.writeFileSync(seed, JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("news.rsfix.test", "/account", "https"), certSha256: tls.sha256, seedStatePath: seed, env: { RS_SEED_MODE: "partition", RS_SEED_NAME: "Sub One" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-2000) + res.stderr.slice(-1500));
    assert.match(res.report, /Authenticated session:\s+YES \(session "Sub One" \[subscriber\], live session partition, 4 cookie\(s\) present\)/);
    const top = server.log.filter((e) => e.proto === "https" && e.host === "news.rsfix.test" && e.path === "/account").map((e) => e.headers.cookie || "");
    assert.ok(top.some((c) => /__Host-sid=hostsid1/.test(c) && /cross=c1/.test(c)), JSON.stringify(top));
    assert.strictEqual(res.bundle.scan.sessionInfo.mode, "partition");
    assert.strictEqual(res.bundle.scan.authorization.host, "news.rsfix.test");
    assert.match(res.bundle.scan.fingerprints.salt, /per-install/);
    // the session export on disk is never plaintext JSON outside test mode; in
    // test mode it is clearly marked
    const encs = fs.readdirSync(path.join(res.userData, "reverse-scanner", "sessions")).filter((f) => f.endsWith(".enc"));
    assert.ok(encs.length === 1 && fs.readFileSync(path.join(res.userData, "reverse-scanner", "sessions", encs[0]), "utf-8").startsWith("RSPLAIN1:"));
  } finally { await server.stop(); }
});

test("UI loads from app:// in a sandboxed renderer and cannot navigate away", { skip, timeout: 90000 }, async () => {
  const res = await runApp({ env: { RS_UI_PROBE: "1" } });
  const m = /\[uiprobe\] (.+)/.exec(res.stdout);
  assert.ok(m, "probe ran\n" + res.stdout.slice(-1500) + res.stderr.slice(-1500));
  const p = JSON.parse(m[1]);
  assert.strictEqual(p.url, "app://ui/index.html");
  assert.strictEqual(p.bridge, true, "preload bridge present");
  assert.strictEqual(p.node, false, "no Node.js in the renderer");
  assert.strictEqual(p.sessionsListed, 1, "the 'No session' row is listed");
  assert.strictEqual(p.startDisabled, true, "Start stays disabled until URL + authorization");
  assert.strictEqual(p.urlAfterNavigationAttempt, "app://ui/index.html", "main window navigation blocked");
});
