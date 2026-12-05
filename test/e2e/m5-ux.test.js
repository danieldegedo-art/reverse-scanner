"use strict";

// The whole flow through the real UI with no other input (zero configuration):
//   paste the login URL -> Enter -> log in inside the window (a test-only
//   driver stands in for the person) -> Enter -> paste the paywall URL ->
//   Enter -> confirm the one-time authorization (Enter) -> finished report.
// No settings exist on screen; the saved login is named after the site and
// was confirmed as logged in; no planted value reaches the scan directory.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/bench-gate-serverwall");
const { runApp, e2eAvailable, tmpDir } = require("./harness");
const { sweep } = require("../lib/canary");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

test("UX: paste login URL, log in, Enter, paste paywall URL, Enter -> finished report", { skip, timeout: 420000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-ux-");
  const driver = path.join(dir, "login-driver.js");
  // Test-only: types into the login form the way a person would.
  fs.writeFileSync(driver, "(() => { const f = document.querySelector('form'); if (!f) return 'no form'; f.querySelector('[name=email]').value = 'reader.pro@example.test'; f.querySelector('[type=password]').value = 'correct horse battery'; setTimeout(() => f.submit(), 300); return 'ok'; })()");
  const userData = tmpDir("rs-ux-ud-");
  const downloads = tmpDir("rs-ux-dl-");
  try {
    const res = await runApp({ userData, timeoutMs: 400000, env: {
      RS_UX_PROBE: "1", RS_HOST_RULES: "MAP *.test 127.0.0.1",
      RS_UX_LOGIN_URL: server.url("paper.gserver.test", "/login"), RS_UX_PAYWALL_URL: server.url("paper.gserver.test", "/a/1"),
      RS_TEST_LOGIN_DRIVER_JS: driver, RS_DOWNLOADS_DIR: downloads, RS_CAPS_JSON: JSON.stringify({ minDwellMs: 1000, settleMaxMs: 8000, settleIdleMs: 600 }),
    } });
    const m = /\[uxprobe\] (.+)/.exec(res.stdout);
    assert.ok(m, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const p = JSON.parse(m[1]);
    assert.ok(!p.error, p.error);
    assert.strictEqual(p.inputs, 6, "paste, Enter, Enter, paste, Enter, Enter (authorization) - nothing else");
    assert.ok(p.loginHint && p.loginWindow && p.loggedInPage, JSON.stringify(p));
    assert.ok(p.saved, "saved: " + p.savedText);
    assert.strictEqual(p.savedText, "Saved: you're logged in on gserver.test.");
    assert.ok(p.loginWindowClosed);
    assert.deepStrictEqual(p.sessions, [{ name: "gserver.test", site: "gserver.test", check: "logged-in" }]);
    assert.ok(p.scanHint && /with your saved login "gserver.test"/.test(p.scanHintText), p.scanHintText);
    assert.ok(p.asked && /Before mapping gserver\.test: are you allowed to test this site\?/.test(p.askText), p.askText);
    assert.ok(p.answered, "finished report on screen: " + JSON.stringify(p.stages) + " " + p.status);
    assert.strictEqual(p.answer.length, 8, JSON.stringify(p.answer));
    assert.match(p.answer[0].a, /site's server/, JSON.stringify(p.answer[0]));
    assert.match(p.answer[1].a, /^.*No\. A guest receives/, JSON.stringify(p.answer[1]));
    assert.match(p.answer[2].a, /"gserver\.test": the full text/, JSON.stringify(p.answer[2]));
    assert.ok(p.next.startsWith("Next: "), p.next);
    assert.ok(p.stages.every((s) => /^s-(done|skipped)/.test(s)), JSON.stringify(p.stages));
    assert.strictEqual(p.settingsControls, 0);
    assert.ok(p.reportHtml, "report.html written");
    // The all-in-one results file: written per scan, saved to Downloads in one click.
    assert.ok(p.resultsHtml, "results.html written");
    assert.ok(p.downloaded, p.downloadStatus);
    assert.strictEqual(p.downloads.length, 1, JSON.stringify(p.downloads));
    assert.match(p.downloads[0], /^gserver\.test-paywall-map-\d{4}-\d{2}-\d{2}\.html$/);
    const saved = fs.readFileSync(path.join(downloads, p.downloads[0]), "utf-8");
    assert.match(saved, /<h1>Paywall map: gserver\.test<\/h1>/);
    assert.match(saved, /id="rs-data"/);
    assert.ok(p.flowLines > 0, "the paywall flow is listed under the answer");
    assert.ok(p.coverageLines.some((l) => /^The site's code: read \d+ of \d+/.test(l)), JSON.stringify(p.coverageLines));
    assert.ok(p.walkThrough, "the walk-through is offered");
    const hits = sweep({ canaries: site.CANARIES, dirs: [p.scanDir], texts: { stdout: res.stdout } });
    assert.deepStrictEqual(hits.slice(0, 5).map((h) => h.canary + " in " + h.where), []);
  } finally { await server.stop(); }
});
