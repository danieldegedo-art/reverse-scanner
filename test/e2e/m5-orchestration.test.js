"use strict";

// M5 end-to-end: state matrix (free + subscriber sessions + guest), multiple
// loads per state with meter observation, profile/config in the bundle,
// cancellation with a partial report, and the UI's profile list.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer, html, json, send } = require("../fixtures/server");
const { runScan, runApp, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

// Metered article: a per-browser counter cookie set by the server; the wall
// appears from the 2nd view on; "plan" cookie decides access.
const meterSite = {
  hosts: ["meter.rsfix.test"],
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const cookies = Object.fromEntries(String(req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((c) => c.split("=")));
    if (p === "/story") {
      const views = (parseInt(cookies.views || "0", 10) || 0) + 1;
      const plan = cookies.plan || "none";
      const walled = plan !== "pro" && views >= 2;
      return html(res, `<!doctype html><html><body><h1>Story</h1>${plan !== "none" ? '<a href="/logout">Log out</a>' : '<a href="/login">Log in</a>'}
<article>${Array.from({ length: walled ? 2 : 12 }, (_, i) => "<p>Paragraph " + i + " with several words of fixture article text.</p>").join("")}</article>
${walled ? '<div class="paywall-overlay" style="position:fixed;inset:0;z-index:5000">Subscribe</div>' : ""}
<script>localStorage.setItem("meter_views", "${views}");</script></body></html>`, { "set-cookie": "views=" + views + "; Path=/" });
    }
    return send(res, 404, "text/plain", "nf");
  },
};

const state = (plan) => ({ version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: "plan", value: plan, domain: "meter.rsfix.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: false, sameSite: "lax" }], origins: [] });

test("state matrix x loads: free + subscriber + guest, 2 loads each, meter observed", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [meterSite] });
  await server.start();
  const dir = tmpDir("rs-seeds-");
  fs.writeFileSync(path.join(dir, "free.json"), JSON.stringify(state("free")));
  fs.writeFileSync(path.join(dir, "pro.json"), JSON.stringify(state("pro")));
  try {
    const res = await runScan({ url: server.url("meter.rsfix.test", "/story"), seedStatePath: path.join(dir, "free.json") + "," + path.join(dir, "pro.json"),
      env: { RS_SEED_NAME: "Free,Pro", RS_SEED_LABEL: "free,subscriber", RS_SMOKE_LOADS: "2" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-2000) + res.stderr.slice(-1000));
    const b = res.bundle;
    assert.deepStrictEqual(b.passes.map((p) => p.label), ["session-1-free", "session-2-pro", "guest"]);
    assert.strictEqual(b.scan.config.loads, 2);
    assert.strictEqual(b.scan.profile, "standard");
    for (const p of b.passes) assert.strictEqual(p.evidence.loads.length, 2, p.label + " has 2 loads");
    const words = (label, n) => b.passes.find((p) => p.label === label).evidence.loads[n - 1].words;
    assert.ok(words("guest", 2) < words("guest", 1), "guest: wall from the 2nd view (meter)");
    assert.ok(words("session-2-pro", 2) >= words("session-2-pro", 1), "subscriber: no wall");
    const snaps = b.passes.find((p) => p.label === "guest").evidence.storage.snapshots;
    const meter = snaps.map((s) => (s.items || []).find((x) => x.key === "meter_views")).map((x) => x && x.num);
    assert.deepStrictEqual(meter, [1, 2], "meter counter visible across loads, value-free otherwise");
    assert.ok(snaps.every((s) => (s.items || []).every((x) => !("value" in x))), "snapshots never store raw values");
    assert.match(res.report, /States x loads/);
    assert.match(res.report, /SESSION-2-PRO pass \(additional session\)/);
  } finally { await server.stop(); }
});

test("cancellation produces a partial report with a banner", { skip, timeout: 240000 }, async () => {
  const server = createFixtureServer({ sites: [meterSite] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("meter.rsfix.test", "/story"), env: { RS_SMOKE_LOADS: "5", RS_SMOKE_CANCEL_AFTER_MS: "3500" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-2000));
    assert.ok(res.bundle.scan.cancelled, "bundle records the cancellation");
    assert.match(res.report, /SCAN CANCELLED - PARTIAL RESULTS/);
    const loads = res.bundle.passes[0].evidence.loads.length;
    assert.ok(loads >= 1 && loads < 5, "stopped early (" + loads + " loads)");
    assert.ok(res.bundle.findings.some((f) => /^coverage\.step\.load/.test(f.rule) && f.confidence === "unknown"), "skipped loads are NOT DETERMINED findings");
  } finally { await server.stop(); }
});

test("UI: one paste box, no settings, sandboxed", { skip, timeout: 90000 }, async () => {
  const res = await runApp({ env: { RS_UI_PROBE: "1" } });
  const m = /\[uiprobe\] (.+)/.exec(res.stdout);
  assert.ok(m, res.stdout.slice(-1500));
  const p = JSON.parse(m[1]);
  assert.ok(p.pasteBox && p.bridge && !p.node);
  assert.strictEqual(p.settingsControls, 0, "no modes, profiles, toggles or options on screen");
  assert.ok(p.historyShown);
  assert.match(p.urlAfterNavigationAttempt, /^app:\/\/ui\//);
});
