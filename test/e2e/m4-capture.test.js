"use strict";

// M4 end-to-end: the capture engine sees cross-site iframes, workers, service
// workers, popups, WebSockets, EventSource, big POST bodies, eval'd code,
// console output, storage writes, cookies, dialogs, SPA navigation, the
// paywall mutation timeline and unload beacons - and no fixture secret ever
// reaches disk.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { createFixtureServer } = require("../fixtures/server");
const { makeCert } = require("../fixtures/certs");
const { runScan, e2eAvailable } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

function section(report, n) {
  const lines = report.split("\n");
  const start = lines.findIndex((l) => l.startsWith(n + ". "));
  const end = lines.findIndex((l, i) => i > start && /^\d+\. [A-Z]/.test(l));
  return lines.slice(start, end === -1 ? undefined : end).join("\n");
}
function allFiles(dir) { const out = []; if (!fs.existsSync(dir)) return out; for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const p = path.join(dir, e.name); if (e.isDirectory()) out.push(...allFiles(p)); else out.push(p); } return out; }

test("capture engine completeness (multi fixture over HTTPS)", { skip, timeout: 300000 }, async (t) => {
  const tls = makeCert();
  if (!tls) { t.skip("openssl unavailable"); return; }
  const site = require("../fixtures/sites/multi");
  const server = createFixtureServer({ sites: [site], tls });
  await server.start();
  try {
    const res = await runScan({ url: server.url("app.rsfix.test", "/", "https"), certSha256: tls.sha256, env: { RS_CAPS_JSON: JSON.stringify({ scriptInventory: "source" }) } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-2500) + res.stderr.slice(-1500));
    const r = res.report, ev = res.bundle.passes[0].evidence;
    t.diagnostic("targets: " + JSON.stringify(ev.targetsByType));

    // child targets
    assert.ok((ev.targetsByType.iframe || 0) >= 1, "cross-site iframe attached");
    assert.ok((ev.targetsByType.worker || 0) >= 1, "dedicated worker attached");
    const urls = ev.requests.map((q) => q.url);
    assert.ok(urls.some((u) => /pay\.rspay\.test.*\/api\/intent/.test(u)), "OOPIF network captured (CDP or backstop)");
    // A fetch fired right next to a cross-site iframe can be missed by CDP
    // (Chromium 120 race); it must still be in the evidence via the backstop.
    assert.ok(urls.some((u) => /\/api\/early/.test(u)), "request racing the OOPIF creation is in the evidence");
    assert.ok(urls.some((u) => /worker-data\.json/.test(u)), "worker network captured");
    assert.ok(urls.some((u) => /sw-only\.json/.test(u)) || (ev.backstop && ev.backstop.missingSample.some((m) => /sw-only/.test(m.url))), "service-worker fetch seen (CDP or backstop)");
    assert.ok(ev.requests.some((q) => /^popup1/.test(q.sid || "") && /\/popup$/.test(q.url)), "adopted popup's traffic captured in its own session");
    assert.match(section(r, 6), /Popup windows opened by the page \(adopted/);

    // secrets found in places v1 could not see
    const sec = section(r, 16);
    assert.ok(/frame https:\/\/pay\.rspay\.test[^\n]*inline <script>/.test(sec), "secret in the cross-site iframe's inline script found");
    assert.ok(/WebSocket received frame/.test(sec), "secret in WebSocket frame found");
    assert.ok(/console message/.test(sec), "secret in console output found");
    assert.ok(/script #\d+ \(no url: eval\/inline\)|script #\d+ \(eval/.test(sec), "secret in eval'd code found");

    // channels, post data, storage, cookies, dialogs, SPA, lifecycle
    assert.match(section(r, 7), /\[websocket\] wss:\/\/app\.rsfix\.test[^\n]*sent=\d+ received=[1-9][^\n]*keys=\[[^\]]*type,premium,token\]/);
    assert.match(section(r, 7), /\[eventsource\][^\n]*received=3[^\n]*keys=\[meter\]/);
    // Electron >= 43: the stream itself is read chunk by chunk (Network.streamResourceContent)
    // and analyzed as a body, even though the connection never finishes.
    const sse = ev.requests.find((q) => /\/events/.test(q.url) && /event-stream/.test(q.mimeType || ""));
    assert.ok(sse && sse.bodyCaptured && /stream/.test(String(sse.bodyStatus)), "SSE body captured by streaming: " + JSON.stringify(sse && { captured: sse.bodyCaptured, status: sse.bodyStatus }));
    assert.match(section(r, 9), /\/api\/big[^\n]*body-keys=\[plan, blob\]/);
    const s15 = section(r, 15);
    assert.match(s15, /srv_meter\s+app\.rsfix\.test\s+yes\s+yes\s+Lax/i);
    assert.match(s15, /Cookies blocked by the browser[\s\S]*bad:/);
    assert.match(s15, /Storage writes during the pass:[^\n]*local:meter_count/);
    assert.match(s15, /IndexedDB databases: meterdb/);
    assert.match(s15, /Cache Storage: v1/);
    assert.match(section(r, 6), /JavaScript dialogs opened by the page \(dismissed, never accepted\): 1/);
    assert.match(section(r, 6), /In-page \(SPA\) navigations[\s\S]*\/subscribe\?step=1/);
    assert.match(section(r, 3), /Sub-frames scanned[\s\S]*\[OOPIF\][\s\S]*cardnumber:text\/cc-number/);

    // mutation timeline, screenshots, diagnostics, UA, backstops
    const s18 = section(r, 18);
    assert.match(s18, /first wall\/overlay insertion at \+\d+ ms: <div> token 'paywall'/);
    assert.match(s18, /scroll lock \(overflow:hidden on body\)/);
    assert.match(s18, /Screenshots \(320 px wide JPEG/);
    assert.match(s18, /Browser-reported issues \(Audits\)/);
    assert.match(section(r, 2), /Request coverage \(guest-primary\): CDP saw \d+ of \d+ requests/);
    // The Chromium net log is off by default since v3 (it held full URLs and a
    // crash could leave it on disk); coverage comes from CDP vs webRequest.
    assert.doesNotMatch(section(r, 2), /Chromium net log/);
    assert.ok(server.log.every((e) => !/Electron\//.test(e.headers["user-agent"] || "")), "user agent carries no Electron token");
    assert.strictEqual(server.requestsTo("app.rsfix.test", "/beacon").length, 1, "unload beacon captured (sent during the unload hop)");
    assert.ok(ev.requests.some((q) => /\/beacon/.test(q.url)), "beacon request in the evidence");

    // nothing secret on disk; raw net log deleted
    const stateDir = path.join(res.userData, "reverse-scanner");
    const files = allFiles(stateDir);
    assert.ok(!files.some((f) => /netlog\.raw\.json/.test(f)), "no raw net log is ever written");
    for (const f of files) {
      const b = fs.readFileSync(f);
      const text = (/\.gz$/.test(f) ? zlib.gunzipSync(b) : b).toString("utf-8");
      for (const [name, value] of Object.entries(site.SECRETS)) assert.ok(!text.includes(value), name + " leaked into " + path.relative(stateDir, f));
    }
    assert.strictEqual(res.guardHits, 0, "no leak-guard hits");
  } finally {
    await server.stop();
  }
});
