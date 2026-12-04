"use strict";

// M6 end-to-end: paywall analysis on fixture articles.
//  - client-side gated article: vendor CONFIRMED (2 signal classes), full text
//    delivered to the guest and hidden by CSS -> C4 client-side gated / C5
//    leak CONFIRMED against the subscriber reference, structured data
//    consistent, meters observed across loads, caching risk on the premium
//    response; and NO article text anywhere on disk.
//  - server-side enforced article with the opt-in leak channels (no-JS,
//    crawler user agent, advertised AMP alternate): crawler cloaking and the
//    alternate leak are CONFIRMED; the extra loads are listed as tool-made.
//  - leak channels without the per-domain attestation are refused.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/paywall");
const { runScan, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;
const HOST_RULES = "MAP *.test 127.0.0.1, MAP cdn.tinypass.com 127.0.0.1";

function grepTree(dir, needle) {
  const hits = [];
  const walk = (d) => {
    let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of ents) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else { try { const b = fs.readFileSync(p); if (b.includes(needle)) hits.push(p); else { try { if (require("zlib").gunzipSync(b).includes(needle)) hits.push(p + " (gzip)"); } catch (x) {} } } catch (x) {} }
    }
  };
  walk(dir);
  return hits;
}
const claim = (b, id) => b.facts.paywall.claims.find((c) => c.id === id);

test("client-side gated article: leak CONFIRMED vs subscriber, vendor, meters, no text on disk", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-pw-");
  fs.writeFileSync(path.join(dir, "sub.json"), JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("news.rspw.test", "/client-gated"), seedStatePath: path.join(dir, "sub.json"), timeoutMs: 280000,
      env: { RS_HOST_RULES: HOST_RULES, RS_SMOKE_LOADS: "2", RS_SEED_NAME: "Subscriber", RS_SMOKE_LEAK_CHANNELS: "noJs" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const b = res.bundle, pw = b.facts.paywall;
    assert.ok(pw, "facts.paywall present");
    // Leak channels requested without attestation: refused, no extra loads.
    assert.strictEqual(b.scan.config.leakChannels.authorized, false);
    assert.ok(!b.passes.some((p) => /^leak-/.test(p.label)), "no leak-channel pass without authorization");
    assert.match(res.report, /Leak channels \(opt-in[^)]*\): REFUSED/);

    const piano = pw.vendors.find((v) => v.id === "piano");
    assert.ok(piano && piano.status === "CONFIRMED", "Piano CONFIRMED: " + JSON.stringify(piano && piano.classes));
    assert.ok(piano.classCount >= 2);
    assert.ok(pw.reference && pw.reference.usable && pw.reference.label === "session", JSON.stringify(pw.reference));
    assert.strictEqual(claim(b, "C1").status, "CONFIRMED", JSON.stringify(claim(b, "C1")));
    assert.strictEqual(claim(b, "C2").status, "CONFIRMED");
    assert.strictEqual(claim(b, "C4").value, "client-side gated", JSON.stringify(claim(b, "C4")) + JSON.stringify(pw.enforcement.channels));
    assert.strictEqual(claim(b, "C4").status, "CONFIRMED");
    assert.strictEqual(claim(b, "C5").status, "CONFIRMED");
    assert.match(claim(b, "C5").value, /reaches a guest via .*raw server HTML/);
    assert.strictEqual(claim(b, "C6").status, "CONFIRMED", JSON.stringify(claim(b, "C6")));
    assert.match(claim(b, "C7").value || "", /shared cache/, JSON.stringify(claim(b, "C7")));
    assert.strictEqual(claim(b, "C8").status, "UNKNOWN");
    // Hydration blob with access keys and prose; entitlement flags readable.
    assert.ok(pw.hydration.some((h) => h.name === "__NEXT_DATA__" && h.proseWords > 100 && h.keys.some((k) => /isSubscriber/.test(k.path))), JSON.stringify(pw.hydration));
    assert.ok(pw.entitlements.some((e) => /isSubscriber/.test(e.path)));
    // Meters across 2 loads: server API counter and the localStorage counter.
    const kinds = pw.mechanic.counters.map((c) => c.kind + ":" + c.key);
    assert.ok(kinds.some((k) => /server-side meter/.test(k) && /viewsLeft|count/.test(k)), kinds.join(" | "));
    assert.ok(kinds.some((k) => /client-side counter/.test(k) && /meter_count/.test(k)), kinds.join(" | "));
    assert.ok(b.findings.some((f) => f.rule === "paywall.meter.client-side"));
    // Meter rule (v3 M8): counters with a consistent step and a location.
    const mr = b.facts.meter;
    assert.ok(mr && mr.counters.some((c) => c.location === "client" && c.consistent && c.step === 1), JSON.stringify(mr));
    assert.ok(mr.counters.some((c) => c.kind === "api" && c.location === "server"), JSON.stringify(mr && mr.counters));
    assert.match(res.report, /Meter rule \(inferred from the counters and the wall/);
    // Per-block visibility: hidden text with a reason, wall timing recorded.
    const gl = pw.accounting.find((a) => a.label === "guest").loads[0];
    assert.ok(gl.hiddenWords > 100 && gl.visibleWords < gl.domWords, JSON.stringify(gl));
    assert.ok(Object.keys(gl.reasons).some((k) => /display:none/.test(k)), JSON.stringify(gl.reasons));
    const gw = pw.walls.find((w) => w.label === "guest").loads[0];
    assert.ok(gw.shown && gw.firstWallMs != null, JSON.stringify(gw));
    // Report.
    assert.match(res.report, /PAYWALL VERDICT/);
    assert.match(res.report, /C4 Enforcement location\s+\[CONFIRMED\] client-side gated/);
    assert.match(res.report, /Piano \(Composer/);
    // No article text anywhere on disk (scan dir, user data).
    assert.deepStrictEqual(grepTree(res.scanDir, site.SENTINEL), [], "article text written into the scan directory");
    assert.deepStrictEqual(grepTree(res.userData, site.SENTINEL), [], "article text written into user data");
    assert.ok(!res.report.includes(site.SENTINEL));
  } finally { await server.stop(); }
});

test("server-side enforced article + opt-in leak channels: cloaking and AMP leak CONFIRMED", { skip, timeout: 360000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-pw-");
  fs.writeFileSync(path.join(dir, "sub.json"), JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("news.rspw.test", "/server-gated"), seedStatePath: path.join(dir, "sub.json"), timeoutMs: 340000,
      env: { RS_HOST_RULES: HOST_RULES, RS_SEED_NAME: "Subscriber", RS_SMOKE_LEAK_CHANNELS: "noJs,crawlerUa,alternates", RS_SMOKE_LEAK_ACK: "1" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const b = res.bundle, pw = b.facts.paywall;
    assert.deepStrictEqual(b.passes.map((p) => p.label), ["session", "guest", "leak-nojs", "leak-crawler-ua", "leak-alt-1-amp"]);
    assert.strictEqual(b.scan.config.leakChannels.authorized, true);
    assert.strictEqual(claim(b, "C4").value, "server-side enforced", JSON.stringify(claim(b, "C4")) + JSON.stringify(pw.enforcement));
    assert.strictEqual(claim(b, "C8").status, "CONFIRMED", JSON.stringify(claim(b, "C8")) + JSON.stringify(pw.leakChannels));
    const amp = pw.leakChannels.find((l) => l.channel === "alternate:amp");
    assert.ok(amp && amp.ratio >= 0.8, JSON.stringify(amp));
    const nojs = pw.leakChannels.find((l) => l.channel === "no-js");
    assert.ok(nojs && nojs.ratio < 0.5, JSON.stringify(nojs));
    assert.strictEqual(claim(b, "C5").status, "CONFIRMED");
    assert.match(claim(b, "C5").value, /leak channel alternate:amp/);
    assert.ok(b.activeRequests.filter((a) => /leak channel/.test(a.purpose)).length === 3, JSON.stringify(b.activeRequests));
    assert.match(res.report, /Requests made by the scanner itself \(not by the page\): 3/);
    // The crawler-UA load really declared the crawler user agent; nothing else did.
    const uas = server.log.filter((e) => e.path === "/server-gated").map((e) => /Googlebot/.test(e.headers["user-agent"] || ""));
    assert.strictEqual(uas.filter(Boolean).length, 1, "exactly one crawler-UA request");
    assert.deepStrictEqual(grepTree(res.scanDir, site.SENTINEL), []);
  } finally { await server.stop(); }
});
