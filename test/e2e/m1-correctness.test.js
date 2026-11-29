"use strict";

// End-to-end checks for the M1 correctness and redaction fixes, against real
// Electron and the local fixture server.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { makeCert } = require("../fixtures/certs");
const { runScan, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

function section(report, n) {
  const lines = report.split("\n");
  const start = lines.findIndex((l) => l.startsWith(n + ". "));
  const end = lines.findIndex((l, i) => i > start && /^\d+\. [A-Z]/.test(l));
  return lines.slice(start, end === -1 ? undefined : end).join("\n");
}

test("capture correctness, redaction and secret dedupe (flow fixture)", { skip, timeout: 240000 }, async () => {
  const site = require("../fixtures/sites/flow");
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("flow.rsfix.test", "/start") });
    assert.strictEqual(res.code, 0, "clean exit\n" + res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const r = res.report;

    // Main status stays 200 although a same-site iframe returned 404.
    assert.match(section(r, 1), /Target reachable \(no session\): YES \(HTTP 200\)/);
    // Main-frame redirect chain and the subresource redirect hop are both kept.
    assert.match(section(r, 6), /\[302\] http:\/\/flow\.rsfix\.test:<?\d*>?\/?.*start/);
    assert.match(section(r, 6), /Subresource redirects[\s\S]*\[302\][^\n]*\/api\/hop -> [^\n]*\/api\/final/);
    // 403 entitlement JSON body captured and its keys reported.
    // 4xx bodies are captured - unless Chromium 120 dropped the request's
    // requestWillBeSent (OOPIF race next to the cross-site iframe), in which
    // case the body cannot be read and must be reported as such, never as keys.
    const ent = res.bundle.passes[0].evidence.requests.find((x) => /\/api\/entitlements/.test(x.url));
    if (ent && ent.source === "responseReceived" && !ent.bodyCaptured) assert.match(String(ent.bodyStatus), /fetch failed/);
    else assert.match(section(r, 9), /\/api\/entitlements\s+\[403\]\s+-> keys=\[error, reason, upgradeUrl\]/);
    // A never-ending EventSource does not hold settle until the 12 s maximum.
    const settle = /settle:\s+ok \(waitedMs=(\d+)/.exec(section(r, 2));
    assert.ok(settle, "settle reached idle: " + section(r, 2));
    assert.ok(parseInt(settle[1], 10) < 9000, "settle ended early: " + settle[1] + "ms");
    // The page's popup is adopted hidden into the same partition and captured
    // (page-initiated; the scanner itself never opens anything).
    assert.match(section(r, 6), /Popup windows opened by the page \(adopted hidden into the same partition and captured\): 1/);
    // No session: never described as authenticated.
    assert.ok(!/AUTHENTICATED pass|Target reachable with session/.test(r));
    assert.match(r, /Authenticated session:\s+NO \(no saved Session State\)/);
    // Two different fake keys sharing one mask stay two findings.
    const stripeFindings = (section(r, 16).match(/Stripe live secret/g) || []).length;
    assert.strictEqual(stripeFindings, 2, section(r, 16));
    // Secrets inside the inline data: source map and the SourceMap-header map are found.
    assert.match(section(r, 12), /inline data: URI/);
    assert.match(section(r, 12), /via header/);
    assert.match(section(r, 12), /style\.css\.map/);
    assert.ok((section(r, 16).match(/GitHub token/g) || []).length >= 2, "both map-borne tokens found");

    // Not a single raw secret, token or code reaches the report.
    for (const [name, value] of Object.entries(site.SECRETS)) {
      assert.ok(!r.includes(value), "raw " + name + " leaked into the report");
      assert.ok(!r.includes(encodeURIComponent(value)), "url-encoded " + name + " leaked");
    }
    // Observe-only: the form, the callback and the magic link were never requested.
    for (const p of ["/subscribe", "/callback"]) assert.strictEqual(server.requestsTo("flow.rsfix.test", p).length, 0, p);
    assert.strictEqual(server.log.filter((e) => e.path.startsWith("/login/")).length, 0);
  } finally {
    await server.stop();
  }
});

test("cookie restore keeps host-only, __Host-, SameSite=None semantics (HTTPS)", { skip, timeout: 240000 }, async (t) => {
  const tls = makeCert();
  if (!tls) { t.skip("openssl unavailable"); return; }
  const site = require("../fixtures/sites/cookies");
  const server = createFixtureServer({ sites: [site], tls });
  await server.start();
  const dir = tmpDir("rs-seed-");
  const seed = path.join(dir, "state.json");
  fs.writeFileSync(seed, JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("news.rsfix.test", "/account", "https"), certSha256: tls.sha256, seedStatePath: seed });
    assert.strictEqual(res.code, 0, "clean exit\n" + res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const r = res.report;
    const cookieHeader = (host, p) => server.log.filter((e) => e.proto === "https" && e.host === host && e.path === p).map((e) => e.headers.cookie || "");

    const top = cookieHeader("news.rsfix.test", "/account");
    assert.ok(top.some((c) => /__Host-sid=hostsid1/.test(c) && /hostonly=h1/.test(c) && /dom=d1/.test(c) && /cross=c1/.test(c)),
      "session pass sent all restored cookies to the page: " + JSON.stringify(top));
    assert.ok(!top.some((c) => /stale=/.test(c)), "expired cookie not restored");

    const sub = cookieHeader("sub.news.rsfix.test", "/pixel.gif");
    assert.ok(sub.some((c) => /dom=d1/.test(c)), "domain cookie reaches the subdomain: " + JSON.stringify(sub));
    assert.ok(!sub.some((c) => /hostonly=|__Host-sid=/.test(c)), "host-only cookies were not widened to subdomains");

    const frame = cookieHeader("news.rsfix.test", "/frame");
    assert.ok(frame.some((c) => /cross=c1/.test(c)), "SameSite=None cookie sent in the cross-site frame: " + JSON.stringify(frame));
    assert.ok(!frame.some((c) => /hostonly=/.test(c)), "Lax cookie not sent cross-site");

    assert.match(r, /Authenticated session:\s+YES \(session "seed" \[subscriber\], 4 of 5 saved cookies applied\)/);
    assert.match(section(r, 2), /skipped stale \(news\.rsfix\.test\): expired/);
    assert.ok(!r.includes("hostsid1") && !r.includes("c1;"), "cookie values never printed");
  } finally {
    await server.stop();
  }
});
