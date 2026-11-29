"use strict";

// M7 end-to-end: obfuscated secret recovered (and scrubbed on disk), own
// session JWT classified by provenance, vulnerable jQuery via retire.js,
// secret-named public env key, source-map inventory, GraphQL operation, and
// the opt-in lazy-chunk fetch (cookie-less, listed, finds a second key).

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { createFixtureServer } = require("../fixtures/server");
const site = require("../fixtures/sites/staticjs");
const { runScan, e2eAvailable, tmpDir } = require("./harness");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

function grepTree(dir, needles) {
  const hits = [];
  const walk = (d) => { let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
    for (const e of ents) { const p = path.join(d, e.name); if (e.isDirectory()) { walk(p); continue; }
      let b; try { b = fs.readFileSync(p); } catch (x) { continue; } let t = b; try { t = zlib.gunzipSync(b); } catch (x) {}
      for (const n of needles) if (b.includes(n) || t.includes(n)) hits.push(p + " :: " + n.slice(0, 10)); } };
  walk(dir); return hits;
}

test("static analysis + secrets M7 (with lazy-chunk opt-in)", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-m7-");
  fs.writeFileSync(path.join(dir, "s.json"), JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("app.rsjs.test", "/"), seedStatePath: path.join(dir, "s.json"), timeoutMs: 280000, env: { RS_SEED_NAME: "Sub", RS_SMOKE_LAZY_CHUNKS: "1" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1000));
    const b = res.bundle, sec = b.facts.secrets, st = b.facts.static;
    const obf = sec.find((s) => s.decodedVia === "base64");
    assert.ok(obf && obf.patternId === "stripe_secret_key" && obf.confidence === "confirmed" && obf.tags.includes("obfuscated-in-client"), JSON.stringify(sec.map((s) => [s.patternId, s.decodedVia, s.provenance])));
    assert.strictEqual(obf.provenance, "embedded");
    const jwt = sec.find((s) => s.patternId === "jwt");
    assert.ok(jwt && /own session credential/.test(jwt.provenance) && jwt.severity === "info", JSON.stringify(jwt && [jwt.provenance, jwt.severity]));
    assert.ok(jwt.jwt && jwt.jwt.values.plan === "pro" && jwt.jwt.flags.some((f) => /long-lived/.test(f)));
    // Lazy chunk: fetched cookie-less, listed, and its key found.
    const ch = b.chunks.fetched.find((c) => /lazy7\.js/.test(c.url));
    assert.ok(ch && ch.status === 200, JSON.stringify(b.chunks));
    const chunkReqs = server.log.filter((e) => e.path === "/static/chunks/lazy7.js");
    assert.strictEqual(chunkReqs.length, 1);
    assert.ok(!chunkReqs[0].headers.cookie, "lazy chunk fetched without cookies");
    assert.ok(b.activeRequests.some((a) => /lazy chunk/.test(a.purpose)));
    assert.ok(sec.some((s) => s.patternId === "stripe_secret_key" && /lazy chunk/.test(s.source) || (s.locations || []).some((l) => /lazy chunk/.test(l))), "second key from the lazy chunk");
    // Libraries / env / maps / GraphQL.
    assert.ok(b.findings.some((f) => f.rule === "static.vulnerable-library" && /jquery 1\.8\.1/.test(f.title)));
    assert.ok(st.libraries.find((l) => l.name === "jquery").via.some((v) => /page probe|filecontent|filename/.test(v)));
    assert.ok(b.findings.some((f) => f.rule === "static.public-env-secret-name" && /NEXT_PUBLIC_STRIPE_SECRET_KEY/.test(f.title)));
    const inv = st.sourceMaps[0].inventory;
    assert.ok(inv.packages.some((p) => p.name === "lodash" && p.version === "4.17.15"));
    assert.deepStrictEqual(inv.devPaths, ["/Users/j***e/"]);
    assert.ok(st.graphql.ops.some((o) => o.name === "RedeemCoupon" && o.entitlement));
    assert.ok(st.endpoints.some((e) => /\/api\/v2\/entitlements/.test(e.url)));
    assert.ok(Object.keys(st.gating.counts).length >= 1);
    assert.match(res.report, /Third-party libraries and known vulnerabilities/);
    assert.match(res.report, /Source-map inventory/);
    assert.match(res.report, /origin   : operator's own session credential/);
    assert.match(res.report, /decoded  : recovered via base64/);
    // No raw secret (nor its base64 form) anywhere on disk.
    const needles = [site.SECRETS.obfuscated, site.SECRETS.lazy, site.SECRETS.jwt, Buffer.from(site.SECRETS.obfuscated).toString("base64")];
    assert.deepStrictEqual(grepTree(res.scanDir, needles), []);
    assert.strictEqual(res.guardHits, 0);
  } finally { await server.stop(); }
});

test("lazy chunks are NOT fetched without the opt-in", { skip, timeout: 200000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  try {
    const res = await runScan({ url: server.url("app.rsjs.test", "/") });
    assert.strictEqual(res.code, 0, res.stdout.slice(-2000));
    assert.strictEqual(server.log.filter((e) => e.path === "/static/chunks/lazy7.js").length, 0);
    assert.strictEqual(res.bundle.chunks.info, null);
    assert.ok(res.bundle.facts.static.manifests.length >= 1, "chunk map still parsed and reported");
  } finally { await server.stop(); }
});
