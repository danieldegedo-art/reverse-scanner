"use strict";

// v3 M6: ID decoder catalog against public example IDs from the specs and
// vendor docs (research 03 section 9), decoys, snowflake layouts decided per
// field, the epoch / shift solver, Spanner bit reversal, the German-tank
// estimator with its uniformity refusal, the vendored prefix catalog and
// ReDoS budgets.

const test = require("node:test");
const assert = require("node:assert");
const crypto = require("crypto");
const D = require("../../src/datamodel/id-decode");
const E = require("../../src/datamodel/estimate");

const NOW = Date.UTC(2026, 11, 4);
const iso = (ms) => new Date(ms).toISOString();
const dec = (v) => D.decodeId(v, { now: NOW });

test("UUID v1 / v6 / v7 (RFC 9562 vectors) and NEWSEQUENTIALID decode to the same instant", () => {
  const want = "2022-02-22T19:22:22.000Z";
  const v1 = dec("C232AB00-9414-11EC-B3C8-9F6BDECED846");
  assert.strictEqual(v1.kind, "uuid-v1"); assert.strictEqual(iso(v1.time), want); assert.strictEqual(v1.randomNode, true, "the RFC vector's node has the multicast bit");
  const v6 = dec("1EC9414C-232A-6B00-B3C8-9F6BDECED846");
  assert.strictEqual(v6.kind, "uuid-v6"); assert.strictEqual(iso(v6.time), want);
  const v7 = dec("017F22E2-79B0-7CC3-98C4-DC0C0C07398F");
  assert.strictEqual(v7.kind, "uuid-v7"); assert.strictEqual(iso(v7.time), want);
  const v4 = dec("919108f7-52d1-4320-9bac-f847db4148a8");
  assert.strictEqual(v4.kind, "uuid-v4"); assert.strictEqual(v4.time, undefined, "v4 never yields a time");
  // Data1/2/3 byte-swapped v1 (SQL Server NEWSEQUENTIALID): naive read = version 14.
  const ss = dec("00ab32c2-1494-ec11-b3c8-9f6bdeced846");
  assert.strictEqual(ss.kind, "uuid-sqlserver-seq"); assert.strictEqual(iso(ss.time), want);
  assert.strictEqual(dec("00000000-0000-0000-0000-000000000000").kind, "uuid-nil");
});

test("time-ordered strings: ULID, KSUID, ObjectId, Firebase push ID, cuid v1, TypeID", () => {
  const u = dec("01ARZ3NDEKTSV4RRFFQ69G5FAV"); assert.strictEqual(u.kind, "ulid"); assert.strictEqual(iso(u.time), "2016-07-30T23:54:10.259Z");
  assert.strictEqual(dec("01ARYZ6S41TSV4RRFFQ69G5FAV").time, 1469918176385, "ULID value from the Elixir library docs");
  const k = dec("0ujtsYcgvSTl8PAuAdqWYSMnLOv"); assert.strictEqual(k.kind, "ksuid"); assert.strictEqual(iso(k.time), "2017-10-10T04:00:47.000Z");
  const o = dec("507c7f79bcf86cd7994f6c0e"); assert.strictEqual(o.kind, "objectid"); assert.strictEqual(iso(o.time), "2012-10-15T21:26:17.000Z");
  const p = dec("-JhLeOlGIEjaIOFHR0xd"); assert.strictEqual(p.kind, "firebase-push"); assert.strictEqual(iso(p.time).slice(0, 10), "2015-02-04");
  const c = dec("ckfritrvg0000kdtwc766fful"); assert.strictEqual(c.kind, "cuid1"); assert.strictEqual(iso(c.time).slice(0, 10), "2020-10-02");
  const t = dec("user_01fwhe4ydgfk1shh6w1g60eecf"); // the RFC v7 vector as a TypeID
  assert.strictEqual(t.kind, "typeid"); assert.strictEqual(t.type, "user"); assert.strictEqual(iso(t.time), "2022-02-22T19:22:22.000Z");
});

test("typed / opaque IDs: Relay, GitHub legacy + next-gen (same DB id), Shopify GID, ES scroll, ARN, Auth0", () => {
  const r = dec(Buffer.from("User:1").toString("base64"));
  assert.strictEqual(r.kind, "relay"); assert.strictEqual(r.type, "User"); assert.strictEqual(r.inner, "1");
  const gl = dec("MDQ6VXNlcjM0MDczMDM="), gn = dec("U_kgDOADP9xw");
  assert.strictEqual(gl.kind, "github-legacy-node-id"); assert.strictEqual(gn.kind, "github-node-id");
  assert.strictEqual(gl.inner, "3407303"); assert.strictEqual(gn.inner, "3407303", "both GitHub forms carry the same database id");
  assert.strictEqual(gn.type, "User");
  const g = dec("gid://shopify/Product/10079785100"); assert.strictEqual(g.kind, "gid"); assert.strictEqual(g.type, "Product");
  const es = dec("DXF1ZXJ5QW5kRmV0Y2gBAAAAAAAAAD4WYm9laVYtZndUQlNsdDcwakFMNjU1QQ==");
  assert.strictEqual(es.kind, "es-scroll"); assert.strictEqual(es.searchType, "queryAndFetch");
  assert.strictEqual(dec("arn:aws:s3:::my-bucket").service, "s3");
  assert.strictEqual(dec("google-oauth2|1098765432").connection, "google-oauth2");
});

test("vendor prefix catalog: Stripe, Paddle (ULID suffix time), Twilio; unknown prefixes are only candidates", () => {
  const cus = dec("cus_NffrFeUfNV2Hib");
  assert.deepStrictEqual([cus.kind, cus.vendor, cus.type], ["prefixed", "stripe", "Customer"]);
  assert.strictEqual(dec("cs_test_a1B2c3D4e5F6g7H8i9J0k1L2m3").type, "CheckoutSession", "test-mode infix is stripped");
  const pd = dec("ctm_01h8441jn5pcwrfhwh78jqt8hk");
  assert.strictEqual(pd.vendor, "paddle"); assert.strictEqual(iso(pd.time).slice(0, 7), "2023-08");
  assert.strictEqual(dec("AC" + "0123456789abcdef".repeat(2)).vendor, "twilio");
  const unk = dec("usr_aB3dE5fG7hJ9k");
  assert.strictEqual(unk.kind, "unknown", "one value never proves an unknown vendor prefix");
  assert.strictEqual(unk.prefixCand, "usr");
  // A 22-character base64url string that starts with a 2-letter Stripe prefix is not a Stripe ID.
  assert.strictEqual(dec("po_gG5VrXTUlsbj95Nt2iw").kind, "unknown");
  // The catalog is vendored, pinned and verified.
  const cat = D.prefixCatalog();
  assert.ok(cat.loaded && cat.rows.length >= 40, "catalog loaded through vendor-data (checksum verified)");
  for (const r of cat.rows) assert.ok(/^https:\/\//.test(r.source) && typeof r.verified === "boolean", "every row cites a source: " + r.prefix);
  const vd = require("../../src/shared/vendor-data");
  assert.ok(vd.vendorInfo("datamodel-id-prefixes").sha256, "pinned in VENDOR.json");
  const fs = require("fs");
  const got = crypto.createHash("sha256").update(fs.readFileSync(require("path").join(vd.VENDOR_DIR, "datamodel/id-prefixes.json"))).digest("hex");
  assert.strictEqual(got, vd.vendorInfo("datamodel-id-prefixes").sha256);
});

test("decoys: random 128-bit hex / base64 values always come back UNKNOWN", () => {
  let bad = 0;
  for (let i = 0; i < 5000; i++) {
    const b = crypto.randomBytes(16);
    for (const s of [b.toString("hex"), b.toString("base64"), b.toString("base64url"), b.toString("base64").replace(/=+$/, ""), b.toString("hex").toUpperCase()]) if (dec(s).kind !== "unknown") bad++;
  }
  assert.strictEqual(bad, 0, bad + " false decodes on 25000 decoys");
  for (const s of ["", "1234", "hello world", "x".repeat(300)]) assert.strictEqual(dec(s).kind === "unknown" || dec(s).kind === "int", true);
});

test("snowflakes: per-value candidates, layouts decided per field, Discord docs vector", () => {
  const d = D.decodeSnowflake("175928847299117063", "discord");
  assert.strictEqual(iso(d.time), "2016-04-30T11:18:25.796Z");
  assert.strictEqual(d.node, 32, "worker 1, process 0"); assert.strictEqual(d.low, 7, "increment 7");
  assert.strictEqual(iso(D.decodeSnowflake("1541815603606036480", "twitter").time), "2022-06-28T16:07:40.105Z");
  const one = dec("175928847299117063");
  assert.strictEqual(one.kind, "snowflake");
  assert.ok(one.layouts.length > 1, "one value is ambiguous between layouts: " + one.layouts.map((x) => x.id));
  assert.strictEqual(dec(12345).kind, "int");
  // Random 63-bit integers rarely decode under ALL layouts of one field.
  let plausibleAll = 0;
  for (let i = 0; i < 300; i++) {
    const vals = Array.from({ length: 5 }, () => (crypto.randomBytes(8).readBigUInt64BE() >> 1n).toString());
    const sets = vals.map((v) => new Set(D.snowflakeCandidates(v, NOW).map((x) => x.id)));
    const common = Array.from(sets[0]).filter((id) => sets.every((s) => s.has(id)));
    if (common.length) plausibleAll++;
  }
  assert.ok(plausibleAll / 300 < 0.05, "random 5-value fields look like one snowflake layout in " + plausibleAll + "/300 cases");
});

test("epoch / shift solver recovers catalog and custom epochs; refuses shuffled pairs", () => {
  const rnd = (n) => Math.floor(Math.random() * n);
  const synth = (shift, unit, epoch, n) => Array.from({ length: n }, () => { const t = Date.UTC(2023, 0, 1) + rnd(300 * 86400e3); const tick = BigInt(Math.floor((t - epoch) / unit)); return [((tick << BigInt(shift)) | BigInt(rnd(1 << Math.min(shift, 20)))).toString(), t + rnd(40)]; });
  for (const L of D.SNOWFLAKES.filter((x) => ["twitter", "discord", "instagram", "sonyflake", "mastodon"].includes(x.id))) {
    const s = D.solveEpoch(synth(L.shift, L.unit, L.epoch, 15), { now: NOW });
    assert.ok(s, "solved " + L.id);
    assert.strictEqual(s.layout, L.id === "discord" || L.id === "twitter" ? L.id : s.layout);
    assert.ok(Math.abs(s.epoch - L.epoch) < 1000 && s.madMs < 50, L.id + " epoch within 1 s, MAD " + s.madMs);
  }
  const custom = D.solveEpoch(synth(22, 1, Date.UTC(2019, 2, 14), 12), { now: NOW });
  assert.strictEqual(custom.layout, "custom"); assert.strictEqual(custom.epochMonth, "2019-03");
  const pairs = synth(22, 1, 1420070400000, 12); const times = pairs.map((p) => p[1]).sort(() => Math.random() - 0.5);
  assert.strictEqual(D.solveEpoch(pairs.map((p, i) => [p[0], times[i]]), { now: NOW }), null, "shuffled pairs have no stable epoch: NOT DETERMINED");
  assert.strictEqual(D.solveEpoch(pairs.slice(0, 5), { now: NOW }), null, "fewer than 8 pairs");
});

test("Spanner bit-reversed sequences round-trip and are detected only as a field", () => {
  const rev = [1n, 2n, 3n, 4n, 5n, 1000n].map(D.reverse63);
  assert.deepStrictEqual(rev.map((x) => String(D.reverse63(x))), ["1", "2", "3", "4", "5", "1000"]);
  assert.ok(D.isBitReversedSequence(rev.map(String)));
  assert.ok(!D.isBitReversedSequence(rev.slice(0, 4).map(String)), "fewer than 5 values");
  assert.ok(!D.isBitReversedSequence(Array.from({ length: 6 }, () => (crypto.randomBytes(8).readBigUInt64BE() >> 1n).toString())));
});

test("German tank: CI coverage, uniformity refusal for feeds and clusters, auto-increment step", () => {
  const N = 48213; let cover = 0;
  for (let r = 0; r < 600; r++) {
    const s = new Set(); while (s.size < 20) s.add(1 + Math.floor(Math.random() * N));
    const t = E.tankEstimate(Array.from(s));
    if (t.verdict === "INFERRED estimate" && N >= t.ci95[0] * 0.99 && N <= t.ci95[1] * 1.01) cover++;
  }
  assert.ok(cover / 600 > 0.9, "95% CI coverage " + cover / 600);
  const feed = E.tankEstimate(Array.from({ length: 20 }, (_, i) => N - i));
  assert.strictEqual(feed.verdict, "REFUSED"); assert.strictEqual(feed.fallback, "high-water mark");
  const step = E.tankEstimate(Array.from({ length: 25 }, (_, i) => 10 * (i * i + 1) + 4));
  assert.strictEqual(step.step, 10, "ClearDB-style auto_increment_increment");
  assert.strictEqual(E.tankEstimate([1, 2, 3]).verdict, "NOT DETERMINED");
  assert.strictEqual(E.round2(48213), 48000);
});

test("ReDoS: decoders and serialization facts on 1 MB adversarial input stay under 50 ms", () => {
  const S = require("../../src/datamodel/id-shape");
  const inputs = ["a".repeat(1 << 20), "_".repeat(1 << 20), "cus_" + "A".repeat(1 << 20), 'violates foreign key constraint "' + "a".repeat(1 << 20), "2024-01-01T" + "0".repeat(1 << 20), "QUFB".repeat(1 << 18), "-".repeat(1 << 20), "gid://shopify/" + "A".repeat(1 << 20)];
  for (const s of inputs) {
    const t0 = process.hrtime.bigint();
    dec(s); S.stringFacts("message", s); S.stringFacts("next_cursor", s); S.stringFacts("created_at", s); S.stringFacts("code", s);
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    assert.ok(ms < 50, "took " + ms + " ms on " + s.slice(0, 20));
  }
  // The error grammar itself is bounded on its 4 KB working size.
  const t0 = process.hrtime.bigint();
  for (const s of ['violates foreign key constraint "' + "a".repeat(4000), "Duplicate entry '" + "x".repeat(4000), "a foreign key constraint fails (`" + "a".repeat(4000), "E11000 duplicate key error collection: " + "a".repeat(4000)]) S.stringFacts("message", s.slice(0, 4096));
  assert.ok(Number(process.hrtime.bigint() - t0) / 1e6 < 50);
});
