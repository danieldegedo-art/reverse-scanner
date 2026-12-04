"use strict";

// M7 unit tests: IP range flattening / lookup boundaries, IPv6, the server
// address publication rule (research decision 7), hostname grammars and the
// provider attribution levels (CONFIRMED / INFERRED / UNKNOWN, proxy guard,
// stale dataset downgrade).

const test = require("node:test");
const assert = require("node:assert");
const ipr = require("../../src/infra/ipranges");
const { matchHostname, issuerClass } = require("../../src/infra/hostnames");
const infra = require("../../src/analyzers/infra");

function table(entries, meta) {
  const flat = ipr.flatten(entries.map((e, i) => ({ cidr: e[0], label: i, priority: e[2] || 0 })));
  return ipr.decodeTable(ipr.encodeTable(flat, entries.map((e) => e[1]), Object.assign({ sources: [{ id: "t", fetched: "2026-12-01", kind: "published" }, { id: "asn", fetched: "2026-12-01", kind: "asn" }] }, meta || {})));
}

test("parse and print IPv4 / IPv6 (RFC 5952)", () => {
  assert.strictEqual(ipr.parseV4("256.1.1.1"), null);
  assert.strictEqual(ipr.v4ToText(ipr.parseV4("10.1.2.3")), "10.1.2.3");
  const v6 = ipr.parseIp("2001:db8::1");
  assert.strictEqual(v6.v, 6);
  assert.strictEqual(ipr.v6ToText(ipr.parseV6("2001:0db8:0000:0000:0000:0000:0000:0001")), "2001:db8::1");
  assert.strictEqual(ipr.parseIp("::ffff:192.0.2.1").v, 4);
  assert.strictEqual(ipr.parseIp("1:2:3"), null);
});

test("flatten: most specific prefix wins; /22 boundaries are exact", () => {
  const t = table([["3.120.0.0/14", "aws|EC2|eu-central-1|0"], ["3.120.4.0/22", "aws|S3|eu-central-1|0"]]);
  assert.strictEqual(ipr.lookup(t, "3.120.4.0").service, "S3");
  assert.strictEqual(ipr.lookup(t, "3.120.7.255").service, "S3");
  assert.strictEqual(ipr.lookup(t, "3.120.8.0").service, "EC2");
  assert.strictEqual(ipr.lookup(t, "3.120.3.255").service, "EC2");
  assert.strictEqual(ipr.lookup(t, "3.124.0.0"), null);
  assert.strictEqual(ipr.lookup(t, "3.119.255.255"), null);
});

test("IPv6 ranges (at /64 granularity)", () => {
  const t = table([["2606:4700::/32", "cloudflare|edge||0"], ["2a05:d014::/36", "aws|EC2|eu-central-1|0"]]);
  assert.strictEqual(ipr.lookup(t, "2606:4700:3033::ac43:a1b2").provider, "cloudflare");
  assert.strictEqual(ipr.lookup(t, "2606:4701::1"), null);
  assert.strictEqual(ipr.lookup(t, "2a05:d014:0fff:ffff::1").region, "eu-central-1");
  assert.strictEqual(ipr.lookup(t, "2a05:d014:1000::1"), null);
});

test("vendored table: published ranges load (checksum-verified); 8.8.8.8 is not AWS", () => {
  const t = ipr.vendoredTable();
  assert.ok(t, "vendored ipranges table loads");
  assert.ok(t.v4.length > 3000);
  const g = ipr.lookup(t, "8.8.8.8");
  assert.ok(!g || g.provider !== "aws");
  assert.strictEqual(ipr.lookup(t, "104.16.0.1").provider, "cloudflare");
  assert.strictEqual(ipr.lookup(t, "127.0.0.1"), null);
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < 100000; i++) ipr.find(t, { v: 4, n: (i * 2654435761) >>> 0 });
  assert.ok(Number(process.hrtime.bigint() - t0) / 1e6 < 500, "100k lookups well under a second");
});

test("publishServerIp: full only inside a published range, else /24 or /48", () => {
  const t = table([["104.16.0.0/13", "cloudflare|edge||0"]]);
  assert.strictEqual(ipr.publishServerIp("104.16.1.2", t), "104.16.1.2");
  assert.strictEqual(ipr.publishServerIp("198.51.100.77", t), "198.51.100.0/24");
  assert.strictEqual(ipr.publishServerIp("10.0.0.5", t), "10.0.0.0/24");
  assert.strictEqual(ipr.publishServerIp("2001:db8:abcd:12::1", t), "2001:db8:abcd::/48");
  assert.strictEqual(ipr.publishServerIp("not-an-ip", t), "[REDACTED:ip:len=9]");
  assert.ok(ipr.isPrivate("127.0.0.1") && ipr.isPrivate("fd00::1") && ipr.isPrivate("100.64.1.1") && !ipr.isPrivate("8.8.8.8"));
});

test("hostname grammars and issuer classes never return account parts", () => {
  assert.deepStrictEqual(matchHostname("abc123.execute-api.eu-central-1.amazonaws.com"), { provider: "aws", service: "API_GATEWAY", region: "eu-central-1" });
  assert.deepStrictEqual(matchHostname("d111111abcdef8.cloudfront.net"), { provider: "aws", service: "CLOUDFRONT", region: null });
  assert.strictEqual(matchHostname("my-app.vercel.app").provider, "vercel");
  assert.strictEqual(matchHostname("api.example.com"), null);
  assert.strictEqual(issuerClass("Amazon RSA 2048 M02").cls, "aws");
  assert.strictEqual(issuerClass("R11").cls, "letsencrypt");
  const t0 = process.hrtime.bigint();
  matchHostname("a".repeat(1 << 20)); matchHostname(("a-".repeat(30) + ".").repeat(1000) + "elb.amazonaws.com"); issuerClass("Amazon ".repeat(150000));
  assert.ok(Number(process.hrtime.bigint() - t0) / 1e6 < 50);
});

function hostAgg(host, ips, extra) {
  const m = (arr) => new Map((arr || []).map((x) => [x, 1]));
  return Object.assign({ host, ips: m(ips), vendors: m([]), issuers: m([]), refs: [{ t: "req", pass: "p", id: "1" }] }, extra || {});
}

test("attribution: range + second class = CONFIRMED; one class = INFERRED; ASN-only = INFERRED", () => {
  const t = table([["3.120.0.0/14", "aws|EC2|eu-central-1|0"], ["5.9.0.0/16", "hetzner|||1"], ["104.16.0.0/13", "cloudflare|edge||0"]]);
  const ds = infra.datasetInfo(t, "2026-12-04T10:00:00Z");
  assert.strictEqual(ds.stale, false);
  const conf = infra.attribute(hostAgg("x.eu-central-1.elb.amazonaws.com", ["3.120.1.1"]), t, ds, false);
  assert.strictEqual(conf.label, "CONFIRMED");
  assert.strictEqual(conf.region, "eu-central-1");
  assert.strictEqual(conf.city, "Frankfurt");
  const cf = infra.attribute(hostAgg("www.example.com", ["104.16.1.1"], { vendors: new Map([["cloudflare", 3]]) }), t, ds, false);
  assert.strictEqual(cf.label, "CONFIRMED");
  assert.strictEqual(infra.attribute(hostAgg("api.example.com", ["3.120.1.1"]), t, ds, false).label, "INFERRED");
  const asn = infra.attribute(hostAgg("api.example.com", ["5.9.1.1"], { issuers: new Map([["R11", 1]]) }), t, ds, false);
  assert.strictEqual(asn.label, "INFERRED");
  assert.strictEqual(asn.provider, "hetzner");
});

test("attribution: proxy guard, private addresses and a stale dataset", () => {
  const t = table([["3.120.0.0/14", "aws|EC2|eu-central-1|0"]]);
  const ds = infra.datasetInfo(t, "2026-12-04T10:00:00Z");
  assert.strictEqual(infra.attribute(hostAgg("api.example.com", ["3.120.1.1"]), t, ds, true).label, "UNKNOWN");
  assert.strictEqual(infra.attribute(hostAgg("api.example.com", ["127.0.0.0/24"]), t, ds, false).label, "UNKNOWN");
  const stale = infra.datasetInfo(t, "2027-06-01T00:00:00Z");
  assert.strictEqual(stale.stale, true);
  const a = infra.attribute(hostAgg("x.eu-central-1.elb.amazonaws.com", ["3.120.1.1"]), t, stale, false);
  assert.strictEqual(a.label, "INFERRED");
  assert.match(a.reason, /older than the scan/);
  assert.strictEqual(infra.attribute(hostAgg("api.example.com", ["3.120.1.1"]), t, stale, false).label, "UNKNOWN");
});
