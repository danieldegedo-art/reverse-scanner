"use strict";

// M7 unit tests: ingest-time edge / trace header decoding (official header
// examples), ETag families from the real server algorithms, Server-Timing
// reduction, ingest integration (value-free) and ReDoS bounds.

const test = require("node:test");
const assert = require("node:assert");
const ed = require("../../src/infra/edge-decode");
const ingest = require("../../src/redact/ingest");

const RESP_2016 = Date.UTC(2016, 5, 9, 12, 0, 0);

test("cf-ray: vendor and POP; the ray id is never kept", () => {
  const e = ed.decodeEdge({ "CF-RAY": "230b030023ae2822-SJC", "cf-cache-status": "HIT" });
  assert.deepStrictEqual(e.vendors, ["cloudflare"]);
  assert.deepStrictEqual(e.pops, [{ vendor: "cloudflare", code: "SJC", role: "edge" }]);
  assert.strictEqual(e.cache, "HIT");
  assert.ok(!JSON.stringify(e).includes("230b030023ae2822"));
});

test("x-amz-cf-pop and X-Ray: CloudFront POP, trace epoch as a month bucket", () => {
  const e = ed.decodeEdge({ "x-amz-cf-pop": "FRA56-P5", "x-cache": "Miss from cloudfront", "x-amzn-trace-id": "Root=1-5759e988-bd862e3fe1be46a994272793;Sampled=1" }, { responseTime: RESP_2016 });
  assert.ok(e.vendors.includes("cloudfront"));
  assert.deepStrictEqual(e.pops[0], { vendor: "cloudfront", code: "FRA", role: "edge", facility: 56 });
  const t = e.traces.find((x) => x.h === "x-amzn-trace-id");
  assert.strictEqual(t.shape, "xray");
  assert.strictEqual(t.month, "2016-06");
  assert.strictEqual(t.sampled, true);
  assert.strictEqual(e.cache, "MISS");
  assert.ok(!JSON.stringify(e).includes("bd862e3fe1be46a994272793"));
  assert.strictEqual(parseInt("58406520", 16), 1480615200);
});

test("W3C traceparent: version and flags only", () => {
  const e = ed.decodeEdge({ traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" }, { dir: "request" });
  assert.deepStrictEqual(e.traces[0], { h: "traceparent", shape: "w3c", version: "00", sampled: true, random: false });
  assert.ok(!JSON.stringify(e).includes("4bf92f3577b34da6"));
  const bad = ed.decodeEdge({ traceparent: "garbage" });
  assert.strictEqual(bad.traces[0].shape, "other");
});

test("Fastly x-served-by shield + edge, X-Timer edge time", () => {
  const e = ed.decodeEdge({ "x-served-by": "cache-iad-kiad7000025-IAD, cache-fra-etou8220040-FRA", "x-timer": "S1503330393.193234,VS0,VE1" });
  assert.deepStrictEqual(e.vendors, ["fastly"]);
  assert.deepStrictEqual(e.pops.map((p) => p.code + ":" + p.role), ["IAD:shield", "FRA:edge"]);
  assert.strictEqual(e.timing.edgeMs, 1);
});

test("Vercel edge + function region; Fly and Netlify ULIDs give only a skew", () => {
  const v = ed.decodeEdge({ "x-vercel-id": "sfo1::iad1::4f7bd-1767573844669-a1b2c3d4e5f6", "x-vercel-cache": "MISS" }, { responseTime: 1767573844700 });
  assert.deepStrictEqual(v.pops.map((p) => p.code + ":" + p.role), ["sfo1:edge", "iad1:function"]);
  assert.strictEqual(v.traces[0].skewS, -0.03);
  const ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
  assert.strictEqual(ed.ulidMs(ulid), 1469922850259); // 2016-07-30T23:54:10.259Z
  const f = ed.decodeEdge({ "fly-request-id": ulid + "-ams" }, { responseTime: 1469922850259 + 2000 });
  assert.deepStrictEqual(f.pops, [{ vendor: "fly", code: "ams", role: "edge" }]);
  assert.strictEqual(f.traces[0].skewS, -2);
  const n = ed.decodeEdge({ "x-nf-request-id": ulid });
  assert.deepStrictEqual(n.vendors, ["netlify"]);
  assert.ok(!JSON.stringify([f, n]).includes(ulid));
});

test("Envoy / Kong latencies, x-runtime, Server-Timing names and durations", () => {
  const e = ed.decodeEdge({ "x-envoy-upstream-service-time": "37", via: "1.1 kong/3.4.2", "x-kong-upstream-latency": "12", "x-kong-proxy-latency": "1", "x-runtime": "0.012345", "server-timing": "db;dur=53.2, app;dur=47.2;desc=\"render\", cfL4;desc=\"?proto=TCP&rtt=1234&sent=9\"" });
  assert.deepStrictEqual(e.gateways, ["envoy", "kong"]);
  assert.strictEqual(e.timing.upstreamMs, 37);
  assert.strictEqual(e.timing.kongUpstreamMs, 12);
  assert.strictEqual(e.timing.runtimeMs, Math.round(0.012345 * 100000) / 100);
  assert.deepStrictEqual(e.serverTiming, [{ name: "db", dur: 53.2 }, { name: "app", dur: 47.2 }, { name: "cfL4" }]);
  assert.strictEqual(ed.reduceServerTiming("db;dur=53, x;desc=\"user 12345678\", cfL4;desc=\"?rtt=1\""), "db;dur=53, x, cfL4");
  assert.strictEqual(ed.reduceServerTiming("cdn-cache;desc=HIT, app;desc=\"Jane Doe\""), "cdn-cache;desc=\"HIT\", app");
});

test("ETag families from the real algorithms; exact mtime month", () => {
  const mtime = Date.UTC(2020, 6, 24, 10, 0, 0) / 1000; // 2020-07
  const size = 6699;
  const resp = Date.UTC(2024, 0, 1);
  // nginx: "%xT-%xO"
  const nginx = '"' + mtime.toString(16) + "-" + size.toString(16) + '"';
  assert.deepStrictEqual(ed.etagClass(nginx, resp), { family: "nginx", weak: false, mtimeMonth: "2020-07", size });
  assert.strictEqual(ed.etagClass('"5f1a2b3c-1a2b"', resp).family, "nginx");
  assert.strictEqual(ed.etagClass('"5f1a2b3c-1a2b"', resp).mtimeMonth, "2020-07");
  // Apache: inode-size-mtime(usec), size-mtime(usec) with an encoding suffix
  const usec = (mtime * 1e6).toString(16);
  assert.strictEqual(ed.etagClass('"2a-' + size.toString(16) + "-" + usec + '"', resp).family, "apache");
  assert.strictEqual(ed.etagClass('"' + size.toString(16) + "-" + usec + '-gzip"', resp).mtimeMonth, "2020-07");
  // etag@1.8.1 (Express): W/"<len hex>-<27 chars base64 of sha1>"
  const crypto = require("crypto");
  const body = "hello world";
  const tag = '"' + Buffer.byteLength(body).toString(16) + "-" + crypto.createHash("sha1").update(body).digest("base64").slice(0, 27) + '"';
  assert.strictEqual(ed.etagClass("W/" + tag, resp).family, "express");
  assert.strictEqual(ed.etagClass(tag, resp).family, "node-etag");
  // node stat etag (etag@1.8.1 for fs.Stats): "<size hex>-<mtime ms hex>"
  assert.strictEqual(ed.etagClass('"' + size.toString(16) + "-" + (mtime * 1000).toString(16) + '"', resp).family, "node-stat");
  assert.strictEqual(ed.etagClass('"d41d8cd98f00b204e9800998ecf8427e-12"', resp).family, "s3-multipart");
  assert.strictEqual(ed.etagClass('"0x8DC1234567890AB"', resp).family, "azure-blob");
  assert.strictEqual(ed.etagClass('"not an etag at all"', resp).family, "other");
});

test("ids keep a shape only", () => {
  assert.strictEqual(ed.idShape("0b8a2a3c-1f2e-4d5c-9a8b-7c6d5e4f3a2b"), "uuid-v4");
  assert.strictEqual(ed.idShape("01ARZ3NDEKTSV4RRFFQ69G5FAV"), "ulid");
  const e = ed.decodeEdge({ "x-request-id": "0b8a2a3c-1f2e-4d5c-9a8b-7c6d5e4f3a2b" });
  assert.deepStrictEqual(e.ids, [{ h: "x-request-id", shape: "uuid-v4" }]);
});

test("ingest: rsEdge attached, Server-Timing reduced, server address published per decision 7", () => {
  const out = ingest.redactCdpEvent("Network.responseReceived", { requestId: "1", response: { url: "https://a.example/x?token=abc", status: 200, headers: { "cf-ray": "230b030023ae2822-FRA", "server-timing": "db;dur=5;desc=\"secret-abcdef1234567890\"", "x-request-id": "0b8a2a3c-1f2e-4d5c-9a8b-7c6d5e4f3a2b" }, remoteIPAddress: "192.0.2.55", responseTime: 1700000000000 } });
  const r = out.response;
  assert.deepStrictEqual(r.rsEdge.pops, [{ vendor: "cloudflare", code: "FRA", role: "edge" }]);
  assert.strictEqual(r.headers["server-timing"], "db;dur=5");
  assert.strictEqual(r.remoteIPAddress, "192.0.2.0/24");
  assert.ok(!JSON.stringify(r).includes("0b8a2a3c-1f2e"));
  const req = ingest.redactCdpEvent("Network.requestWillBeSent", { requestId: "2", request: { url: "https://a.example/api", method: "GET", headers: { traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" } } });
  assert.strictEqual(req.request.rsEdge.traces[0].shape, "w3c");
  assert.ok(!JSON.stringify(req).includes("4bf92f3577b34da6a3ce929d0e0e4736"));
});

test("ReDoS: every grammar stays linear on 1 MB adversarial input (< 50 ms after capping)", () => {
  const evil = ["a".repeat(1 << 20), "0".repeat(1 << 20) + "!", "cache-" + "a-".repeat(500000), "Root=1-" + "0".repeat(1 << 20), ("db;dur=1, ").repeat(100000), "W/\"" + "a".repeat(1 << 20)];
  const names = ["cf-ray", "x-amz-cf-pop", "x-served-by", "x-timer", "x-vercel-id", "fly-request-id", "x-amzn-trace-id", "server-timing", "etag", "traceparent", "tracestate", "baggage", "via", "server", "cache-status", "x-runtime"];
  for (const v of evil) {
    const h = {}; for (const n of names) h[n] = v;
    const t0 = process.hrtime.bigint();
    ed.decodeEdge(h, { responseTime: 1700000000000 });
    ed.etagClass(v); ed.parseServerTiming(v); ed.idShape(v);
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    assert.ok(ms < 50, "decode took " + ms + " ms");
  }
});
