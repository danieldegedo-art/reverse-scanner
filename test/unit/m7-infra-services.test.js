"use strict";

// M7 unit tests: service-boundary clustering (similarity, must-link,
// cannot-link, average linkage at 0.55, stability, ARI) and the infra
// analyzer end to end on a synthetic bundle (value-free facts, graph claims,
// determinism, report section).

const test = require("node:test");
const assert = require("node:assert");
const services = require("../../src/infra/services");
const infra = require("../../src/analyzers/infra");
const { renderInfra } = require("../../src/report/infra-section");
const bkgAnalyzer = require("../../src/analyzers/bkg");
const { decodeEdge } = require("../../src/infra/edge-decode");

const set = (...xs) => Object.fromEntries(xs.map((x) => [x, 1]));

test("similarity: missing views drop out of the denominator; ARI", () => {
  const a = { views: { V1: set("h:a"), V5: set("pb:express") } }, b = { views: { V1: set("h:a") } };
  const idf = services.idfTable([a, b]);
  assert.strictEqual(services.similarity(a, b, idf), 1);
  assert.strictEqual(services.adjustedRand([1, 1, 2, 2], ["x", "x", "y", "y"]), 1);
  assert.ok(services.adjustedRand([1, 1, 2, 2], [1, 2, 1, 2]) < 0.1);
});

function ep(key, host, seg, extra) {
  const views = Object.assign({ V1: { ["h:" + host]: 1, "d:ex.test": 0.5 }, V2: set("/" + seg) }, extra.views || {});
  return { key, mustKey: key, views, sig: extra.sig || { px: {}, err: {}, dates: {} } };
}

test("clustering: services separate at tau 0.55; cannot-link blocks merging", () => {
  const exp = { V3: set("x-kong-upstream-latency", "etag-x"), V5: set("pb:express", "gw:kong"), V8: set("keys:camel"), V13: set("edge:cloudflare"), V14: set("etag:express") };
  const py = { V3: set("x-kong-upstream-latency", "x-process-time"), V5: set("server:uvicorn", "gw:kong"), V8: set("keys:snake"), V13: set("edge:cloudflare") };
  const jv = { V3: set("x-envoy-upstream-service-time"), V5: set("gw:envoy"), V8: set("keys:camel"), V13: set("edge:fastly"), V10: set("c:jsessionid") };
  const eps = [
    ep("GET a/orders", "api.ex.test", "orders", { views: exp }), ep("GET a/orders/{id}", "api.ex.test", "orders", { views: exp }), ep("POST a/orders", "api.ex.test", "orders", { views: exp }),
    ep("GET a/accounts", "api.ex.test", "accounts", { views: py }), ep("GET a/accounts/{id}", "api.ex.test", "accounts", { views: py }),
    ep("GET c/api/items", "cat.ex.test", "api", { views: jv }), ep("GET c/api/items/{id}", "cat.ex.test", "api", { views: jv }),
  ];
  const truth = [0, 0, 0, 1, 1, 2, 2];
  const r = services.cluster(eps);
  const labels = new Array(eps.length);
  r.clusters.forEach((c, i) => c.members.forEach((m) => { labels[m] = i; }));
  assert.ok(services.adjustedRand(truth, labels) >= 0.9, JSON.stringify(r.clusters.map((c) => c.members)));
  assert.ok(r.clusters.every((c) => c.stable));
  // Without differences but with contradicting error families: never merged.
  const same = { V5: set("gw:kong") };
  const e1 = ep("GET a/x", "api.ex.test", "x", { views: same, sig: { px: {}, err: { nestjs: 2 }, dates: {} } });
  const e2 = ep("GET a/x/{id}", "api.ex.test", "x", { views: same, sig: { px: {}, err: { spring: 2 }, dates: {} } });
  assert.strictEqual(services.cluster([e1, e2]).clusters.length, 2);
  e2.sig.err = { nestjs: 1 };
  assert.strictEqual(services.cluster([e1, e2]).clusters.length, 1);
});

test("clustering is capped and fast at the cap", () => {
  const eps = [];
  for (let i = 0; i < services.MAX_ENDPOINTS + 20; i++) eps.push(ep("GET h" + (i % 9) + "/s" + (i % 23) + "/" + i, "h" + (i % 9) + ".ex.test", "s" + (i % 23), { views: { V3: set("h" + (i % 5)), V5: set("s" + (i % 3)), V9: set("lat:" + (i % 4)) } }));
  const t0 = Date.now();
  const r = services.cluster(eps);
  assert.strictEqual(r.stats.dropped, 20);
  assert.ok(Date.now() - t0 < 8000, "clustered in " + (Date.now() - t0) + " ms");
});

// ---- Analyzer on a synthetic bundle
function req(id, url, headers, extra) {
  const resp = Object.assign({ date: "Mon, 01 Jan 2024 00:00:00 GMT", "content-type": "application/json; charset=utf-8" }, headers);
  return Object.assign({ requestId: String(id), url, method: "GET", resourceType: "fetch", status: 200, respHeaders: resp, respHeaderNames: Object.keys(resp), edge: decodeEdge(headers, { responseTime: Date.UTC(2026, 11, 4) }), remoteIPAddress: /cat\.ex/.test(url) ? "151.101.1.1" : "104.16.1." + (id % 3), timing: { sendEnd: 1, receiveHeadersStart: 21 } }, extra || {});
}
function bundle() {
  const cf = (pop) => ({ "cf-ray": "8a1b2c3d4e5f6a7b-" + pop, "cf-cache-status": "DYNAMIC", server: "cloudflare" });
  const rec = (sig, kind) => ({ records: [{ decoder: "infra-signals", kind: kind || "infra.error", sig }] });
  const requests = [
    req(1, "https://www.ex.test/", Object.assign(cf("FRA"), { "content-type": "text/html", etag: '"5f1a2b3c-1a2b"' }), { resourceType: "document" }),
    req(2, "https://api.ex.test/orders/1", Object.assign(cf("FRA"), { "x-powered-by": "Express", via: "1.1 kong/3.4.2", "x-kong-upstream-latency": "7", etag: 'W/"1a-Hc1Ja7k9hPhkS0BnOMa8bB4lq5c"' })),
    req(3, "https://api.ex.test/orders/2", Object.assign(cf("FRA"), { "x-powered-by": "Express", via: "1.1 kong/3.4.2", "x-kong-upstream-latency": "9" }), { status: 404, decoded: rec("express-cannot", "infra.errorPage") }),
    req(4, "https://api.ex.test/orders/3", Object.assign(cf("FRA"), { "x-powered-by": "Express", via: "1.1 kong/3.4.2", "x-kong-upstream-latency": "9" }), { status: 404, decoded: rec("express-cannot", "infra.errorPage") }),
    req(5, "https://api.ex.test/accounts/me", Object.assign(cf("FRA"), { server: "uvicorn", via: "1.1 kong/3.4.2", "x-kong-upstream-latency": "4", "x-process-time": "0.004" }), { status: 422, decoded: rec("fastapi-validation") }),
    req(6, "https://api.ex.test/accounts/7", Object.assign(cf("FRA"), { server: "uvicorn", via: "1.1 kong/3.4.2", "x-kong-upstream-latency": "4", "x-process-time": "0.004" }), { status: 404, decoded: rec("detail-only") }),
    req(7, "https://cat.ex.test/api/items", { "x-served-by": "cache-fra-etou8220040-FRA", "x-envoy-upstream-service-time": "12", "server": "envoy" }, { decoded: { records: [{ decoder: "infra-signals", kind: "infra.dates", style: "iso-ms-z", n: 3 }] } }),
    req(8, "https://cat.ex.test/api/items/9", { "x-served-by": "cache-fra-etou8220040-FRA", "x-envoy-upstream-service-time": "12", "server": "envoy" }, { status: 404, decoded: rec("spring-boot") }),
    req(9, "https://cat.ex.test/api/items/8", { "x-served-by": "cache-fra-etou8220040-FRA", "x-envoy-upstream-service-time": "12", "server": "envoy" }, { status: 404, decoded: rec("spring-boot") }),
  ];
  return { scan: { target: "https://www.ex.test/", startedAt: "2026-12-04T10:00:00.000Z", config: {} }, passes: [{ label: "guest-primary", evidence: { requests, finalUrl: "https://www.ex.test/", storage: { cookies: [{ name: "connect.sid", domain: "api.ex.test" }, { name: "JSESSIONID", domain: "cat.ex.test" }] }, dom: { frameworks: [] } } }] };
}

test("analyzer: edge, stack, services and graph on a synthetic bundle; value-free and deterministic", () => {
  const b = bundle();
  const out = infra.run({ bundle: b, facts: {} }).facts.infra;
  const api = out.hosts.find((h) => h.host === "api.ex.test");
  assert.strictEqual(api.edge[0].vendor, "cloudflare");
  assert.match(api.pops[0].city, /^Frankfurt/);
  assert.deepStrictEqual(api.gateways.map((g) => g.gateway), ["kong"]);
  assert.strictEqual(api.provider.label, "CONFIRMED");
  assert.strictEqual(api.provider.provider, "cloudflare");
  const stack = Object.fromEntries(out.stack.map((t) => [t.tech, t.label]));
  assert.strictEqual(stack.Cloudflare, "CONFIRMED");
  assert.strictEqual(stack.Express, "CONFIRMED");
  assert.ok(stack.Spring === "INFERRED" || stack.Spring === "CONFIRMED");
  assert.strictEqual(stack.Fastly, "CONFIRMED");
  assert.ok(stack.Kong && stack.Envoy);
  assert.strictEqual(out.services.length, 4, JSON.stringify(out.services.map((s) => s.name)));
  const orders = out.services.find((s) => /orders/.test(s.name));
  assert.deepStrictEqual(orders.layers.gateway.map((g) => g.gateway), ["kong"]);
  assert.ok(orders.layers.origin.some((r) => r.tech === "Express"));
  const cat = out.services.find((s) => /cat\.ex\.test/.test(s.name));
  assert.ok(cat.layers.origin.some((r) => r.tech === "Spring"));
  assert.deepStrictEqual(cat.layers.edge.map((e) => e.vendor), ["fastly"]);
  // Value-free: no ray ids, no raw headers.
  const s = JSON.stringify(out);
  assert.ok(!s.includes("8a1b2c3d4e5f6a7b"));
  assert.ok(!s.includes("Hc1Ja7k9hPhkS0BnOMa8bB4lq5c"));
  // Deterministic.
  assert.strictEqual(JSON.stringify(infra.run({ bundle: bundle(), facts: {} }).facts.infra), s);
  // Graph: technologies, services, partOf edges fused by the knowledge graph.
  const g = bkgAnalyzer.run({ bundle: b, facts: { infra: out } }, ["infra"]).facts.bkg;
  const node = (id) => g.nodes.find((n) => n.id === id);
  assert.strictEqual(node("Technology:Express").label, "CONFIRMED");
  assert.notStrictEqual(node("Technology:Node.js").label, "CONFIRMED");
  assert.ok(g.nodes.some((n) => n.type === "Service"));
  assert.ok(g.edges.some((e) => e.type === "partOf" && e.from.startsWith("Endpoint:")));
  // Report section.
  const lines = [];
  renderInfra(() => {}, (l) => lines.push(l), out);
  const txt = lines.join("\n");
  assert.match(txt, /cloudflare FRA \(Frankfurt/);
  assert.match(txt, /\[CONFIRMED\] Express/);
  assert.match(txt, /S\d .*orders/);
  const none = [];
  renderInfra(() => {}, (l) => none.push(l), null);
  assert.match(none.join("\n"), /NOT DETERMINED/);
});

test("posture disclosure never prints a redacted placeholder (research bug 1)", () => {
  const H = require("../../src/analyzers/posture/headers");
  const d = H.disclosure({ "x-runtime": "[REDACTED:len=8]", "x-backend-server": "10.0.0.5" });
  assert.ok(!JSON.stringify(d).includes("[REDACTED"));
  assert.ok(d.some((x) => x.value === "(private IP address)"));
});
