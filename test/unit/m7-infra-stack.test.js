"use strict";

// M7 unit tests: the tech-stack engine rs.techrules/1 (two-class CONFIRMED,
// implies never CONFIRMED, CONTRADICTED, versions, graph claims through the
// knowledge-graph fusion), the body-signal decoder and the regex budgets of
// the vendored rule data.

const test = require("node:test");
const assert = require("node:assert");
const tr = require("../../src/infra/techrules");
const bs = require("../../src/infra/body-signals");
const { BKG } = require("../../src/model/bkg");
const registry = require("../../src/protocols/registry");

const R = tr.rules();
const ref = (id) => ({ t: "req", pass: "p", id: String(id) });
const find = (ds, name) => ds.find((d) => d.tech === name);

test("vendored rule sets load: MIT Wappalyzer 6.10.54 conversion plus own rules", () => {
  assert.ok(R.techs.size > 2500, "technologies: " + R.techs.size);
  assert.ok(R.sources.some((s) => s.id === "wappalyzer" && s.license === "MIT"));
  assert.ok(R.sources.some((s) => s.id === "rs"));
  for (const name of ["Express", "Nginx", "Spring", "FastAPI", "Envoy", "Kong", "Cloudflare", "Fastly", "Vercel", "Next.js"]) assert.ok(R.techs.has(name), name);
});

test("Express: header + cookie + ETag = CONFIRMED; Node.js implied = INFERRED only", () => {
  const ds = tr.detect({ headers: [{ name: "x-powered-by", value: "Express", kept: true, ref: ref(1) }], cookies: [{ name: "connect.sid", ref: ref(2) }], sigs: [{ on: "etag", sig: "express", ref: ref(3) }] });
  const ex = find(ds, "Express");
  assert.strictEqual(ex.label, "CONFIRMED");
  assert.deepStrictEqual(Object.keys(ex.classes).sort(), ["A", "B", "F"]);
  const node = find(ds, "Node.js");
  assert.strictEqual(node.label, "INFERRED");
  assert.deepStrictEqual(node.impliedBy, ["Express"]);
  // A single class is never CONFIRMED.
  const one = find(tr.detect({ headers: [{ name: "x-powered-by", value: "Express", kept: true, ref: ref(1) }] }), "Express");
  assert.strictEqual(one.label, "INFERRED");
});

test("redacted header values prove presence only; versions come from kept values", () => {
  const red = tr.detect({ headers: [{ name: "x-powered-by", value: "[REDACTED:len=7]", kept: false, ref: ref(1) }] });
  assert.ok(!find(red, "Express"));
  const ng = find(tr.detect({ headers: [{ name: "server", value: "nginx/1.25.3", kept: true, ref: ref(1) }] }), "Nginx");
  assert.deepStrictEqual(ng.versions, ["1.25.3"]);
});

test("DOM-only fingerprint is INFERRED at most; a page-reported global is capped", () => {
  const ds = tr.detect({ dom: [{ name: "React", ref: { t: "dom", pass: "p", id: "frameworks" } }, { name: "Vue", pageReported: true, ref: { t: "dom", pass: "p", id: "pageGlobals" } }] });
  assert.strictEqual(find(ds, "React").label, "INFERRED");
  const vue = find(ds, "Vue.js");
  assert.strictEqual(vue.label, "candidate");
  assert.strictEqual(vue.classes.D.c, 0.45);
});

test("excludes: a 2-class detection keeps its label, the 1-class one becomes CONTRADICTED", () => {
  const rules = tr.loadRules({ wappalyzer: null, rs: { schema: "rs.techrules/1", techs: {
    PHP: { cats: ["Programming languages"], signals: [{ class: "A", on: "header", name: "x-powered-by", re: "^PHP", conf: 100 }] },
    Express: { cats: ["Web frameworks"], excludes: ["PHP"], signals: [{ class: "B", on: "cookie", re: "^connect\\.sid$", conf: 80 }, { class: "F", on: "etag", sig: "express", conf: 60 }] },
  } } });
  const ds = tr.detect({ headers: [{ name: "x-powered-by", value: "PHP/8.2", kept: true, ref: ref(1) }], cookies: [{ name: "connect.sid", ref: ref(2) }], sigs: [{ on: "etag", sig: "express", ref: ref(3) }] }, { rules });
  assert.strictEqual(find(ds, "Express").label, "CONFIRMED");
  assert.strictEqual(find(ds, "PHP").label, "CONTRADICTED");
  assert.deepStrictEqual(find(ds, "PHP").contradicts, ["Express"]);
});

test("graph claims fuse to the engine's label (two classes -> CONFIRMED, one -> not)", () => {
  const fuse = (d) => { const g = new BKG(); const id = g.node("Technology", d.tech); for (const c of tr.claimsFor(d)) g.claim(id, c); g.fuse({}); return g.get(id).label; };
  const two = find(tr.detect({ headers: [{ name: "x-powered-by", value: "Express", kept: true, ref: ref(1) }], cookies: [{ name: "connect.sid", ref: ref(2) }] }), "Express");
  assert.strictEqual(two.label, "CONFIRMED");
  assert.strictEqual(fuse(two), "CONFIRMED");
  const one = find(tr.detect({ headers: [{ name: "x-powered-by", value: "Express", kept: true, ref: ref(1) }] }), "Express");
  assert.notStrictEqual(fuse(one), "CONFIRMED");
  const implied = find(tr.detect({ headers: [{ name: "x-powered-by", value: "Express", kept: true, ref: ref(1) }], cookies: [{ name: "connect.sid", ref: ref(2) }] }), "Node.js");
  assert.notStrictEqual(fuse(implied), "CONFIRMED");
});

test("body signals: date styles per runtime", () => {
  assert.strictEqual(bs.dateStyles('{"a":"2024-05-01T10:00:00.123Z","b":"2024-05-02T10:00:00.456Z"}').style, "iso-ms-z");
  assert.strictEqual(bs.dateStyles('{"a":"2024-05-01T10:00:00.123456+00:00"}').style, "iso-us-offset");
  assert.strictEqual(bs.dateStyles('{"a":"2024-05-01T10:00:00.123456"}').style, "iso-us-naive");
  assert.strictEqual(bs.dateStyles('{"a":"2024-05-01T10:00:00.1234567Z"}').style, "iso-7");
  assert.strictEqual(bs.dateStyles('{"a":"2024-05-01T10:00:00.123456789Z","b":"2024-05-01T10:00:00.12345678Z","c":"2024-05-01T10:00:00.1Z"}').style, "iso-ns-var");
  assert.strictEqual(bs.dateStyles('{"a":1}'), null);
});

test("body signals: error envelopes and default error pages", () => {
  const sig = (o) => bs.errorSignature(Object.keys(o), o);
  assert.strictEqual(sig({ timestamp: "x", status: 404, error: "Not Found", path: "/x" }), "spring-boot");
  assert.strictEqual(sig({ statusCode: 404, message: "Cannot GET /x", error: "Not Found" }), "nestjs");
  assert.strictEqual(sig({ statusCode: 404, error: "Not Found", message: "Route GET:/x not found" }), "fastify");
  assert.strictEqual(sig({ detail: [{ loc: ["query", "q"], msg: "field required", type: "value_error.missing" }] }), "fastapi-validation");
  assert.strictEqual(sig({ detail: "Not found." }), "detail-only");
  assert.strictEqual(sig({ code: "PGRST116", details: null, hint: null, message: "x" }), "postgrest");
  assert.strictEqual(sig({ type: "https://tools.ietf.org/html/rfc9110#section-15.5.5", title: "Not Found", status: 404, traceId: "00-1" }), "aspnet-problem");
  assert.strictEqual(sig({ message: "The given data was invalid.", errors: { email: ["x"] } }), "laravel");
  assert.strictEqual(sig({ errors: [{ message: "x" }] }), "graphql");
  assert.strictEqual(sig({ foo: 1 }), null);
  assert.strictEqual(bs.errorPageSignature("<html><body><pre>Cannot GET /orders/1</pre></body></html>"), "express-cannot");
  assert.strictEqual(bs.errorPageSignature("<hr><center>nginx/1.25.3</center>"), "nginx-default");
  assert.strictEqual(bs.errorPageSignature("<h1>Whitelabel Error Page</h1>"), "spring-whitelabel");
  assert.strictEqual(bs.errorPageSignature("404 page not found\n"), "go-default");
});

test("decoder plugin: registered, value-free records only", () => {
  assert.ok(registry.BUILTINS.includes("../infra/body-signals"));
  const r = registry.decodeBody({ text: JSON.stringify({ statusCode: 404, message: "Cannot GET /secret-path-xyz", error: "Not Found", at: "2024-05-01T10:00:00.123Z" }), meta: { mime: "application/json", status: 404, dir: "response" } });
  const mine = r.records.filter((x) => x.decoder === "infra-signals");
  assert.deepStrictEqual(mine.map((x) => x.kind).sort(), ["infra.dates", "infra.error"]);
  assert.ok(!JSON.stringify(r).includes("secret-path-xyz"));
  const html = registry.decodeBody({ text: "<pre>Cannot GET /a</pre>", meta: { mime: "text/html", status: 404, dir: "response" } });
  assert.strictEqual(html.records.find((x) => x.decoder === "infra-signals").sig, "express-cannot");
  assert.strictEqual(bs.sniff({ mime: "text/html", status: 200 }), 0);
});

test("ReDoS: body-signal regexes stay linear on 1 MB adversarial input", () => {
  const evil = ['"2024-05-01T10:00:00.' + "1".repeat(1 << 20), "<pre>Cannot GET /" + "a".repeat(1 << 20), "<center>nginx/" + "1.".repeat(500000), "<address>Apache " + "x".repeat(1 << 20), ("<title>HTTP Status 404 - ").repeat(40000)];
  for (const v of evil) {
    const t0 = process.hrtime.bigint();
    bs.dateStyles(v); bs.errorPageSignature(v);
    bs.decode({ text: v, meta: { mime: "application/json", status: 500 } }, {});
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    assert.ok(ms < 50, ms + " ms");
  }
});

test("ReDoS: every vendored rule regex runs under 5 ms on 2 KB adversarial input", () => {
  const probes = ["a".repeat(2048), "1".repeat(2048), "a1.".repeat(682), "/".repeat(2048), "-".repeat(2048), " ".repeat(2048), "a-".repeat(1024), "ab/".repeat(682)];
  let slow = [];
  for (const r of R.techs.values()) for (const s of r.signals) {
    if (!s.re) continue;
    for (const p of probes) {
      const t0 = process.hrtime.bigint();
      s.re.test(p);
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      if (ms > 5) slow.push(r.tech + " " + s.on + " " + ms.toFixed(1));
    }
  }
  // Retry once to separate GC pauses from genuinely slow patterns.
  slow = slow.filter((x) => { const [tech] = x.split(" "); const r = R.techs.get(tech); return r.signals.some((s) => s.re && probes.some((p) => { const t0 = process.hrtime.bigint(); s.re.test(p); return Number(process.hrtime.bigint() - t0) / 1e6 > 5; })); });
  assert.deepStrictEqual(slow, []);
});

test("detection over 500 requests is fast", () => {
  const obs = { headers: [], cookies: [], scripts: [], xhr: [] };
  for (let i = 0; i < 500; i++) {
    obs.headers.push({ name: "server", value: "nginx/1.25." + (i % 9), kept: true, ref: ref(i) }, { name: "x-powered-by", value: "Express", kept: true, ref: ref(i) }, { name: "content-type", value: "application/json", kept: true, ref: ref(i) });
    obs.scripts.push({ url: "https://cdn.example.com/js/app." + i + ".js", ref: ref(i) });
    obs.xhr.push({ url: "https://api" + (i % 7) + ".example.com/x", host: "api" + (i % 7) + ".example.com", ref: ref(i) });
  }
  const t0 = Date.now();
  tr.detect(obs);
  assert.ok(Date.now() - t0 < 900, "detect took " + (Date.now() - t0) + " ms");
});
