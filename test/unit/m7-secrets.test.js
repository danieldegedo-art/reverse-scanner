"use strict";

// M7 unit tests: secret catalog + scoring model, ReDoS bounds, offline
// checksums, AWS account derivation + honeytoken labelling, JWT analyzer,
// bounded decoders (and scrubbing of the encoded form), provenance, the
// tokenizer + extractors, retire.js matching, source-map inventory and the
// static analyzer. Every secret-shaped fixture is assembled at runtime.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const crypto = require("crypto");
const S = require("../../src/analyzers/secrets/patterns");
const { COMPILED } = require("../../src/analyzers/secrets/engine");
const K = require("../../src/analyzers/secrets/checks");
const { analyzeJwt } = require("../../src/analyzers/secrets/jwt");
const { tokenize } = require("../../src/analyzers/js/tokenizer");
const { extract } = require("../../src/analyzers/js/extractors");
const retire = require("../../src/analyzers/js/retire");
const { inventory } = require("../../src/analyzers/js/sourcemap-inventory");
const { runTask } = require("../../src/workers/tasks");
const secretsAnalyzer = require("../../src/analyzers/secrets");
const staticAnalyzer = require("../../src/analyzers/static");

const J = (...p) => p.join("");
const RND = (seed, n, alpha) => { const b = crypto.createHash("sha512").update(seed).digest(); let o = ""; for (let i = 0; o.length < n; i++) o += alpha[(b[i % b.length] + i) % alpha.length]; return o; };
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

test("catalog: ~140 rules, unique ids, all compile, every rule has prefilter keywords", () => {
  assert.ok(COMPILED.length >= 135, String(COMPILED.length));
  assert.strictEqual(new Set(COMPILED.map((r) => r.id)).size, COMPILED.length);
  for (const r of COMPILED) assert.ok((r.kw && r.kw.length) || (r.kwi && r.kwi.length), r.id + " has keywords");
});

test("ReDoS: every catalog regex finishes a 1 MB adversarial string in < 50 ms", () => {
  const M = 1024 * 1024;
  const slow = [];
  for (const r of COMPILED) {
    const kw = (r.kw && r.kw[0]) || (r.kwi && r.kwi[0]) || "";
    const advs = ["a", "A", "0", "-", "aA0_", "a=", "f", "/+"].map((c) => c.repeat(Math.ceil(M / c.length)).slice(0, M)).concat([(kw + "a").repeat(Math.ceil(M / (kw.length + 1))).slice(0, M)]);
    for (const s of advs) {
      const re = new RegExp(r.re, "g");
      const t0 = process.hrtime.bigint();
      let n = 0, m; while ((m = re.exec(s)) && n++ < 10) if (!m[0].length) re.lastIndex++;
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      if (ms > 50) slow.push(r.id + " " + Math.round(ms) + "ms on " + JSON.stringify(s.slice(0, 8)));
    }
  }
  assert.deepStrictEqual(slow, []);
});

test("scoring: checksums, entropy, placeholders, known examples, mode, public-by-design", () => {
  // GitHub token checksum (worked example from the base62-token README, assembled).
  const good = J("gh", "p_", "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ", "0mLq17");
  assert.ok(K.githubChecksumOk(good));
  assert.ok(!K.githubChecksumOk(good.slice(0, -1) + "8"));
  const g = S.scanText('t="' + good + '"', "a.js")[0];
  assert.strictEqual(g.patternId, "github_token"); assert.strictEqual(g.confidence, "confirmed"); assert.ok(g.checks.includes("CRC32 checksum ok"));
  const bad = S.scanText('t="' + good.slice(0, -1) + "8" + '"', "a.js")[0];
  assert.strictEqual(bad.confidence, "informational"); assert.ok(bad.tags.includes("checksum-failed"));
  // Live vs test mode; public by design.
  const live = J("sk", "_live_", RND("a", 26, ALNUM)), tst = J("sk", "_test_", RND("b", 26, ALNUM)), pub = J("pk", "_live_", RND("c", 24, ALNUM));
  const f = S.scanText('a="' + live + '";b="' + tst + '";c="' + pub + '";', "x.js");
  const by = (id) => f.find((x) => x.patternId === id);
  assert.strictEqual(by("stripe_secret_key").severity, "critical");
  assert.strictEqual(by("stripe_secret_key").masked, "sk_live_… (len=" + live.length + ")", "structural prefix + length only");
  assert.strictEqual(by("stripe_secret_test").severity, "medium"); assert.strictEqual(by("stripe_secret_test").mode, "test");
  assert.strictEqual(by("stripe_publishable_key").confidence, "informational"); assert.strictEqual(by("stripe_publishable_key").severity, "info");
  // Placeholders / documentation keys / low entropy are suppressed and counted.
  const stats = {};
  const sup = S.scanText(['x="' + J("sk", "_test_", "4eC39HqLyjWDarjtT1zdp7dc") + '"', 'k="' + J("AKIA", "IOSFODNN7", "EXAMPLE") + '"', 'password: "changeme"', 'api_key: "your_api_key_here"', 'secret: "aaaaaaaaaaaaaaaaaaaa"'].join("\n"), "d.js", { stats });
  assert.deepStrictEqual(sup.map((x) => x.patternId), []);
  assert.ok(stats.suppressed >= 4, JSON.stringify(stats));
  assert.ok(stats.suppressedBy["known public example"] >= 1, JSON.stringify(stats.suppressedBy));
});

test("AWS: offline account-ID derivation and honeytoken labelling", () => {
  // Build a key id whose bits 7..46 encode a known canary account.
  const acct = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "vendor", "honeytokens", "aws-canary-accounts.json"), "utf-8")).thinkst[0];
  const v = (BigInt(acct) << 7n) | 0x15n;
  let bits = v.toString(2).padStart(48, "0") + "0".repeat(32);
  let id = ""; for (let i = 0; i < 80; i += 5) id += B32[parseInt(bits.slice(i, i + 5), 2)];
  const key = J("AS", "IA", id);
  assert.strictEqual(K.awsAccountId(key), acct);
  const h = S.scanText('k="' + key + '"', "c.js").find((x) => x.patternId === "aws_temp_key_id");
  assert.ok(h && h.aws.honeytoken === "Thinkst canarytoken", JSON.stringify(h));
  assert.ok(h.tags.some((t) => /honeytoken/.test(t)));
  assert.ok(!JSON.stringify(h).includes(acct), "account id masked");
});

test("JWT analyzer: structure only, flags, Supabase roles", () => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const t1 = b64({ alg: "none", typ: "JWT" }) + "." + b64({ sub: "user-42", email: "a@b.c", role: "subscriber", plan: "pro", iat: now }) + ".";
  const j = analyzeJwt(t1);
  assert.ok(j.flags.some((f) => /unsigned/.test(f)) && j.flags.some((f) => /non-expiring/.test(f)) && j.flags.some((f) => /PII claim.*email/.test(f)));
  assert.deepStrictEqual(j.values, { role: "subscriber", plan: "pro" });
  assert.ok(!JSON.stringify(j).includes("user-42") && !JSON.stringify(j).includes("a@b.c"), "no subject / e-mail values");
  const sr = b64({ alg: "HS256", typ: "JWT" }) + "." + b64({ iss: "supabase", ref: "abcd", role: "service_role", iat: now, exp: now + 86400 * 365 * 5 }) + "." + RND("sig", 43, ALNUM);
  const h = S.scanText('k="' + sr + '"', "s.js").find((x) => x.patternId === "jwt");
  assert.strictEqual(h.severity, "critical");
  assert.ok(h.jwt.flags.some((f) => /service_role/.test(f)) && h.jwt.flags.some((f) => /very long-lived/.test(f)));
});

test("decoders: atob / concat / fromCharCode / reverse recover secrets; stored copy scrubs the encoded form", () => {
  const key = J("sk", "_live_", RND("dec", 26, ALNUM));
  const b = Buffer.from(key).toString("base64");
  const src = 'var a=atob("' + b + '");var c=String.fromCharCode(' + Array.from(J("rk", "_live_", RND("fcc", 26, ALNUM))).map((x) => x.charCodeAt(0)).join(",") + ');';
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rs-m7-"));
  const r = runTask({ op: "body", text: src, mime: "application/javascript", url: "https://a.test/app.js", label: "app.js", kind: "body", storeRoot: root });
  const ids = r.hits.map((h) => h.decodedVia);
  assert.ok(ids.includes("base64") && ids.includes("fromCharCode"), JSON.stringify(r.hits));
  assert.ok(r.hits.every((h) => h.tags.includes("obfuscated-in-client")));
  assert.ok(r.stored);
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
  const stored = walk(root).map((f) => { const buf = fs.readFileSync(f); try { return zlib.gunzipSync(buf).toString(); } catch (e) { return buf.toString(); } }).join("\n");
  assert.ok(!stored.includes(b) && !stored.includes(key), "neither the base64 form nor the key are stored");
  assert.ok(stored.includes("[[RS:R:"), "scrub marker present");
});

test("provenance: own session credential -> info; third-party public keys dropped", () => {
  const tok = J("eyJ", Buffer.from(JSON.stringify({ alg: "HS256" })).toString("base64url").slice(3), ".", Buffer.from(JSON.stringify({ sub: "x", exp: 9999999999 })).toString("base64url"), ".", RND("s", 43, ALNUM));
  const jwtHit = S.scanText('localStorage.setItem("t","' + tok + '")', "[session] storage write localStorage[t]")[0];
  const pk = S.scanText('k="' + J("pk", "_live_", RND("p3", 24, ALNUM)) + '"', "[session] https://js.vendor-cdn.example/v3.js")[0];
  const sk = S.scanText('k="' + J("sk", "_live_", RND("s3", 26, ALNUM)) + '"', "[session] https://js.vendor-cdn.example/v3.js")[0];
  const pass = (label, hits, own) => ({ label, evidence: { secretHits: hits, ownCreds: own || [], requests: [] } });
  const bundle = { scan: { target: "https://news.example.com/a", config: null }, passes: [pass("session", [jwtHit, pk, sk], [{ fp: jwtHit.fp, where: "localStorage[t]" }]), pass("guest", [])], sourceMaps: { hits: [] } };
  const r = secretsAnalyzer.run({ bundle });
  const j = r.facts.secrets.find((x) => x.patternId === "jwt");
  assert.strictEqual(j.severity, "info"); assert.match(j.provenance, /own session credential \(localStorage\[t\]\)/);
  assert.ok(j.tags.includes("readable by page scripts (XSS-exfiltratable)"));
  assert.ok(!r.facts.secrets.some((x) => x.patternId === "stripe_publishable_key"), "3P public key dropped");
  assert.strictEqual(r.facts.secretStats.droppedThirdPartyPublic, 1);
  assert.match(r.facts.secrets.find((x) => x.patternId === "stripe_secret_key").provenance, /^third-party script/);
});

test("tokenizer: strings, templates (nested ${}), comments, regex literals", () => {
  const t = tokenize('var a="x\\u0041", r=/a"b/g, d=1/2/3; // TODO c\nlet u=`/api/${id}/x?${f ? "y" : `n${z}`}`; /* c2 */');
  assert.deepStrictEqual(t.literals.map((l) => l.v), ["x\\u0041", "y", "n{EXPR}", "/api/{EXPR}/x?{EXPR}"]);
  assert.deepStrictEqual(t.comments.map((c) => c.v.trim()), ["TODO c", "c2"]);
});

test("extractors: endpoints, GraphQL, routes, env, flags, infra, buckets, e-mails, comments, debug, admin, gating, libs, manifests", () => {
  const src = 'fetch("/api/v1/users/"+id+"/entitlements");axios.post("https://api.shop.example.io/v2/checkout",d);' +
    'const Q=gql`mutation RedeemCoupon { redeem { ok } }`;const routes=[{path:"/admin/users",component:A}];' +
    'const e={NEXT_PUBLIC_API_URL:"https://api.int.corp/x",NEXT_PUBLIC_ADMIN_TOKEN_SECRET:"z"};useFlag("paywall-meter-v2");' +
    'var b="https://media-bucket.s3.amazonaws.com/a.png";var ip="10.1.2.3";var m="support-team@shop.example.io";' +
    '/* FIXME remove before launch */ if(user.isSubscriber||entitlements.includes("pro")){} localStorage.getItem("meter_views");' +
    'var cfg={debug:true};/*! lodash v4.17.15 */__webpack_require__.p="/static/";var c="js/"+({7:"a1b2c3",9:"d4e5f6"}[e]||e)+".chunk.js";';
  const r = extract(src, tokenize(src));
  assert.ok(r.endpoints.some((e) => e.url === "/api/v1/users/{EXPR}/entitlements" && e.tags.includes("paywall/billing")));
  assert.ok(r.endpoints.some((e) => e.method === "POST" && /checkout/.test(e.url)));
  assert.deepStrictEqual(r.graphql.ops.map((o) => [o.type, o.name, o.entitlement]), [["mutation", "RedeemCoupon", true]]);
  assert.ok(r.routes.includes("/admin/users") && r.admin.length >= 1);
  assert.ok(r.config.dangerous.includes("NEXT_PUBLIC_ADMIN_TOKEN_SECRET"));
  assert.ok(r.flags.some((f) => f.name === "paywall-meter-v2" && f.paywall));
  assert.ok(r.infra.internal.includes("api.int.corp") && r.infra.ips.includes("10.1.2.3"));
  assert.deepStrictEqual(r.buckets, [{ provider: "S3", name: "media-bucket" }]);
  assert.deepStrictEqual(r.emails, ["s***@shop.example.io"]);
  assert.ok(r.comments.some((c) => c.tag === "FIXME"));
  assert.ok(r.debug.includes("debug flag set to true"));
  assert.ok(r.gating.counts["entitlement property read"] && r.gating.counts["entitlement list check"] && r.gating.counts["meter counter in localStorage"]);
  assert.ok(r.libs.some((l) => l.name === "lodash" && l.version === "4.17.15"));
  assert.deepStrictEqual(r.manifest.chunks, ["js/a1b2c3.chunk.js", "js/d4e5f6.chunk.js"]);
  assert.strictEqual(r.manifest.publicPath, "/static/");
});

test("retire.js: pinned DB, version detection, vulnerable ranges", () => {
  const info = retire.dbInfo();
  assert.ok(info.loaded && info.libraries > 50 && /^\d{4}-\d{2}-\d{2}$/.test(info.fetched));
  const d = retire.detect({ url: "https://cdn.x.test/js/jquery-1.8.1.min.js", content: "/*! jQuery v1.8.1 | (c) */" });
  assert.deepStrictEqual(d.map((x) => x.name + "@" + x.version), ["jquery@1.8.1"]);
  assert.ok(retire.vulnsFor("jquery", "1.8.1").some((v) => v.cve.includes("CVE-2020-11023")));
  assert.strictEqual(retire.vulnsFor("jquery", "3.7.1").length, 0);
  assert.ok(retire.cmpVersion("1.10.0", "1.9.9") > 0 && retire.cmpVersion("3.5.0-beta", "3.5.0") < 0);
});

test("source-map inventory: tree, exact package versions, masked developer paths", () => {
  const inv = inventory(["webpack://app/./src/paywall/gate.ts", "webpack://app/./src/api/client.ts", "webpack://app/./node_modules/.pnpm/lodash@4.17.15/node_modules/lodash/lodash.js",
    "webpack://app/../.yarn/cache/jquery-npm-1.8.1-abc/node_modules/jquery/dist/jquery.js", "/Users/jdoe/work/app/src/index.tsx", "webpack://app/./packages/ui-kit/button.tsx"], []);
  assert.strictEqual(inv.firstPartyFiles, 4);
  assert.ok(inv.packages.some((p) => p.name === "lodash" && p.version === "4.17.15"));
  assert.ok(inv.packages.some((p) => p.name === "jquery" && p.version === "1.8.1"));
  assert.deepStrictEqual(inv.devPaths, ["/Users/j***e/"]);
  assert.ok(inv.monorepo.includes("packages/ui-kit"));
  assert.ok(inv.vulnerable.some((v) => v.name === "jquery"));
  assert.ok(inv.exts.ts === 2 && inv.frameworks.includes("TypeScript"));
});

test("static analyzer: findings for vulnerable libs, secret-named env keys, exposed sources, internal infra, gating", () => {
  const src = '/*! jQuery v1.8.1 */ var e={NEXT_PUBLIC_SERVICE_ROLE_KEY:1}; var h="http://staging.api.example.io/x"; if(u.isPremium){}';
  const r = runTask({ op: "body", text: src, mime: "application/javascript", url: "https://news.example.com/app.js", label: "app.js", kind: "body" });
  const bundle = { scan: { target: "https://news.example.com/a", config: null }, passes: [{ label: "guest-primary", evidence: { requests: [{ requestId: "1", url: "https://news.example.com/app.js", static: r.static, bodySha256: r.sha256 }], inlineStatic: [], libProbe: [] } }],
    sourceMaps: { results: [{ url: "https://news.example.com/app.js.map", sourceCount: 3, withContent: 3, inventory: inventory(["src/a.ts", "src/b.ts", "/home/dev1/x.ts"], []) }] }, chunks: { fetched: [] } };
  const out = staticAnalyzer.run({ bundle });
  const rules = out.findings.map((f) => f.rule);
  for (const want of ["static.vulnerable-library", "static.public-env-secret-name", "static.sourcemap-sources", "static.dev-paths", "static.internal-infra", "static.client-access-checks"]) assert.ok(rules.includes(want), want + " in " + rules.join(","));
  assert.ok(out.findings.find((f) => f.rule === "static.vulnerable-library").refs.length > 0);
});

test("prefilter keeps a 20 MB bundle to roughly one pass", () => {
  const chunk = 'function a(b){return b.map(function(c){return c*2})}var x="' + RND("p", 40, ALNUM) + '";';
  const big = chunk.repeat(Math.ceil((20 * 1024 * 1024) / chunk.length));
  const t0 = Date.now();
  S.scanText(big, "big.js", {});
  assert.ok(Date.now() - t0 < 15000, "took " + (Date.now() - t0) + " ms");
});
