"use strict";

// M6 unit tests: content accounting (keyed shingles, hydration blobs, meta),
// the vendor catalog, the cross-state overlap and the paywall verdict model.

const test = require("node:test");
const assert = require("node:assert");
const text = require("../../src/analyzers/content/text");
const { VENDORS, VENDOR_SELECTORS, VENDOR_GLOBALS } = require("../../src/analyzers/paywall-vendors");
const paywall = require("../../src/analyzers/paywall");
const { computeTextOverlap, advertisedAlternates } = require("../../src/engine/content-overlap");

const KEY_A = "aa".repeat(32), KEY_B = "bb".repeat(32);
const PARAS = Array.from({ length: 12 }, (_, i) => "Paragraph " + i + " tells the long story of the harbour council and its budget for the coming year " + i + ".");

test("raw HTML blocks exclude scripts/styles/templates and count <noscript> apart", () => {
  const h = "<html><head><style>p{}</style></head><body><p>One two three four five six seven eight nine</p><script>var p = '<p>not text at all here today really</p>';</script><template><p>template words never shown to anyone here</p></template><noscript><p>Please enable JavaScript to read this article now</p></noscript><li>list item with several words in it</li></body></html>";
  const b = text.htmlBlocks(h);
  assert.deepStrictEqual(b.blocks.map((x) => x.tag), ["p", "li"]);
  assert.strictEqual(b.noscript.length, 1);
  const r = text.analyzeHtml(h, { key: KEY_A });
  assert.strictEqual(r.out.text.blocks, 2);
  assert.ok(r.out.text.noscriptWords >= 8);
  assert.ok(!JSON.stringify(r.out).includes("seven eight"), "no text in the journaled output");
});

test("shingles are keyed per run: same key matches, different keys never do", () => {
  const h = "<body>" + PARAS.map((p) => "<p>" + p + "</p>").join("") + "</body>";
  const a1 = text.analyzeHtml(h, { key: KEY_A }).mem.shingles, a2 = text.analyzeHtml(h, { key: KEY_A }).mem.shingles, b = text.analyzeHtml(h, { key: KEY_B }).mem.shingles;
  assert.ok(a1.size > 30, String(a1.size));
  assert.strictEqual(text.overlap(a1, a2), a1.size);
  assert.strictEqual(text.overlap(a1, b), 0);
  for (const s of a1) assert.match(s, /^[0-9a-f]{12}$/);
  // Case / whitespace / entity normalization.
  const v = text.analyzeHtml("<body><p>" + PARAS[0].toUpperCase().replace(/ /g, "&nbsp; ") + "</p></body>", { key: KEY_A }).mem.shingles;
  const w = text.analyzeHtml("<body><p>" + PARAS[0] + "</p></body>", { key: KEY_A }).mem.shingles;
  assert.strictEqual(text.overlap(v, w), w.size);
});

test("hydration blobs: prose, access keys (bool/num/enum only), secret-named keys skipped", () => {
  const next = { props: { pageProps: { isSubscriber: false, viewsLeft: 2, accessToken: "x".repeat(40), userPlan: "premium", body: PARAS.join(" "), meter: { count: 4, label: "free tier for everyone this month" } } } };
  const h = '<body><p>' + PARAS[0] + '</p><script id="__NEXT_DATA__" type="application/json">' + JSON.stringify(next) + "</script>" +
    "<script>window.__INITIAL_STATE__ = " + JSON.stringify({ user: { isLoggedIn: false } }) + ";</script>" +
    "<script>window._preloads = JSON.parse(" + JSON.stringify(JSON.stringify({ isPaid: true })) + ")</script></body>";
  const r = text.analyzeHtml(h, { key: KEY_A });
  const nd = r.out.hydration.find((x) => x.name === "__NEXT_DATA__");
  assert.ok(nd.parsed && nd.proseWords > 100);
  const paths = nd.keys.map((k) => k.path + "=" + k.value);
  assert.ok(paths.includes("props.pageProps.isSubscriber=false"));
  assert.ok(paths.includes("props.pageProps.viewsLeft=2"));
  assert.ok(paths.includes("props.pageProps.userPlan=premium"));
  assert.ok(paths.includes("pageProps.meter.count=4") || paths.some((p) => /meter\.count=4$/.test(p)), paths.join(","));
  assert.ok(!paths.some((p) => /accessToken/.test(p)), "secret-named keys are never recorded");
  assert.ok(r.out.hydration.find((x) => x.name === "__INITIAL_STATE__").keys.some((k) => k.path === "user.isLoggedIn" && k.value === false));
  assert.ok(r.out.hydration.find((x) => /_preloads/.test(x.name)).keys.some((k) => k.path === "isPaid" && k.value === true));
  assert.ok(text.overlap(r.mem.hydrationShingles, r.mem.shingles) > 0, "hydration prose overlaps the visible paragraph");
});

test("encrypted delivery, meta signals, JSON-LD articleBody, alternates and feeds", () => {
  const b64 = Buffer.from("x".repeat(3000)).toString("base64");
  const h = '<head><meta name="robots" content="noarchive, max-snippet:50"><meta property="article:content_tier" content="locked"><link rel="amphtml" href="/a.amp"><link rel="alternate" type="application/rss+xml" href="/feed"></head><body>' +
    '<script type="application/json" cryptokeys>{"k":1}</script><section subscriptions-section="content" encrypted>' + b64 + '</section><img src="data:image/png;base64,' + b64 + '">' +
    '<script type="application/ld+json">' + JSON.stringify({ "@graph": [{ "@type": "NewsArticle", isAccessibleForFree: "False", articleBody: PARAS.join(" "), hasPart: [{ "@type": "WebPageElement", isAccessibleForFree: false, cssSelector: ".paywall" }] }] }) + "</script></body>";
  const r = text.analyzeHtml(h, { key: KEY_A });
  assert.strictEqual(r.out.encrypted.ampCryptokeys, true);
  assert.strictEqual(r.out.encrypted.ampEncryptedSections, 1);
  assert.strictEqual(r.out.encrypted.base64Runs, 1, "data: URIs are not counted");
  assert.strictEqual(r.out.meta.robots, "noarchive, max-snippet:50");
  assert.strictEqual(r.out.meta.contentTier, "locked");
  assert.deepStrictEqual(r.out.alternates.map((a) => a.kind), ["amp", "feed"]);
  assert.ok(!JSON.stringify(r.out).includes("/a.amp"), "alternate URLs stay in memory");
  assert.deepStrictEqual(r.mem.alternates.map((a) => a.href), ["/a.amp", "/feed"]);
  assert.ok(r.out.jsonld[0].articleBodyWords > 100 && r.out.jsonld[0].hasPart[0].cssSelector === ".paywall");
  const f = text.analyzeHtml(text.feedToHtml("<rss><item><description><![CDATA[<p>" + PARAS[1] + "</p>]]></description></item><item><description>" + PARAS[2] + "</description></item></rss>"), { key: KEY_A });
  assert.strictEqual(f.out.text.blocks, 2);
});

test("JSON responses: prose and meter keys", () => {
  const r = text.analyzeJson(JSON.stringify({ data: { article: { html: "<p>" + PARAS[3] + "</p>" }, meter: { viewsRemaining: 1, isMetered: true } } }), { key: KEY_A });
  assert.ok(r.out.parsed && r.out.proseStrings === 1);
  assert.deepStrictEqual(r.out.keys.map((k) => k.path), ["data.meter.viewsRemaining", "data.meter.isMetered"]);
});

test("vendor catalog: well-formed, ~35+ entries, selectors/globals deduplicated, regexes fast", () => {
  assert.ok(VENDORS.length >= 35);
  const ids = new Set();
  for (const v of VENDORS) {
    assert.ok(v.id && v.name && v.kind, JSON.stringify(v));
    assert.ok(!ids.has(v.id)); ids.add(v.id);
    assert.ok(["hosts", "endpoints", "globals", "cookies", "storage", "dom", "html"].some((k) => v[k]), v.id + " has a signal");
    const big = "a".repeat(200000) + "." + "-".repeat(200000);
    for (const k of ["hosts", "endpoints", "cookies", "storage", "html"]) if (v[k]) { const t0 = Date.now(); v[k].test(big); assert.ok(Date.now() - t0 < 50, v.id + "." + k + " is slow"); }
  }
  assert.strictEqual(new Set(VENDOR_SELECTORS).size, VENDOR_SELECTORS.length);
  assert.ok(VENDOR_GLOBALS.includes("tp") && VENDOR_GLOBALS.includes("Zephr") === false || VENDOR_GLOBALS.includes("zephrBrowser"));
});

// ---- synthetic bundle helpers -------------------------------------------
function pass(label, o) {
  const x = o || {};
  const doc = { requestId: "D" + label, url: "https://news.example/a", method: "GET", isDocument: true, status: 200, step: 1, respHeaders: x.docHeaders || {}, reqHeaders: {}, cookiesSent: x.cookiesSent || [], content: x.docContent || { kind: "html", text: { words: 400 }, hydration: [], jsonld: x.jsonld || [], meta: {}, encrypted: { base64Runs: 0 }, vendorMarkers: [] } };
  return { label, evidence: {
    label, reachable: true, status: 200, requestedUrl: "https://news.example/a",
    requests: [doc].concat(x.requests || []),
    dom: { ok: true, authUi: { counts: x.loggedIn ? { logout: 1 } : { login: 1, subscribe: 1 } }, paywall: { indicatorHits: x.tokens || {} }, jsonld: [] },
    loads: (x.loads || [{ step: 1 }]).map((l) => Object.assign({ ok: true, words: 400, overlays: 0, blurred: 0, document: { requestId: doc.requestId, status: 200 } }, l)),
    text: x.text || [{ step: 1, ok: true, words: { all: 400, VISIBLE: 400 }, reasons: {}, cssSelectorMatches: x.matches || [] }],
    mutationsByLoad: x.mutations || [], vendorProbe: x.vendorProbe || [],
    storage: { snapshots: x.snapshots || [], cookies: x.cookies || [], keysWritten: [] },
  } };
}
function bundleOf(passes, overlap, extra) { return Object.assign({ passes, content: { overlap, leakChannels: [] }, scan: { sessionPresent: true } }, extra || {}); }
const claim = (r, id) => r.facts.paywall.claims.find((c) => c.id === id);
const ovLoad = (o) => ({ step: 1, visible: { shingles: o.vis, overlapRef: o.visRef }, dom: { shingles: o.dom, overlapRef: o.domRef, notVisible: o.domNV || 0 }, rawHtml: { requestId: "D", shingles: o.raw, overlapRef: o.rawRef, notVisible: o.rawNV || 0 }, hydration: { shingles: 0, overlapRef: 0, notVisible: 0 }, jsonld: { shingles: 0, overlapRef: 0, notVisible: 0 }, noscript: { shingles: 0, overlapRef: 0, notVisible: 0 } });

test("vendor: one signal class INFERRED, two independent classes CONFIRMED", () => {
  const tpReq = { requestId: "R1", url: "https://cdn.tinypass.com/api/tinypass.min.js", method: "GET", status: 200, step: 1, respHeaders: {} };
  const one = paywall.detectVendors([pass("guest-primary", { requests: [tpReq] })]);
  assert.strictEqual(one.find((v) => v.id === "piano").status, "INFERRED");
  const two = paywall.detectVendors([pass("guest-primary", { requests: [tpReq], vendorProbe: [{ step: 1, globals: ["tp"], dom: {} }] })]);
  const p = two.find((v) => v.id === "piano");
  assert.strictEqual(p.status, "CONFIRMED");
  assert.deepStrictEqual(Object.keys(p.classes).sort(), ["global", "network"]);
  // Host + endpoint on the same request are ONE (network) class.
  const same = paywall.detectVendors([pass("g", { requests: [{ requestId: "R2", url: "https://zephr.com/zephr/decision-engine", method: "POST", status: 200, step: 1, respHeaders: {} }] })]);
  assert.strictEqual(same.find((v) => v.id === "zephr").status, "INFERRED");
});

test("verdicts with a subscriber reference: client-side gated + leak CONFIRMED; C8 UNKNOWN", () => {
  const walled = { text: [{ step: 1, ok: true, words: { all: 400, VISIBLE: 40, HIDDEN_CSS: 360 }, reasons: { "HIDDEN_CSS:display:none": 360 }, cssSelectorMatches: [{ selector: ".paywall", matches: 1, words: 360 }] }], loads: [{ step: 1, overlays: 1 }] };
  const jsonld = [{ parsed: true, type: "NewsArticle", isAccessibleForFree: false, hasPart: [{ isAccessibleForFree: false, cssSelector: ".paywall" }] }];
  const s = pass("session", { loggedIn: true }), g = pass("guest", Object.assign({ jsonld }, walled));
  const ov = { reference: { label: "session", loginVerdict: "logged-in", shingles: 300, usable: true }, passes: [
    { label: "session", loads: [ovLoad({ vis: 300, visRef: 300, dom: 300, domRef: 300, raw: 300, rawRef: 300 })], apis: [] },
    { label: "guest", loads: [ovLoad({ vis: 30, visRef: 30, dom: 300, domRef: 300, raw: 300, rawRef: 300 })], apis: [] }] };
  const r = paywall.run({ bundle: bundleOf([s, g], ov) });
  assert.strictEqual(claim(r, "C1").status, "CONFIRMED");
  assert.strictEqual(claim(r, "C4").value, "client-side gated");
  assert.strictEqual(claim(r, "C4").status, "CONFIRMED");
  assert.strictEqual(claim(r, "C5").status, "CONFIRMED");
  assert.match(claim(r, "C5").value, /^100% .* raw server HTML/);
  assert.strictEqual(claim(r, "C6").status, "CONFIRMED");
  assert.strictEqual(claim(r, "C8").status, "UNKNOWN");
  const f = r.findings.find((x) => x.rule === "paywall.claim.C5");
  assert.strictEqual(f.severity, "high");
  assert.strictEqual(r.findings.find((x) => x.rule === "paywall.claim.C8").confidence, "unknown");
  // Server-side enforcement: the guest gets only the teaser everywhere.
  const ov2 = JSON.parse(JSON.stringify(ov)); ov2.passes[1].loads = [ovLoad({ vis: 30, visRef: 30, dom: 30, domRef: 30, raw: 30, rawRef: 30 })];
  const r2 = paywall.run({ bundle: bundleOf([s, g], ov2) });
  assert.strictEqual(claim(r2, "C4").value, "server-side enforced");
  assert.match(claim(r2, "C5").value, /^no leak observed/);
});

test("without a subscriber reference leak/enforcement claims are capped at INFERRED", () => {
  const g = pass("guest-primary", { text: [{ step: 1, ok: true, words: { all: 400, VISIBLE: 40, HIDDEN_CSS: 360 }, reasons: {} }], loads: [{ step: 1, overlays: 1 }] });
  const ov = { reference: null, passes: [{ label: "guest-primary", loads: [ovLoad({ vis: 30, visRef: null, dom: 300, domRef: null, domNV: 270, raw: 300, rawRef: null, rawNV: 270 })], apis: [] }] };
  const r = paywall.run({ bundle: bundleOf([g], ov, { scan: { sessionPresent: false } }) });
  assert.strictEqual(claim(r, "C4").value, "client-side gated");
  assert.strictEqual(claim(r, "C4").status, "INFERRED");
  assert.strictEqual(claim(r, "C5").status, "INFERRED");
  assert.match(claim(r, "C5").reason, /capped at INFERRED/);
  assert.strictEqual(claim(r, "C7").status, "UNKNOWN");
});

test("structured data contradictions and caching risk", () => {
  const jsonld = [{ parsed: true, type: "NewsArticle", isAccessibleForFree: false, hasPart: [{ isAccessibleForFree: false, cssSelector: ".nope" }] }];
  const g = pass("guest", { jsonld, matches: [{ selector: ".nope", matches: 0, words: 0 }], loads: [{ step: 1, overlays: 1 }] });
  const s = pass("session", { loggedIn: true, docHeaders: { "cache-control": "public, s-maxage=300", "cf-cache-status": "HIT" } });
  const ov = { reference: { label: "session", loginVerdict: "logged-in", shingles: 300, usable: true }, passes: [
    { label: "session", loads: [ovLoad({ vis: 300, visRef: 300, dom: 300, domRef: 300, raw: 300, rawRef: 300 })], apis: [] },
    { label: "guest", loads: [ovLoad({ vis: 30, visRef: 30, dom: 30, domRef: 30, raw: 30, rawRef: 30 })], apis: [] }] };
  const r = paywall.run({ bundle: bundleOf([s, g], ov) });
  assert.strictEqual(claim(r, "C6").status, "CONTRADICTED");
  assert.match(claim(r, "C6").value, /matches no element: \.nope/);
  assert.strictEqual(claim(r, "C7").status, "CONFIRMED");
  assert.deepStrictEqual(paywall.cacheVerdict({ respHeaders: { "cache-control": "private, max-age=0" } }).sharedCacheable, false);
  assert.strictEqual(paywall.cacheVerdict({ respHeaders: { "cache-control": "max-age=60", vary: "Accept-Encoding, Cookie" } }).varyCookie, true);
});

test("cross-state overlap: reference = logged-in session's visible text; counts only", () => {
  const S = (xs) => new Set(xs);
  const passes = [pass("session", { loggedIn: true }), pass("guest")];
  const raws = [
    { raw: { text: { loads: [{ step: 1, visible: S(["a", "b", "c", "d"]), all: S(["a", "b", "c", "d"]) }], bodies: new Map([["Dsession", { isDocument: true, step: 1, shingles: S(["a", "b", "c", "d"]), hydrationShingles: S([]), jsonldShingles: S([]), noscriptShingles: S([]), alternates: [] }]]) } } },
    { raw: { text: { loads: [{ step: 1, visible: S(["a"]), all: S(["a", "b", "c"]) }], bodies: new Map([["Dguest", { isDocument: true, step: 1, shingles: S(["a", "b", "c", "d"]), hydrationShingles: S(["d"]), jsonldShingles: S([]), noscriptShingles: S([]), alternates: [{ kind: "amp", href: "/x.amp" }], baseUrl: "https://news.example/a" }], ["api1", { isDocument: false, step: 1, shingles: S(["c", "d", "z"]) }]]) } } },
  ];
  const o = computeTextOverlap(passes, raws);
  assert.deepStrictEqual(o.reference, { label: "session", loginVerdict: "logged-in", shingles: 4, usable: true });
  const gl = o.passes[1].loads[0];
  assert.deepStrictEqual([gl.visible.overlapRef, gl.dom.overlapRef, gl.dom.notVisible, gl.rawHtml.overlapRef, gl.rawHtml.notVisible, gl.hydration.overlapRef], [1, 3, 2, 4, 3, 1]);
  assert.deepStrictEqual(o.passes[1].apis.map((a) => [a.requestId, a.overlapRef]), [["api1", 2]]);
  assert.ok(!/"[a-z]"/.test(JSON.stringify(o).replace(/"(label|step|requestId|loginVerdict)":"[^"]*"/g, "")), "no shingle values in the output");
  assert.deepStrictEqual(advertisedAlternates(passes[1], raws[1]), [{ kind: "amp", url: "https://news.example/x.amp" }]);
});
