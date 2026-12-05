"use strict";

// API contract decoder (v3 M3). From what the page itself called (all passes
// except leak channels) plus endpoints found in first-party code, decode the
// backend's API contract: operations (canonical identity, schema-gated path
// templates), request / response schemas per status (from value-free shapes),
// API style, authentication and its enforcement, pagination, rate limits,
// error envelopes, versioning, caching / idempotency. Output: facts.api
// (value-free operations; OpenAPI 3.1 and .d.ts are rendered from it) and
// knowledge-graph claims.

const { endpointKey, templatePath, templatizeObserved } = require("../model/ids");
const { mergeShapes, shapeHash } = require("../protocols/shapes");
const C = require("../api/contract");
const { passRole, isLeakPass } = require("../model/evidence");
const { parseUrl, makeFirstParty } = require("./derive");

const MAX_OPS = 2000;
const MAX_SAMPLES_PER_OP = 200;
const API_TYPE = /^(xhr|fetch|eventsource|websocket|other|preflight|ping)$/;
const API_PATH = /\/(api|graphql|gql|rest|rpc|trpc|v\d+|odata|_next\/data|wp-json)(\/|$)|\.json($|\?)/i;

function sampleOf(p, r, bundle) {
  const u = parseUrl(r.url);
  if (!u || !/^https?:$/.test(u.protocol)) return null;
  const mime = String(r.mimeType || "").toLowerCase();
  const isApi = API_TYPE.test(r.resourceType || "") || API_PATH.test(u.pathname) || /json|grpc|proto|event-stream|graphql/.test(mime);
  if (!isApi || /^(script|stylesheet|image|font|media|manifest)$/.test(r.resourceType || "")) return null;
  if (r.resourceType === "document" || /html/.test(mime)) return null;
  const role = passRole(p, bundle);
  return {
    pass: p.label, state: role.state, requestId: r.requestId,
    method: String(r.method || "GET").toUpperCase(), host: u.host.toLowerCase(), scheme: u.protocol.replace(":", ""), path: templatePath(u.pathname),
    query: Array.from(new Set(Array.from(u.searchParams.keys()))).slice(0, 40), status: r.status || null, mime,
    resourceType: r.resourceType, respShape: r.respShape && r.respShape.shape ? r.respShape.shape : null, respShapeHash: r.respShape ? r.respShape.hash : null,
    reqShape: r.reqShape && r.reqShape.shape ? r.reqShape.shape : null, reqMime: (r.reqHeaders && r.reqHeaders["content-type"]) || null,
    reqHeaderNames: (r.reqHeaderNames || []).map((h) => String(h).toLowerCase()), respHeaderNames: (r.respHeaderNames || []).map((h) => String(h).toLowerCase()),
    respHeaders: r.respHeaders || {}, cookiesSent: r.cookiesSent || [],
    authScheme: (() => { const az = r.reqHeaders && r.reqHeaders.authorization; const m = az ? /^(\S+)\s/.exec(String(az)) : null; return m ? m[1] : null; })(),
    postKeys: r.postKeys || [],
  };
}

// Path templates of an OpenAPI / Swagger document in this response.
function specRoutesOf(r) {
  const out = [];
  for (const x of (r.decoded && r.decoded.records) || []) if (x && x.kind === "openapi.paths") for (const p of x.paths || []) if (Array.isArray(p.segs) && p.segs.length && p.segs.every((s) => typeof s === "string" && !/^\[/.test(s))) out.push("/" + p.segs.join("/"));
  return out;
}

function run(view) {
  const bundle = view.bundle;
  const facts = view.facts || {};
  const target = parseUrl(bundle.scan.target);
  const fp = makeFirstParty(target ? target.hostname : "", require("../shared/codehosts").ownHostsOf(bundle));
  const samples = [];
  for (const p of bundle.passes || []) {
    if (isLeakPass(p, bundle)) continue;
    for (const r of p.evidence.requests || []) { const s = sampleOf(p, r, bundle); if (s) samples.push(s); }
  }

  // Code-attested literals (route strings in first-party JS) are never
  // merged away by schema-gated templating.
  const st = facts.static || {};
  const attested = new Set();
  for (const e of st.endpoints || []) {
    const path = (() => { try { return new URL(e.url, "https://x.invalid").pathname; } catch (x) { return null; } })();
    if (!path) continue;
    // Route words only: an ID-shaped literal in code (letters mixed with
    // digits, e.g. a featured item's id) is still a value.
    for (const seg of path.split("/")) if (seg && !/\{|\}/.test(seg) && !(/\d/.test(seg) && /[A-Za-z]/.test(seg) && seg.length >= 6 && !/^v\d+$/i.test(seg))) attested.add(seg);
  }
  // Only success bodies decide schema-gated merging: error envelopes are
  // generic (three different routes all answer a guest with the same 401).
  const merges = templatizeObserved(samples.map((s) => ({ method: s.method, host: s.host, path: s.path, shapeHash: s.status >= 200 && s.status < 300 ? s.respShapeHash : null })), { attested });

  // Route templates the client declared (Next.js router-state trees), per host.
  const hints = new Map();
  for (const p of bundle.passes || []) for (const r of p.evidence.requests || []) {
    // ... and OpenAPI / Swagger documents the page itself loaded.
    const rs = require("../model/ids").routeHintsOf((r.reqHeaders || {})["next-router-state-tree"]).concat(specRoutesOf(r));
    if (!rs.length) continue;
    const u = parseUrl(r.url); if (!u) continue;
    const h = u.host.toLowerCase();
    if (!hints.has(h)) hints.set(h, new Set());
    for (const x of rs) if (hints.get(h).size < 200) hints.get(h).add(x);
  }
  const hinted = (s) => { const hs = hints.get(s.host); const t = hs ? require("../model/ids").routeHintFor(s.path, Array.from(hs)) : null; return t ? s.method + " " + s.host + t : null; };

  // Group into operations.
  const ops = new Map();
  let droppedOps = 0;
  for (const s of samples) {
    const raw = s.method + " " + s.host + s.path;
    const key = hinted(s) || merges.get(raw) || raw;
    let op = ops.get(key);
    if (!op) {
      if (ops.size >= MAX_OPS) { droppedOps++; continue; }
      const sp = key.indexOf(" "), rest = key.slice(sp + 1), slash = rest.indexOf("/");
      op = { key, method: s.method, host: s.host, scheme: s.scheme, template: slash >= 0 ? rest.slice(slash) : "/", firstParty: fp(s.host.replace(/:\d+$/, "")), samples: [], count: 0 };
      ops.set(key, op);
    }
    op.count++;
    if (op.samples.length < MAX_SAMPLES_PER_OP) op.samples.push(s);
  }

  // Endpoints in first-party code that were never called. Code paths are
  // often fragments or relative to an API base ("/api" + "/articles"), so a
  // code path counts as observed when an observed template ends with it, or
  // contains it, on whole segments; a bare base ("/api") or the tail of
  // another code path ("/follow" of "/profiles/{x}/follow") is not an
  // operation of its own.
  const normT = (t) => String(t).replace(/\{[^}]+\}/g, "{x}").replace(/\/+$/, "") || "/";
  const observedT = Array.from(ops.values()).map((o) => normT(o.template));
  const observedMT = Array.from(ops.values()).map((o) => ({ m: o.method, t: normT(o.template) }));
  const codePaths = [];
  // AST-decoded calls first (M5: base constants resolved, methods read from
  // the request options), then the tokenizer path; the first wins on a tie.
  // A code expression inside a path: a whole segment is a parameter; one
  // glued to a word ("side_question" + suffix) stays visible as {suffix} /
  // {prefix} (it never becomes a literal letter of the name).
  const PH = "rsexprph";
  const unPlaceholder = (path) => String(path).split("/").map((seg) => (seg === PH ? "{param}" : seg.includes(PH) ? seg.replace(new RegExp("^" + PH), "{prefix}").replace(new RegExp(PH + "$"), "{suffix}").split(PH).join("{part}") : seg)).join("/");
  const ast = (facts.jsintel && facts.jsintel.endpoints) || [];
  for (const e of ast) {
    if (e.observed || !e.template || e.kind === "graphql") continue;
    const host = e.host || (target ? target.host : null);
    if (!host || (target && !fp(host.replace(/:\d+$/, "")))) continue;
    const u = parseUrl((e.scheme || (target ? target.protocol.replace(":", "") : "https")) + "://" + host + String(e.template).replace(/(\{[^}]*\})+/g, PH).replace(/\?.*$/, ""));
    if (!u) continue;
    const tpl = unPlaceholder(templatePath(u.pathname));
    codePaths.push({ e: { method: e.method && e.methodVia !== "default" ? String(e.method).replace(/\?$/, "") : "?", tags: ["ast"].concat(e.via ? [String(e.via).slice(0, 30)] : []) }, u, tpl, n: normT(tpl) });
  }
  for (const e of st.endpoints || []) {
    if (e.thirdParty) continue;
    let url = e.url;
    if (!/^(https?:)?\/\//.test(url)) url = (target ? target.origin : "https://unknown.invalid") + (url.startsWith("/") ? "" : "/") + url;
    // Adjacent expressions ("/api/v1/" + name + query) are one unknown piece.
    const u = parseUrl(url.replace(/(\{EXPR\})+/g, PH));
    if (!u) continue;
    const tpl = unPlaceholder(templatePath(u.pathname));
    codePaths.push({ e, u, tpl, n: normT(tpl) });
  }
  const segSuffix = (a, b) => a === b || a.endsWith(b) && a[a.length - b.length] === "/" || a.endsWith(b) && b.startsWith("/");
  const codeOnly = [];
  let codeOnlyDropped = 0;
  for (const c of codePaths) {
    if (c.e.observed) continue;
    const n = c.n;
    if (n === "/" || n.split("/").length < 2) continue;
    // Already observed: the same path (or the code fragment is the tail of an
    // observed path). When the code states the method, only an observed
    // operation with that method counts (DELETE /pets/{id} is not GET /pets/{id}).
    const cm = c.e.method && String(c.e.method).replace(/\?$/, "") ? String(c.e.method).replace(/\?$/, "").toUpperCase() : null;
    const seenAs = (o) => segSuffix(o, n) || o.includes(n + "/") || o.startsWith(n + "/");
    if (cm ? observedMT.some((o) => o.m === cm && seenAs(o.t)) : observedT.some(seenAs)) continue;
    if (codePaths.some((x) => x !== c && x.n !== n && segSuffix(x.n, n) && x.n.length > n.length)) continue;
    if (codeOnly.some((x) => normT(x.template) === n)) continue;
    // A code template whose parameters line up with an observed operation of
    // the same method is that operation (POST /api/v1/{param} vs POST /api/v1/pets).
    const cs = n.split("/");
    const meth = c.e.method && String(c.e.method).replace(/\?$/, "") ? String(c.e.method).replace(/\?$/, "").toUpperCase() : "GET";
    if (Array.from(ops.values()).some((o) => o.method === meth && (() => { const os = normT(o.template).split("/"); return os.length === cs.length && cs.every((x, j) => x === os[j] || x === "{x}"); })())) continue;
    const e = Object.assign({}, c.e, { method: c.e.method ? String(c.e.method).replace(/\?$/, "") || "?" : c.e.method }), u = c.u;
    // A route the client declared names a dynamic segment the code literal holds.
    const tpl = (() => { const hs = hints.get(u.host.toLowerCase()); return (hs && require("../model/ids").routeHintFor(c.tpl, Array.from(hs))) || c.tpl; })();
    if (tpl !== c.tpl && (Array.from(ops.values()).some((o) => normT(o.template) === normT(tpl)) || codeOnly.some((x) => normT(x.template) === normT(tpl)))) continue;
    if (codeOnly.length >= 5000) { codeOnlyDropped++; continue; }
    codeOnly.push({ key: (e.method && e.method !== "?" ? e.method : "GET") + " " + u.host + tpl, method: e.method && e.method !== "?" ? e.method.toUpperCase() : "GET", host: u.host, scheme: u.protocol.replace(":", ""), template: tpl, firstParty: true, codeOnly: true, count: 0, samples: [], tags: (e.tags || []).slice(0, 6) });
  }

  // Per operation contract.
  const out = [];
  for (const op of Array.from(ops.values()).concat(codeOnly)) {
    const ss = op.samples;
    const styles = Array.from(new Set(ss.map((s) => C.apiStyle(s).style)));
    const responses = {};
    for (const s of ss) {
      const k = String(s.status || "unknown");
      const r = responses[k] || (responses[k] = { count: 0, states: [], mime: s.mime || null, shape: null });
      r.count++;
      if (!r.states.includes(s.state)) r.states.push(s.state);
      if (s.respShape) r.shape = mergeShapes(r.shape, s.respShape);
    }
    for (const r of Object.values(responses)) if (r.shape && JSON.stringify(r.shape).length > 48 * 1024) { r.shapeHash = shapeHash(r.shape); r.shape = null; r.shapeTruncated = true; }
    let request = null;
    for (const s of ss) if (s.reqShape) { request = request || { count: 0, shape: null, mime: s.reqMime || "application/json" }; request.count++; request.shape = mergeShapes(request.shape, s.reqShape); }
    if (!request && ss.some((s) => s.postKeys.length)) request = { count: ss.filter((s) => s.postKeys.length).length, shape: { t: "object", k: Object.fromEntries(Array.from(new Set(ss.flatMap((s) => s.postKeys))).slice(0, 60).map((k) => [k, { t: "string", f: "word", len: 0, n: 1 }])), n: 1 }, mime: ss.find((s) => s.postKeys.length).reqMime || "application/x-www-form-urlencoded", keysOnly: true };
    const queryCount = new Map();
    for (const s of ss) for (const q of s.query) queryCount.set(q, (queryCount.get(q) || 0) + 1);
    const customHeaders = Array.from(new Set(ss.flatMap((s) => s.reqHeaderNames.filter((h) => /^x-/.test(h) && !/^x-(requested-with|client-data|forwarded)/.test(h))))).slice(0, 12);
    out.push({
      key: op.key, method: op.method, host: op.host, scheme: op.scheme, template: op.template, firstParty: op.firstParty, codeOnly: !!op.codeOnly, tags: op.tags || undefined,
      count: op.count, states: Array.from(new Set(ss.map((s) => s.state))),
      statusByState: ss.reduce((m, s) => { (m[s.state] = m[s.state] || []).includes(s.status) || m[s.state].push(s.status); return m; }, {}),
      styles, responses, request,
      query: Array.from(queryCount.entries()).map(([name, count]) => ({ name, count })),
      headers: customHeaders,
      auth: C.authOf(ss), pagination: C.paginationOf(ss), rateLimit: C.rateLimitOf(ss), errors: C.errorModelOf(ss), versioning: C.versioningOf(ss), caching: C.cachingOf(ss),
      merged: Array.from(new Set(ss.map((s) => s.path))).length > 1 ? Array.from(new Set(ss.map((s) => s.path))).length : undefined,
      confidence: op.codeOnly ? "INFERRED (referenced in first-party code, never called)" : "CONFIRMED (observed " + op.count + " time(s))",
      evidence: ss.slice(0, 5).map((s) => ({ t: "req", pass: s.pass, id: s.requestId })),
    });
  }
  // Cross-domain hosts that look first-party: suggested, never added.
  const codeHosts = new Set();
  for (const e of st.endpoints || []) { const u = parseUrl(/^(https?:)?\/\//.test(e.url || "") ? e.url : null); if (u) codeHosts.add(u.hostname); }
  const suggestedFirstParty = require("../api/scope-suggest").suggestFirstParty(samples, target, codeHosts, fp);
  // Third-party APIs (Stripe, Auth0, analytics, ...) are OUT OF SCOPE of the
  // authorization: integration facts only (method, template, style, counts,
  // statuses) - their payload schemas are not decoded or kept.
  for (const o of out) if (!o.firstParty) {
    o.outOfScope = true;
    for (const r of Object.values(o.responses)) { r.shape = null; delete r.shapeHash; }
    if (o.request) o.request = { count: o.request.count, mime: o.request.mime, shape: null, outOfScope: true };
    o.pagination = null; o.errors = null;
  }
  out.sort((a, b) => (a.codeOnly - b.codeOnly) || (b.firstParty - a.firstParty) || a.key.localeCompare(b.key));

  // Knowledge-graph claims: contract attributes of each endpoint.
  const graph = { nodes: [], edges: [], attrs: [] };
  for (const o of out) {
    const node = { type: "Endpoint", key: o.key };
    if (o.codeOnly) { graph.nodes.push({ type: "Endpoint", key: o.key, attrs: { method: o.method, host: o.host, template: o.template, observed: false }, claims: [{ signal: "code-reference", w: 3, family: "endpoint" }] }); continue; }
    graph.attrs.push({ node, name: "style", value: o.styles.join("+"), claim: { signal: "api-style", w: 3, ev: o.evidence.slice(0, 2), family: "api-style" } });
    if (o.pagination) graph.attrs.push({ node, name: "pagination", value: o.pagination.style, claim: { signal: "pagination", w: 3, family: "pagination" } });
    if (o.merged > 1) graph.attrs.push({ node, name: "templateMerged", value: o.merged, claim: { signal: "schema-gated-template", w: 3, ev: o.evidence.slice(0, 2), family: "template-merge" } });
    const enf = (o.auth || []).find((a) => a.scheme === "enforcement");
    if (enf && enf.enforcement.required != null) graph.attrs.push({ node, name: "authRequired", value: enf.enforcement.required, claim: { signal: "guest-vs-session-status", w: enf.enforcement.label === "CONFIRMED" ? 8 : 3, ev: o.evidence.slice(0, 2), family: "auth-enforcement", direct: enf.enforcement.label === "CONFIRMED" } });
    for (const a of o.auth || []) if (a.scheme === "cookie") for (const c of a.cookies.slice(0, 4)) graph.edges.push({ type: "authBy", from: node, to: { type: "AuthScheme", key: "cookie:" + c }, claims: [{ signal: "session-cookie-sent", w: 3 }] });
  }
  const opsForFacts = out.map((o) => Object.assign({}, o));
  return {
    findings: [],
    facts: { api: { operations: opsForFacts, suggestedFirstParty, stats: { operations: out.filter((o) => !o.codeOnly).length, codeOnly: out.filter((o) => o.codeOnly).length, codeOnlyDropped, samples: samples.length, mergedBySchema: merges.size, droppedOps, caps: { operations: MAX_OPS, samplesPerOp: MAX_SAMPLES_PER_OP } }, graph } },
  };
}

module.exports = { run, sampleOf };
