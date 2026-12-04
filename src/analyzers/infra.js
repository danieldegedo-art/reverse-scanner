"use strict";

// Infrastructure, topology and stack (v3 M7, research 04). Builds
// facts.infra from value-free evidence only:
//   - edge facts decoded at ingest (rec.edge; src/infra/edge-decode.js), with
//     a fallback decode of the header values ingest kept verbatim;
//   - the server address as kept at ingest (full only inside a published
//     provider range, else its /24 or /48) against the vendored ranges;
//   - hostname grammars and certificate issuers (second signal classes);
//   - body signals from the worker decoder "infra-signals" (date styles,
//     error envelopes, default error pages);
//   - the tech-stack engine rs.techrules/1 (two-class CONFIRMED);
//   - service boundaries (src/infra/services.js) with edge / gateway /
//     origin layers.
// Labels reach the report through the knowledge graph (facts.infra.graph,
// fused by the bkg analyzer). Nothing here reads the clock: dataset age is
// measured against the scan's own start time (replay-deterministic).

const crypto = require("crypto");
const { isLeakPass } = require("../model/evidence");
const { parseUrl, makeFirstParty, regDomain } = require("./derive");
const { endpointKey, templatePath } = require("../model/ids");
const { decodeEdge } = require("../infra/edge-decode");
const ipr = require("../infra/ipranges");
const { matchHostname, issuerClass, VENDOR_PROVIDER, ISSUER_PROVIDERS } = require("../infra/hostnames");
const places = require("../infra/places");
const techrules = require("../infra/techrules");
const services = require("../infra/services");

const SCHEMA = "rs.infra/1";
const CAP = { requests: 20000, hosts: 200, stack: 60, services: 40, endpointsPerService: 40 };
const API_TYPES = /^(xhr|fetch|eventsource|websocket|document|other|ping|preflight)$/;
const STALE_DAYS = 90;
const UNIVERSAL_HEADERS = new Set(["date", "content-type", "content-length", "cache-control", "vary", "connection", "keep-alive", "transfer-encoding", "content-encoding", "expires", "pragma", "last-modified", "accept-ranges", "age", "etag", "server", "x-powered-by", "via"]);
const ERR_FAMILY = { "spring-boot": "spring", "spring-whitelabel": "spring", nestjs: "nestjs", fastify: "fastify", "fastapi-validation": "python-detail", "detail-only": "python-detail", postgrest: "postgrest", laravel: "laravel", "aspnet-problem": "aspnet", "aspnet-ysod": "aspnet", strapi: "strapi", "rails-api": "rails", "rails-default": "rails", "express-cannot": "express", "tomcat-default": "java", "go-default": "go", "django-default": "django", "werkzeug-default": "flask", "nextjs-404": "nextjs" };
const DATE_RUNTIME = { "iso-ms-z": "js", "iso-us-offset": "python", "iso-us-naive": "python", "iso-7": "dotnet", "iso-ns-var": "go" };
const EDGE_VENDOR_TECH = { cloudflare: "Cloudflare", cloudfront: "Amazon Cloudfront", fastly: "Fastly", akamai: "Akamai", vercel: "Vercel", netlify: "Netlify", fly: "Fly.io", heroku: "Heroku", render: "Render", bunny: "Bunny CDN", keycdn: "KeyCDN", "github-pages": "GitHub Pages", "azure-front-door": "Azure Front Door", "google-frontend": "Google Cloud", "google-cloud-storage": "Google Cloud", "aws-s3": "Amazon S3", "azure-storage": "Microsoft Azure" };
const GATEWAY_TECH = { envoy: "Envoy", kong: "Kong", "aws-api-gateway": "Amazon API Gateway", "azure-apim": "Azure API Management", "azure-app-gateway": "Azure Application Gateway", apisix: "Apache APISIX" };
const PROVIDER_NAMES = { aws: "AWS", gcp: "Google Cloud", google: "Google", azure: "Microsoft Azure", cloudflare: "Cloudflare", fastly: "Fastly", akamai: "Akamai", oracle: "Oracle Cloud", digitalocean: "DigitalOcean", github: "GitHub", linode: "Linode (Akamai)", vultr: "Vultr", hetzner: "Hetzner", ovhcloud: "OVHcloud", scaleway: "Scaleway", bunny: "Bunny CDN", gcore: "Gcore", imperva: "Imperva", sucuri: "Sucuri", alibaba: "Alibaba Cloud", tencent: "Tencent Cloud", cachefly: "CacheFly", vercel: "Vercel", netlify: "Netlify", heroku: "Heroku", fly: "Fly.io", render: "Render", railway: "Railway", supabase: "Supabase", auth0: "Auth0", sentry: "Sentry" };

const inc = (m, k, n) => m.set(k, (m.get(k) || 0) + (n || 1));
const sortedCounts = (m, max) => Array.from(m.entries()).sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, max || 20);
const median = (arr) => { if (!arr.length) return null; const a = arr.slice().sort((x, y) => x - y); const m = a.length >> 1; return Math.round((a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2) * 10) / 10; };
const isRedacted = (v) => /^\[REDACTED/.test(String(v || ""));
const h8 = (s) => crypto.createHash("sha1").update(String(s)).digest("hex").slice(0, 8);
const daysBetween = (a, b) => { const x = Date.parse(a), y = Date.parse(b); return Number.isFinite(x) && Number.isFinite(y) ? Math.floor((y - x) / 86400000) : null; };

// Header values ingest kept (redacted ones only prove presence).
function keptHeaders(h) { const o = {}; for (const [k, v] of Object.entries(h || {})) if (!isRedacted(v)) o[k] = v; return o; }
function serverToken(v) { const s = String(v || "").trim().toLowerCase(); if (!s || isRedacted(s)) return null; const m = /^([a-z][a-z0-9 ._-]{0,30}?)(?:[\/ ]v?\d[\w.]{0,20})?(?:\s*\(.*\))?$/.exec(s); return m ? m[1].trim() : s.slice(0, 24); }
function keyConvention(keys) {
  const k = (keys || []).filter((x) => /^[A-Za-z_][A-Za-z0-9_]{0,60}$/.test(x)).slice(0, 60);
  if (k.length < 2) return null;
  const snake = k.filter((x) => /_/.test(x) && x === x.toLowerCase()).length, camel = k.filter((x) => /^[a-z][a-z0-9]*[A-Z]/.test(x)).length, pascal = k.filter((x) => /^[A-Z][a-z]/.test(x)).length;
  const lower = k.filter((x) => /^[a-z][a-z0-9]*$/.test(x)).length;
  if (snake && !camel && !pascal) return "snake";
  if (camel && !snake && !pascal) return "camel";
  if (pascal && !snake && !camel) return "pascal";
  if (lower === k.length) return "lower";
  return "mixed";
}
function cookieNamesSet(h) {
  const v = h && h["set-cookie"]; if (!v) return [];
  const out = [];
  for (const line of String(v).split("\n").slice(0, 20)) { const m = /^\s*([^=;\s]{1,80})=/.exec(line); if (m) out.push(m[1]); }
  return out;
}

function run(view) {
  const apiOps = ((view.facts || {}).api && view.facts.api.operations) || [];
  const bundle = view.bundle;
  const scanDate = (bundle.scan && bundle.scan.startedAt) || null;
  const target = parseUrl(bundle.scan.target);
  const fp = makeFirstParty(target ? target.hostname : "", (bundle.scan.config && bundle.scan.config.scope && bundle.scan.config.scope.extraFirstPartyHosts) || []);
  const passes = (bundle.passes || []).filter((p) => !isLeakPass(p, bundle));
  const table = ipr.vendoredTable();
  const stats = { requests: 0, decodedAtIngest: 0, decodedFallback: 0, unmatched: 0, droppedRequests: 0, droppedHosts: 0 };

  const hosts = new Map();
  const hostAgg = (host, firstParty) => {
    let a = hosts.get(host);
    if (!a) {
      if (hosts.size >= CAP.hosts) return null;
      a = { host, firstParty, requests: 0, vendors: new Map(), pops: new Map(), gateways: new Map(), hints: new Map(), cache: new Map(), timing: {}, st: new Map(), traces: new Map(), reqTraces: new Map(), etag: new Map(), mtime: new Map(), ips: new Map(), issuers: new Map(), protocols: new Map(), refs: [], edgeRefs: new Map() };
      hosts.set(host, a);
    }
    return a;
  };
  const obs = { headers: [], cookies: [], scripts: [], xhr: [], pageUrls: [], meta: [], issuers: [], sigs: [], dom: [] };
  const sigSeen = new Set();
  const addSig = (on, sig, ref) => { const k = on + "|" + sig; if (sigSeen.has(k) && obs.sigs.filter((x) => x.on === on && x.sig === sig).length >= 3) return; sigSeen.add(k); obs.sigs.push({ on, sig, ref }); };
  const endpoints = new Map(); // key -> endpoint feature aggregate
  const dateStyles = new Map(), errSigs = new Map(), errPages = new Map();

  for (const p of passes) {
    for (const r of p.evidence.requests || []) {
      if (stats.requests >= CAP.requests) { stats.droppedRequests++; continue; }
      const u = parseUrl(r.url); if (!u || !/^(https?|wss?):$/.test(u.protocol)) continue;
      stats.requests++;
      const host = u.hostname.toLowerCase();
      const firstParty = fp(u.hostname);
      const a = hostAgg(host, firstParty);
      if (!a) { stats.droppedHosts++; continue; }
      const ref = { t: "req", pass: p.label, id: r.requestId };
      a.requests++;
      if (a.refs.length < 4) a.refs.push(ref);
      // Edge facts (decoded at ingest; fallback: decode the kept values).
      let edge = r.edge || null;
      if (edge) stats.decodedAtIngest++;
      else if (r.respHeaders && Object.keys(r.respHeaders).length) { edge = decodeEdge(keptHeaders(r.respHeaders), { responseTime: null }); if (edge) stats.decodedFallback++; }
      if (edge) {
        stats.unmatched += edge.unmatched || 0;
        for (const v of edge.vendors || []) { inc(a.vendors, v); if (!a.edgeRefs.has(v)) a.edgeRefs.set(v, ref); }
        for (const x of edge.pops || []) inc(a.pops, x.vendor + "|" + x.code + "|" + x.role);
        for (const g of edge.gateways || []) { inc(a.gateways, g); if (!a.edgeRefs.has("gw:" + g)) a.edgeRefs.set("gw:" + g, ref); }
        for (const x of edge.hints || []) inc(a.hints, x);
        if (edge.cache) inc(a.cache, edge.cache);
        for (const [k, v] of Object.entries(edge.timing || {})) { if (typeof v !== "number") continue; const arr = a.timing[k] || (a.timing[k] = []); if (arr.length < 500) arr.push(v); }
        for (const m of edge.serverTiming || []) { const e = a.st.get(m.name) || { n: 0, durs: [] }; e.n++; if (m.dur != null && e.durs.length < 200) e.durs.push(m.dur); a.st.set(m.name, e); }
        for (const t of edge.traces || []) { const k = t.h + "|" + t.shape; const e = a.traces.get(k) || { h: t.h, shape: t.shape, n: 0, sampled: 0, xrayStyle: 0, months: new Map(), vendors: new Set(), environment: null, release: null }; e.n++; if (t.sampled) e.sampled++; if (t.xrayStyle) e.xrayStyle++; if (t.month) inc(e.months, t.month); for (const v of t.vendors || []) e.vendors.add(v); if (t.environment) e.environment = t.environment; if (t.release) e.release = t.release; a.traces.set(k, e); }
        if (edge.etag) { inc(a.etag, edge.etag.family); if (edge.etag.mtimeMonth) inc(a.mtime, edge.etag.mtimeMonth); }
      }
      for (const t of (r.reqEdge && r.reqEdge.traces) || []) inc(a.reqTraces, t.h + "|" + t.shape);
      if (r.remoteIPAddress) inc(a.ips, String(r.remoteIPAddress));
      if (r.security && r.security.issuer) inc(a.issuers, String(r.security.issuer).slice(0, 120));
      if (r.protocol) inc(a.protocols, String(r.protocol).slice(0, 12));

      // Tech observations: response headers / behaviour of first-party hosts
      // only; script and request hosts from everywhere.
      const type = String(r.resourceType || "other").toLowerCase();
      if (type === "script") obs.scripts.push({ url: r.url, ref });
      else if (!firstParty) obs.xhr.push({ url: r.url, host, ref });
      if (firstParty) {
        const rh = r.respHeaders || {};
        for (const [k, v] of Object.entries(rh)) if (obs.headers.length < 2000 && k !== "set-cookie" && k !== "cookie") obs.headers.push({ name: k, value: v, kept: !isRedacted(v), ref });
        // Cookie NAMES the server sets (also when the browser does not store them).
        for (const c of cookieNamesSet(rh)) if (obs.cookies.length < 500 && !obs.cookies.some((x) => x.name === c)) obs.cookies.push({ name: c, ref });
        if (edge) {
          for (const v of edge.vendors || []) addSig("edge", v, ref);
          for (const g of edge.gateways || []) addSig("gateway", g, ref);
          for (const x of edge.hints || []) addSig("hint", x, ref);
          if (edge.etag && edge.etag.family) addSig("etag", edge.etag.family, ref);
        }
      }
      // Body signals from the worker decoder.
      const decoded = (r.decoded && r.decoded.records) || [];
      const bodySigs = { err: [], dates: [] };
      for (const rec of decoded) {
        if (rec.decoder !== "infra-signals") continue;
        if (rec.kind === "infra.dates" && rec.style) { inc(dateStyles, rec.style, rec.n || 1); if (firstParty) addSig("dates", rec.style, ref); bodySigs.dates.push([rec.style, rec.n || 1]); }
        if (rec.kind === "infra.error" && rec.sig) { inc(errSigs, rec.sig); if (firstParty) addSig("error", rec.sig, ref); bodySigs.err.push(rec.sig); }
        if (rec.kind === "infra.errorPage" && rec.sig) { inc(errPages, rec.sig); if (firstParty) addSig("errorPage", rec.sig, ref); bodySigs.err.push(rec.sig); }
      }

      // Endpoint feature views (first-party API-like requests).
      if (!firstParty || !API_TYPES.test(type)) continue;
      // The API decoder's schema-gated template when there is one (slugs and
      // mixed-case IDs stay literal under templatePath alone).
      const tp0 = templatePath(u.pathname), meth = (r.method || "GET").toUpperCase();
      const apiOp = require("../model/ids").findOperation(apiOps, meth, u.host.toLowerCase(), tp0);
      const key = apiOp ? apiOp.key : endpointKey(r.method || "GET", r.url);
      let ep = endpoints.get(key);
      if (!ep) {
        const tpl = apiOp ? apiOp.template : tp0;
        const segs = tpl.split("/").filter(Boolean);
        ep = { key, host, tpl, method: (r.method || "GET").toUpperCase(), samples: 0, ref, views: {}, sig: { px: {}, err: {}, dates: {}, srv: {} }, firstSeg: segs[0] || "" };
        ep.views.V1 = { ["h:" + host]: 1, ["d:" + (regDomain(host) || host)]: 0.5 };
        ep.views.V2 = {}; for (let i = 1; i <= Math.min(3, segs.length); i++) ep.views.V2["/" + segs.slice(0, i).join("/")] = 1;
        if (!segs.length) ep.views.V2["/"] = 1;
        endpoints.set(key, ep);
      }
      ep.samples++;
      const V = (v) => ep.views[v] || (ep.views[v] = {});
      const rh = r.respHeaders || {};
      const names = Object.keys(rh).map((x) => x.toLowerCase());
      for (const n of names) if (!UNIVERSAL_HEADERS.has(n) && !/^(x-request-id|x-correlation-id|request-id|traceparent|tracestate)$/.test(n) && n !== "set-cookie") V("V3")[n] = 1;
      if (Array.isArray(r.respHeaderNames) && r.respHeaderNames.length) V("V4")["o:" + h8(r.respHeaderNames.join(","))] = 1;
      const sv = serverToken(rh.server); if (sv) V("V5")["server:" + sv] = 1;
      ep.sig.srv[sv || "(none)"] = (ep.sig.srv[sv || "(none)"] || 0) + 1;
      const pb = serverToken(rh["x-powered-by"]); if (pb) { V("V5")["pb:" + pb] = 1; ep.sig.px[pb] = (ep.sig.px[pb] || 0) + 1; }
      for (const g of (edge && edge.gateways) || []) V("V5")["gw:" + g] = 1;
      for (const s of bodySigs.err) { V("V6")[s] = 1; const f = ERR_FAMILY[s]; if (f) ep.sig.err[f] = (ep.sig.err[f] || 0) + 1; }
      for (const [s, n] of bodySigs.dates) { const rt = DATE_RUNTIME[s]; if (rt) ep.sig.dates[rt] = (ep.sig.dates[rt] || 0) + n; }
      const kc = keyConvention(r.respSampleKeys); if (kc) V("V8")["keys:" + kc] = 1;
      const tm = r.timing || {};
      const st = Number.isFinite(tm.receiveHeadersStart) && Number.isFinite(tm.sendEnd) ? tm.receiveHeadersStart - tm.sendEnd : Number.isFinite(tm.receiveHeadersEnd) && Number.isFinite(tm.sendEnd) ? tm.receiveHeadersEnd - tm.sendEnd : null;
      // Wide latency classes (x4 apart): millisecond jitter must not flip a
      // feature, or the clustering (and its stability check) is not reproducible.
      if (st != null && st > 0) V("V9")["lat:" + (st <= 16 ? "a" : st <= 64 ? "b" : st <= 256 ? "c" : st <= 1024 ? "d" : "e")] = 1;
      for (const m of (edge && edge.serverTiming) || []) V("V9")["st:" + m.name] = 1;
      for (const c of cookieNamesSet(rh)) V("V10")["c:" + c.toLowerCase()] = 1;
      const acao = rh["access-control-allow-origin"];
      if (acao != null) { V("V11")[acao === "*" ? "acao:*" : "acao:fixed"] = 1; if (rh["access-control-allow-credentials"]) V("V11")["acac"] = 1; }
      for (const t of (edge && edge.traces) || []) V("V12")["t:" + t.h] = 1;
      for (const t of (r.reqEdge && r.reqEdge.traces) || []) V("V12")["req:" + t.h] = 1;
      for (const v of (edge && edge.vendors) || []) V("V13")["edge:" + v] = 1;
      for (const x of (edge && edge.pops) || []) if (x.role === "edge") V("V13")["pop:" + x.vendor + ":" + x.code] = 1;
      if (edge && edge.etag) V("V14")["etag:" + edge.etag.family] = 1;
      const ct = rh["content-type"]; if (ct && !isRedacted(ct)) { const m = /charset=([\w-]{1,20})/i.exec(ct); V("V14")["cs:" + (m ? m[1] : "none")] = 1; }
    }
    // Cookie names (jar), DOM framework names, meta generator.
    for (const c of ((p.evidence.storage && p.evidence.storage.cookies) || []).slice(0, 200)) obs.cookies.push({ name: c.name, ref: { t: "cookie", pass: p.label, id: c.name } });
    const dom = p.evidence.dom || {};
    for (const t of dom.frameworks || []) obs.dom.push({ name: t, ref: { t: "dom", pass: p.label, id: "frameworks" } });
    for (const t of dom.frameworksPageReported || []) obs.dom.push({ name: t, pageReported: true, ref: { t: "dom", pass: p.label, id: "pageGlobals" } });
    if (dom.meta && typeof dom.meta === "object") for (const [k, v] of Object.entries(dom.meta).slice(0, 40)) if (/^generator$/i.test(k) && typeof v === "string") obs.meta.push({ name: "generator", value: v.slice(0, 200), ref: { t: "dom", pass: p.label, id: "meta" } });
  }
  const passUrl = passes.length && passes[0].evidence.finalUrl;
  if (passUrl) obs.pageUrls.push({ url: passUrl, ref: { t: "step", pass: passes[0].label, id: "navigation" } });

  // ---- Provider attribution per host (research 04 C2).
  const ds = datasetInfo(table, scanDate);
  const ipToHosts = new Map();
  for (const a of hosts.values()) for (const ip of a.ips.keys()) { if (!ipToHosts.has(ip)) ipToHosts.set(ip, new Set()); ipToHosts.get(ip).add(a.host); }
  const allOnOne = hosts.size >= 3 && ipToHosts.size === 1;
  const hostOut = [];
  for (const a of Array.from(hosts.values()).sort((x, y) => (y.firstParty - x.firstParty) || y.requests - x.requests || x.host.localeCompare(y.host))) {
    const prov = attribute(a, table, ds, allOnOne);
    if (prov && prov.provider && a.firstParty) {
      if (prov.label !== "UNKNOWN") { addSig("ipProvider", prov.provider, a.refs[0]); if (prov.service) addSig("ipProvider", prov.provider + ":" + prov.service, a.refs[0]); }
    }
    const hm = matchHostname(a.host);
    if (hm && a.firstParty) { addSig("hostProvider", hm.provider, a.refs[0]); addSig("hostProvider", hm.provider + ":" + hm.service, a.refs[0]); }
    for (const iss of a.issuers.keys()) { const c = issuerClass(iss); if (c && a.firstParty && c.cls !== "other") addSig("issuer", c.cls, a.refs[0]); if (a.firstParty) obs.issuers.push({ issuer: iss, ref: a.refs[0] }); }
    const pops = sortedCounts(a.pops, 8).map(([k, n]) => { const [vendor, code, role] = k.split("|"); const d = places.describePop(vendor, code) || {}; return { vendor, code, role, n, city: d.city || null, country: d.country || null }; });
    const timing = {};
    for (const [k, arr] of Object.entries(a.timing)) timing[k] = { p50: median(arr), n: arr.length };
    hostOut.push({
      host: a.host, firstParty: !!a.firstParty, requests: a.requests,
      edge: sortedCounts(a.vendors, 6).map(([v, n]) => ({ vendor: v, n, share: Math.round((n / a.requests) * 100) / 100 })),
      pops, gateways: sortedCounts(a.gateways, 6).map(([g, n]) => ({ gateway: g, n })), hints: sortedCounts(a.hints, 8).map(([h, n]) => ({ hint: h, n })),
      cache: Object.fromEntries(sortedCounts(a.cache, 8)), timing,
      serverTiming: sortedCounts(new Map(Array.from(a.st.entries()).map(([k, v]) => [k, v.n])), 10).map(([name, n]) => ({ name, n, p50: median(a.st.get(name).durs) })),
      traces: Array.from(a.traces.values()).sort((x, y) => y.n - x.n || x.h.localeCompare(y.h)).slice(0, 8).map((t) => ({ h: t.h, shape: t.shape, n: t.n, sampled: t.sampled, xrayStyle: t.xrayStyle || undefined, months: t.months.size ? Object.fromEntries(sortedCounts(t.months, 4)) : undefined, vendors: t.vendors.size ? Array.from(t.vendors).sort() : undefined, environment: t.environment || undefined, release: t.release || undefined })),
      requestTraces: sortedCounts(a.reqTraces, 6).map(([k, n]) => ({ h: k.split("|")[0], shape: k.split("|")[1], n })),
      etag: sortedCounts(a.etag, 4).map(([family, n]) => ({ family, n })), etagMtimeMonths: a.mtime.size ? Object.fromEntries(sortedCounts(a.mtime, 6)) : undefined,
      protocols: Object.fromEntries(sortedCounts(a.protocols, 4)),
      hostname: hm ? { provider: hm.provider, service: hm.service, region: hm.region } : null,
      issuer: a.issuers.size ? (issuerClass(sortedCounts(a.issuers, 1)[0][0]) || null) : null,
      provider: prov, evidence: a.refs.slice(0, 3),
    });
  }

  // ---- Stack (rs.techrules/1).
  let detections = [];
  let rulesInfo = null;
  try { const R = techrules.rules(); rulesInfo = R.sources; detections = techrules.detect(obs, { rules: R }); } catch (e) { rulesInfo = { error: String(e && e.message || e).slice(0, 120) }; }
  // Security / bot-management vendors are the posture analyzer's (M8) subject.
  const isSecurity = (d) => (d.cats || []).some((c) => /^Security$/i.test(c));
  const excludedSecurity = detections.filter(isSecurity).length;
  detections = detections.filter((d) => !isSecurity(d));
  const shown = detections.filter((d) => d.label !== "candidate");
  const stack = shown.slice(0, CAP.stack).map((d) => ({ tech: d.tech, label: d.label, layer: d.layer, cats: d.cats, P: d.P, classes: Object.fromEntries(Object.entries(d.classes).map(([k, c]) => [k, { c: c.c, signals: c.signals.slice(0, 4) }])), versions: d.versions, impliedBy: d.impliedBy.length ? d.impliedBy : undefined, contradicts: d.contradicts.length ? d.contradicts : undefined, evidence: Object.values(d.classes).flatMap((c) => c.ev).slice(0, 4) }));

  // ---- Services (research 04 C5).
  const eps = Array.from(endpoints.values()).sort((x, y) => x.key.localeCompare(y.key));
  // An endpoint observed without any non-universal response header is an
  // observation too (Spring's security headers on one upstream, none on
  // another), not missing data.
  for (const e of eps) if (e.samples && (!e.views.V3 || !Object.keys(e.views.V3).length)) e.views.V3 = { "(no-extra-headers)": 1 };
  for (const e of eps) e.mustKey = e.host + "|" + e.firstSeg + "|" + h8(Object.keys(e.views.V3 || {}).sort().join(",")) + "|" + Object.keys(e.views.V5 || {}).sort().join(",");
  const cl = services.cluster(eps);
  const clEps = eps.slice(0, services.MAX_ENDPOINTS);
  const layer = services.layerTokens(clEps, cl.clusters, ["V5", "V13"]);
  const R = (() => { try { return techrules.rules(); } catch (e) { return null; } })();
  const hostByName = new Map(hostOut.map((h) => [h.host, h]));
  const svcOut = cl.clusters.slice(0, CAP.services).map((c, i) => {
    const members = c.members.map((j) => clEps[j]);
    const name = serviceName(members);
    const cov = layer.per[i];
    const pick = (prefix) => Object.entries(cov).filter(([t, f]) => t.startsWith(prefix) && f >= 0.5).sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0])).map(([t, f]) => ({ token: t.slice(prefix.length), share: f, shared: layer.shared.has(t) || undefined }));
    const edgeV = pick("edge:").map((x) => Object.assign(x, { name: EDGE_VENDOR_TECH[x.token] || x.token }));
    const popsV = pick("pop:").map((x) => { const [vendor, code] = x.token.split(":"); const d = places.describePop(vendor, code) || {}; return { vendor, code, city: d.city || null, country: d.country || null, share: x.share }; });
    const gw = pick("gw:").map((x) => Object.assign(x, { name: GATEWAY_TECH[x.token] || x.token }));
    // Runtime of this cluster: the engine over its own network signals.
    let runtime = [];
    if (R) {
      const sobs = { headers: [], sigs: [] };
      const keys = new Set(members.map((m) => m.key));
      for (const m of members) {
        for (const t of Object.keys(m.views.V5 || {})) { if (t.startsWith("pb:")) sobs.headers.push({ name: "x-powered-by", value: t.slice(3), kept: true, ref: m.ref }); if (t.startsWith("server:")) sobs.headers.push({ name: "server", value: t.slice(7), kept: true, ref: m.ref }); if (t.startsWith("gw:")) sobs.sigs.push({ on: "gateway", sig: t.slice(3), ref: m.ref }); }
        for (const s of Object.keys(m.views.V6 || {})) sobs.sigs.push({ on: /^(express-cannot|spring-whitelabel|tomcat-default|nginx-default|apache-default|iis-default|aspnet-ysod|go-default|django-default|werkzeug-default|rails-default|nextjs-404|cloudflare-error)$/.test(s) ? "errorPage" : "error", sig: s, ref: m.ref });
        for (const t of Object.keys(m.views.V14 || {})) if (t.startsWith("etag:")) sobs.sigs.push({ on: "etag", sig: t.slice(5), ref: m.ref });
        for (const t of Object.keys(m.views.V10 || {})) sobs.cookies = (sobs.cookies || []).concat([{ name: t.slice(2), ref: m.ref }]);
        for (const [rt, n] of Object.entries(m.sig.dates || {})) if (n) { const st = Object.keys(DATE_RUNTIME).find((k) => DATE_RUNTIME[k] === rt); if (st) sobs.sigs.push({ on: "dates", sig: st, ref: m.ref }); }
        for (const t of Object.keys(m.views.V3 || {})) if (/^x-nextjs-|^x-matched-path$/.test(t)) sobs.headers.push({ name: t, value: "", kept: false, ref: m.ref });
      }
      void keys;
      runtime = techrules.detect(sobs, { rules: R }).filter((d) => d.label !== "candidate" && (d.layer === "origin" || !d.layer)).slice(0, 8).map((d) => ({ tech: d.tech, label: d.label, P: d.P }));
    }
    const h = hostByName.get(members[0].host);
    return {
      id: "S" + (i + 1), name, endpointCount: members.length, endpoints: members.slice(0, CAP.endpointsPerService).map((m) => m.key),
      stable: c.stable, survived: c.survived + "/" + c.reruns, cohesion: c.cohesion,
      layers: { edge: edgeV.map((x) => ({ vendor: x.token, name: x.name, share: x.share, shared: x.shared })), pops: popsV, gateway: gw.map((x) => ({ gateway: x.token, name: x.name, share: x.share, shared: x.shared })), origin: runtime },
      provider: h && h.provider && h.provider.label !== "UNKNOWN" ? { provider: h.provider.provider, name: h.provider.name, service: h.provider.service, region: h.provider.region, city: h.provider.city, label: h.provider.label } : null,
      membership: "INFERRED", evidence: members.slice(0, 3).map((m) => m.ref),
    };
  });

  const out = {
    schema: SCHEMA, scanDate,
    datasets: { ipranges: ds, techrules: rulesInfo },
    hosts: hostOut,
    stack, stackCounts: Object.assign(count(detections.map((d) => d.label)), excludedSecurity ? { excludedSecurity } : {}),
    services: svcOut,
    sharedLayer: Array.from(layer.shared).sort().map((t) => ({ token: t, layer: /^edge:|^pop:/.test(t) ? "edge" : /^gw:/.test(t) ? "gateway" : "shared intermediary" })),
    body: { dateStyles: Object.fromEntries(sortedCounts(dateStyles, 8)), errorEnvelopes: Object.fromEntries(sortedCounts(errSigs, 8)), errorPages: Object.fromEntries(sortedCounts(errPages, 8)) },
    stats: Object.assign(stats, { hosts: hosts.size, endpoints: eps.length, clustered: cl.stats.endpoints, notClustered: cl.stats.dropped, groups: cl.stats.groups, tau: cl.stats.tau }),
    caps: Object.assign({}, CAP, { endpoints: services.MAX_ENDPOINTS }),
  };
  out.graph = buildGraph(out, detections, R, cl, clEps, eps);
  return { findings: [], facts: { infra: out } };
}

function count(arr) { const o = {}; for (const x of arr) o[x] = (o[x] || 0) + 1; return o; }

function serviceName(members) {
  const hostsSet = Array.from(new Set(members.map((m) => m.host))).sort();
  const firsts = Array.from(new Set(members.map((m) => m.firstSeg))).sort();
  const segs = firsts.filter(Boolean).slice(0, 3);
  return hostsSet.slice(0, 2).join(",") + (hostsSet.length > 2 ? ",..." : "") + (segs.length === 1 ? "/" + segs[0] : segs.length ? "/{" + segs.join(",") + (firsts.length > 3 ? ",..." : "") + "}" : "/");
}

function datasetInfo(table, scanDate) {
  if (!table) return { available: false, note: "vendored IP range table missing or failed its checksum" };
  const dates = (table.sources || []).map((s) => s.fetched).filter(Boolean).sort();
  const oldest = dates[0] || table.generated || null;
  const ageDays = oldest && scanDate ? daysBetween(oldest, scanDate) : null;
  return { available: true, generated: table.generated || null, sources: (table.sources || []).length, oldestFetch: oldest, ageDays, stale: ageDays != null && ageDays > STALE_DAYS };
}

const LEVEL = ["UNKNOWN", "INFERRED", "CONFIRMED"];
const down = (l) => LEVEL[Math.max(0, LEVEL.indexOf(l) - 1)];

// One host -> provider attribution { label, provider, service, region, city, signals[], reason }.
function attribute(a, table, ds, allOnOne) {
  const ips = Array.from(a.ips.keys());
  const signals = [];
  let ipHit = null, privateIp = false;
  for (const ip of ips.slice(0, 8)) {
    const base = String(ip).split("/")[0];
    const parsed = ipr.parseIp(base);
    if (!parsed) continue;
    if (ipr.isPrivate(parsed)) { privateIp = true; continue; }
    const hit = table ? ipr.lookup(table, parsed) : null;
    if (hit && !ipHit) ipHit = hit;
  }
  const hm = matchHostname(a.host);
  const vendorProviders = Array.from(a.vendors.keys()).map((v) => VENDOR_PROVIDER[v]).filter(Boolean);
  const issuerProviders = Array.from(a.issuers.keys()).flatMap((i) => { const c = issuerClass(i); return c ? ISSUER_PROVIDERS[c.cls] || [] : []; });
  if (!ips.length && !hm && !vendorProviders.length) return null;
  if (allOnOne) return { label: "UNKNOWN", reason: "every host was reached through one address (proxy or test resolver): addresses say nothing about providers", signals: [] };
  if (privateIp && !ipHit && !hm && !vendorProviders.length) return { label: "UNKNOWN", reason: "private or loopback server address", signals: [] };
  let provider = null, service = null, region = null, label = "UNKNOWN";
  if (ipHit) {
    provider = ipHit.provider; service = ipHit.service; region = ipHit.region;
    signals.push({ cls: "ip-range", detail: ipHit.kind === "asn" ? "address in an ASN-derived block of " + provider : "address in the published " + provider + " ranges" + (service ? " (" + service + ")" : ""), source: ipHit.sourceId, fetched: ipHit.fetched });
  }
  const second = [];
  if (hm && (!provider || hm.provider === provider)) { provider = provider || hm.provider; service = service || hm.service; region = region || hm.region; second.push({ cls: "hostname", detail: "managed-service hostname grammar (" + hm.provider + " " + hm.service + ")" }); }
  if (provider && vendorProviders.includes(provider)) second.push({ cls: "edge-header", detail: "edge headers of the same provider" });
  else if (!provider && vendorProviders.length) { provider = vendorProviders[0]; second.push({ cls: "edge-header", detail: "edge headers" }); }
  if (provider && issuerProviders.includes(provider)) second.push({ cls: "certificate", detail: "certificate issuer class" });
  signals.push(...second);
  if (!provider) return { label: "UNKNOWN", reason: privateIp ? "private or loopback server address" : "address not in any vendored provider range; no second signal", signals: [] };
  if (ipHit && ipHit.kind !== "asn") label = second.length ? "CONFIRMED" : "INFERRED";
  else if (ipHit) label = "INFERRED";
  else label = second.some((s) => s.cls === "hostname") && second.length >= 2 ? "INFERRED" : second.length ? "INFERRED" : "UNKNOWN";
  let reason = null;
  if (ipHit && ds && ds.stale) { label = down(label); reason = "IP range data is " + ds.ageDays + " days older than the scan (> " + STALE_DAYS + "): downgraded one level"; }
  const place = region ? places.describeRegion(provider, region) : null;
  return { label, provider, name: PROVIDER_NAMES[provider] || provider, service: service || null, region: region || null, city: place ? place.city : null, country: place ? place.country : null, signals, reason, addresses: { distinct: ips.length, form: ips.some((x) => /\//.test(x)) ? "network prefix (not provider-attributed at ingest)" : "provider-attributed address" } };
}

function buildGraph(out, detections, R, cl, clEps) {
  const nodes = [], edges = [], attrs = [];
  const reverseAlias = {};
  if (R && R.aliases) for (const [k, v] of Object.entries(R.aliases)) reverseAlias[v] = k;
  const techKey = (name) => reverseAlias[name] || name;
  for (const d of detections) {
    if (d.label === "candidate") continue;
    const claims = techrules.claimsFor(d);
    if (!claims.length) continue;
    nodes.push({ type: "Technology", key: techKey(d.tech), attrs: { layer: d.layer || null, cats: d.cats.slice(0, 3), engineLabel: d.label, versions: d.versions.length ? d.versions : undefined }, claims });
  }
  // Provider regions (host locatedIn region).
  for (const h of out.hosts) {
    const p = h.provider;
    if (!p || p.label === "UNKNOWN" || !p.provider) continue;
    const key = p.provider + (p.region ? ":" + p.region : "");
    const w = p.label === "CONFIRMED" ? 8 : 3;
    const ev = (h.evidence || []).slice(0, 2);
    nodes.push({ type: "Region", key, attrs: { provider: p.provider, region: p.region || null, city: p.city || null }, claims: [{ signal: "provider-attribution", w, direct: p.label === "CONFIRMED", ev, family: "infra" }] });
    edges.push({ type: "locatedIn", from: { type: "Host", key: hostKeyOf(h.host, out) }, to: { type: "Region", key }, claims: [{ signal: "provider-attribution", w, direct: p.label === "CONFIRMED", ev, family: "infra" }] });
  }
  // Services and Endpoint partOf Service (membership is INFERRED).
  out.services.forEach((s, i) => {
    const skey = s.id + ":" + s.name;
    nodes.push({ type: "Service", key: skey, attrs: { name: s.name, endpoints: s.endpointCount, stable: s.stable }, claims: [{ signal: "service-cluster", w: 3, ev: s.evidence, family: "service" }] });
    const c = cl.clusters[i];
    for (const j of c.members.slice(0, 200)) edges.push({ type: "partOf", from: { type: "Endpoint", key: clEps[j].key }, to: { type: "Service", key: skey }, claims: [{ signal: "service-cluster", w: 3, ev: [clEps[j].ref], family: "service" }] });
    for (const r of s.layers.origin) edges.push({ type: "uses", from: { type: "Service", key: skey }, to: { type: "Technology", key: techKey(r.tech) }, claims: [{ signal: "service-runtime", w: 3, ev: s.evidence.slice(0, 1), family: "technology" }] });
    for (const g of s.layers.gateway) if (GATEWAY_TECH[g.gateway]) edges.push({ type: "dependsOn", from: { type: "Service", key: skey }, to: { type: "Technology", key: techKey(GATEWAY_TECH[g.gateway]) }, claims: [{ signal: "service-gateway", w: 3, ev: s.evidence.slice(0, 1), family: "infra" }] });
  });
  return { nodes, edges, attrs };
}

// The knowledge graph keys hosts by URL host (with a port when present).
function hostKeyOf(hostname, out) { void out; return hostname; }

module.exports = { run, attribute, datasetInfo, keyConvention, serverToken, SCHEMA };
