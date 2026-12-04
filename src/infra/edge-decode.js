"use strict";

// Ingest-time edge / gateway / trace header decoder (v3 M7, research 04 C1).
//
// Runs on RAW header values inside redaction (src/redact/ingest.js) and
// returns only decoded, value-free facts; the raw values are then redacted
// as before. Kept: CDN / PaaS vendor and POP codes (IATA-style data-centre
// codes the vendor publishes), cache status, gateway / mesh presence and
// latencies, Server-Timing metric names and durations, trace-header SHAPES
// (version / flags, never ids), the clock skew between an id's embedded time
// and the response time, the ETag FORMAT family (with the file-mtime as a
// month bucket). Never kept: any id, token, trace id, request id, cookie,
// client country or free text.
//
// Every grammar is strict and bounded (no nested quantifiers over untrusted
// text); a value that does not match its grammar is counted in `unmatched`,
// never guessed.

const MAX_VALUE = 2048;
const ULID_ALPHA = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function lowerMap(h) {
  const o = {};
  if (!h || typeof h !== "object") return o;
  for (const k of Object.keys(h).slice(0, 300)) {
    const v = h[k];
    if (v == null) continue;
    const key = String(k).toLowerCase();
    const s = String(v).slice(0, MAX_VALUE);
    o[key] = o[key] != null ? o[key] + ", " + s : s;
  }
  return o;
}

function ulidMs(u) {
  if (!/^[0-7][0-9A-HJKMNP-TV-Z]{9}/i.test(u)) return null;
  let t = 0;
  for (const c of String(u).slice(0, 10).toUpperCase()) { const i = ULID_ALPHA.indexOf(c); if (i < 0) return null; t = t * 32 + i; }
  return t;
}

// Value-free shape of an id-like header value.
function idShape(v) {
  const s = String(v || "").trim();
  if (!s) return "empty";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-([1-8])[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(s)) return "uuid-v" + s[14];
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return "uuid";
  if (/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i.test(s)) return "ulid";
  if (/^[0-9a-f]{32}$/i.test(s)) return "hex32";
  if (/^[0-9a-f]{16}$/i.test(s)) return "hex16";
  if (/^[0-9a-f]{8,64}$/i.test(s)) return "hex";
  if (/^\d{1,20}$/.test(s)) return "numeric";
  if (/^[A-Za-z0-9+/=_-]{12,200}$/.test(s)) return "base64-like";
  return "other";
}

const monthOf = (ms) => { const d = new Date(ms); return Number.isFinite(d.getTime()) ? d.getUTCFullYear() + "-" + String(d.getUTCMonth() + 1).padStart(2, "0") : null; };
// Skew between an id's embedded time and the response time (seconds, 0.01 s
// resolution); null when either is missing or it is implausible (> 1 day).
function skewS(idMs, respMs) {
  if (!Number.isFinite(idMs) || !Number.isFinite(respMs)) return null;
  const d = (idMs - respMs) / 1000;
  return Math.abs(d) > 86400 ? null : Math.round(d * 100) / 100;
}

// ---- Server-Timing (W3C): metric names + durations; desc only when it is a
// cache-status enum (HIT / MISS / ...); never cfL4 (client connection
// statistics) and never free text.
const ST_SAFE_DESC = /^[A-Za-z][A-Za-z0-9 _.:-]{0,39}$/;
function parseServerTiming(v, max) {
  const out = [];
  for (const raw of String(v || "").slice(0, MAX_VALUE).split(",").slice(0, 32)) {
    const parts = raw.split(";").map((x) => x.trim());
    const name = parts.shift();
    if (!/^[A-Za-z][A-Za-z0-9_.-]{0,40}$/.test(name || "")) continue;
    const m = { name };
    for (const p of parts.slice(0, 6)) {
      const i = p.indexOf("=");
      if (i < 0) continue;
      const k = p.slice(0, i).trim().toLowerCase();
      let val = p.slice(i + 1).trim();
      if (/^".*"$/.test(val)) val = val.slice(1, -1);
      if (k === "dur" && /^\d{1,9}(\.\d{1,6})?$/.test(val)) m.dur = Math.round(parseFloat(val) * 10) / 10;
      else if (k === "desc" && name !== "cfL4" && ST_SAFE_DESC.test(val)) { const c = normCache(val); if (c) m.desc = c; } // free text (could be a name) is never kept
    }
    out.push(m);
    if (out.length >= (max || 16)) break;
  }
  return out;
}
// The header value as it may be kept at rest.
function reduceServerTiming(v) {
  return parseServerTiming(v, 16).map((m) => m.name + (m.dur != null ? ";dur=" + m.dur : "") + (m.desc ? ";desc=\"" + m.desc + "\"" : "")).join(", ");
}

// ---- ETag format families (research 04 C4.1; verified from server source).
function etagClass(v, respMs) {
  const s = String(v || "").trim().slice(0, 200);
  if (!s) return null;
  const weak = /^W\//.test(s);
  const body = s.replace(/^W\//, "");
  const out = { family: "other", weak };
  const plausibleSec = (sec) => sec >= 631152000 && sec <= (respMs ? respMs / 1000 + 400 * 86400 : 4102444800); // 1990 .. now + 400 days
  let m;
  if ((m = /^"([0-9a-f]{1,16})-([0-9a-f]{1,16})"$/.exec(body))) {
    const a = parseInt(m[1], 16), b = parseInt(m[2], 16);
    if (m[2].length >= 10 && m[2].length <= 12 && plausibleSec(b / 1000)) { out.family = "node-stat"; out.mtimeMonth = monthOf(b); out.size = a; }
    else if (m[1].length >= 7 && m[1].length <= 9 && plausibleSec(a)) { out.family = "nginx"; out.mtimeMonth = monthOf(a * 1000); out.size = b; }
    else if (m[2].length >= 12 && m[2].length <= 14 && plausibleSec(b / 1e6)) { out.family = "apache"; out.mtimeMonth = monthOf(b / 1000); out.size = a; }
    else out.family = "hex-pair";
  } else if ((m = /^"([0-9a-f]{1,16})-([0-9a-f]{1,16})-([0-9a-f]{12,14})(-gzip|-br|-deflate)?"$/.exec(body))) {
    const mt = parseInt(m[3], 16) / 1e6;
    out.family = plausibleSec(mt) ? "apache" : "hex-triple";
    if (out.family === "apache") { out.mtimeMonth = monthOf(mt * 1000); out.size = parseInt(m[2], 16); out.inode = true; }
    if (m[4]) out.suffix = m[4].slice(1);
  } else if ((m = /^"([0-9a-f]{1,16})-([0-9a-f]{12,14})(-gzip|-br|-deflate)"$/.exec(body))) {
    out.family = "apache"; out.mtimeMonth = monthOf(parseInt(m[2], 16) / 1000); out.size = parseInt(m[1], 16); out.suffix = m[3].slice(1);
  } else if (/^"[0-9a-f]{1,8}-[A-Za-z0-9+/]{27}"$/.test(body)) out.family = weak ? "express" : "node-etag";
  else if (/^"[0-9a-f]{32}-\d{1,5}"$/.test(body)) out.family = "s3-multipart";
  else if (/^"[0-9a-f]{32}"$/.test(body)) out.family = "md5-hex";
  else if (/^"0x8D[0-9A-F]{13}"$/.test(body)) out.family = "azure-blob";
  else if (/^"[0-9a-z]{6,24}"$/.test(body) && /[g-z]/.test(body)) out.family = "base36";
  else if (/^"[0-9a-f]{8,64}"$/.test(body)) out.family = "hex" + (body.length - 2);
  else if (/^"[A-Za-z0-9+/=_-]{8,100}"$/.test(body)) out.family = "base64-like";
  if (out.size != null && !(out.size >= 0 && out.size < 1e12)) delete out.size;
  return out;
}

// ---- RFC 9211 Cache-Status: cache names + hit / fwd reason.
function parseCacheStatus(v) {
  const out = [];
  for (const raw of String(v || "").slice(0, 600).split(",").slice(0, 6)) {
    const parts = raw.split(";").map((x) => x.trim());
    let name = parts.shift() || "";
    if (/^".*"$/.test(name)) name = name.slice(1, -1);
    if (!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,40}$/.test(name)) continue;
    const e = { name };
    for (const p of parts) { if (p === "hit") e.hit = true; const m = /^fwd=([a-z-]{1,20})$/.exec(p); if (m) e.fwd = m[1]; }
    out.push(e);
  }
  return out;
}

function normCache(v) {
  const s = String(v || "").trim().toUpperCase();
  const m = /^(HIT|MISS|EXPIRED|BYPASS|DYNAMIC|REVALIDATED|UPDATING|STALE|PRERENDER|NONE|UNKNOWN|REFRESHHIT|ERROR|PASS|DEFERRED)\b/.exec(s.replace(/\s+FROM\s+.*$/, "").replace(/\s+/g, ""));
  return m ? m[1] : null;
}

const SAFE_TOKEN = /^[A-Za-z][A-Za-z0-9._\/-]{0,30}$/;
const ENV_ALLOW = /^(production|prod|staging|stage|preview|development|dev|qa|uat|canary|sandbox|test|testing|demo)$/i;

// Main entry: raw headers (any case) -> edge facts (value-free) or null.
//   opts.responseTime: ms since epoch (CDP Response.responseTime)
//   opts.dir: "response" (default) | "request"
function decodeEdge(headers, opts) {
  const o = opts || {};
  const h = lowerMap(headers);
  const names = Object.keys(h);
  if (!names.length) return null;
  const respMs = Number.isFinite(o.responseTime) ? o.responseTime : null;
  const e = { v: 1 };
  const vendors = new Set(), gateways = new Set(), hints = new Set();
  const pops = [], traces = [], ids = [];
  const timing = {};
  let unmatched = 0;
  const pop = (vendor, code, role, extra) => { if (pops.length < 12) pops.push(Object.assign({ vendor, code, role }, extra || {})); };
  const num = (s, max) => { const m = /^\s*(\d{1,7}(?:\.\d{1,6})?)\s*(ms)?\s*$/i.exec(String(s)); return m && parseFloat(m[1]) <= (max || 1e7) ? Math.round(parseFloat(m[1]) * 100) / 100 : null; };

  // --- CDN / PaaS edges
  if (h["cf-ray"] != null) {
    const m = /^[0-9a-f]{16}-([A-Z]{3})$/.exec(h["cf-ray"].trim());
    vendors.add("cloudflare");
    if (m) pop("cloudflare", m[1], "edge"); else unmatched++;
  }
  if (h["cf-cache-status"] != null) { vendors.add("cloudflare"); }
  if (h["x-amz-cf-pop"] != null) {
    const list = h["x-amz-cf-pop"].split(",").map((x) => x.trim()).slice(0, 4);
    vendors.add("cloudfront");
    list.forEach((x, i) => { const m = /^([A-Z]{3})(\d{1,3})-([A-Z]\d{1,3})$/.exec(x); if (m) pop("cloudfront", m[1], i === list.length - 1 ? "edge" : "edge-hop", { facility: +m[2] }); else unmatched++; });
  }
  if (h["x-amz-cf-id"] != null) vendors.add("cloudfront");
  if (h["x-served-by"] != null) {
    const list = h["x-served-by"].split(",").map((x) => x.trim()).filter(Boolean).slice(0, 4);
    const ok = list.map((x) => /^cache-([a-z]{3})?[a-z0-9-]{0,40}-([A-Z]{3})$/.exec(x));
    if (ok.length && ok.every(Boolean)) {
      vendors.add("fastly");
      ok.forEach((m, i) => pop("fastly", m[2], i === ok.length - 1 ? "edge" : "shield"));
    } else unmatched++;
  }
  if (h["x-timer"] != null) {
    const m = /^S(\d{10})\.(\d{1,6}),VS(\d{1,7}),VE(\d{1,7})$/.exec(h["x-timer"].trim());
    if (m) { vendors.add("fastly"); timing.edgeMs = +m[4]; const sk = skewS(+m[1] * 1000 + Math.floor(+m[2].padEnd(6, "0") / 1000), respMs); if (sk != null) e.edgeClockSkewS = sk; }
    else unmatched++;
  }
  if (h["x-vercel-id"] != null) {
    const m = /^((?:[a-z]{2,4}\d{1,2}::){1,4})([a-z0-9]{3,10})-(\d{13})-([0-9a-f]{6,16})$/.exec(h["x-vercel-id"].trim());
    vendors.add("vercel");
    if (m) {
      const regions = m[1].split("::").filter(Boolean);
      regions.forEach((r, i) => pop("vercel", r, i === 0 ? "edge" : i === regions.length - 1 ? "function" : "hop"));
      const sk = skewS(+m[3], respMs); if (sk != null) traces.push({ h: "x-vercel-id", shape: "vercel", skewS: sk });
    } else unmatched++;
  }
  if (h["x-vercel-cache"] != null) vendors.add("vercel");
  if (h["fly-request-id"] != null) {
    const m = /^([0-7][0-9A-HJKMNP-TV-Z]{25})-([a-z]{3})$/i.exec(h["fly-request-id"].trim());
    vendors.add("fly");
    if (m) { pop("fly", m[2].toLowerCase(), "edge"); const sk = skewS(ulidMs(m[1]), respMs); if (sk != null) traces.push({ h: "fly-request-id", shape: "ulid", skewS: sk }); }
    else unmatched++;
  }
  if (h["x-nf-request-id"] != null) {
    vendors.add("netlify");
    const v = h["x-nf-request-id"].trim();
    if (/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i.test(v)) { const sk = skewS(ulidMs(v), respMs); traces.push({ h: "x-nf-request-id", shape: "ulid", skewS: sk }); } else unmatched++;
  }
  if (h["x-azure-ref"] != null || h["x-fd-healthprobe"] != null || h["x-azure-fdid"] != null) vendors.add("azure-front-door");
  if (names.some((n) => /^(akamai-grn|x-akamai-[a-z-]{1,40})$/.test(n))) vendors.add("akamai");
  if (h["x-edge-location"] != null) { vendors.add("keycdn"); const m = /^([A-Za-z]{2,6})$/.exec(h["x-edge-location"].trim()); if (m) pop("keycdn", m[1].toUpperCase(), "edge"); }
  if (h["cdn-pullzone"] != null || h["cdn-uid"] != null) vendors.add("bunny");
  if (h["rndr-id"] != null || h["x-render-origin-server"] != null) {
    vendors.add("render");
    const v = h["x-render-origin-server"];
    if (v != null) { if (SAFE_TOKEN.test(v.trim())) e.originServer = v.trim().toLowerCase(); else unmatched++; }
  }
  if (h["x-github-request-id"] != null) vendors.add("github-pages");
  if (names.some((n) => /^x-goog-[a-z-]{1,40}$/.test(n)) || h["x-guploader-uploadid"] != null) vendors.add("google-cloud-storage");
  if (h["x-amz-request-id"] != null && h["x-amz-id-2"] != null) vendors.add("aws-s3");
  if (h["x-ms-request-id"] != null && h["x-ms-version"] != null) vendors.add("azure-storage");

  // --- Server / Via tokens (values already kept verbatim at ingest)
  const server = (h.server || "").trim();
  if (server) {
    const sv = server.toLowerCase();
    if (sv === "cloudflare") vendors.add("cloudflare");
    else if (sv === "vercel") vendors.add("vercel");
    else if (sv === "netlify") vendors.add("netlify");
    else if (/^(google frontend|esf|gse|gws)$/.test(sv)) vendors.add("google-frontend");
    else if (sv === "amazons3") vendors.add("aws-s3");
    else if (/^akamai(ghost|netstorage)$/.test(sv)) vendors.add("akamai");
    else if (sv === "keycdn-engine") vendors.add("keycdn");
    else if (sv === "github.com") vendors.add("github-pages");
    else if (/^(envoy|istio-envoy)$/.test(sv)) gateways.add("envoy");
    else if (/^microsoft-azure-application-gateway/.test(sv)) gateways.add("azure-app-gateway");
    else if (/^fly\//.test(sv)) vendors.add("fly");
    const b = /^bunnycdn-([a-z]{2,3})\d{0,4}-\d{1,5}$/i.exec(server);
    if (b) { vendors.add("bunny"); pop("bunny", b[1].toUpperCase(), "edge"); }
  }
  for (const tok of String(h.via || "").split(",").map((x) => x.trim()).filter(Boolean).slice(0, 6)) {
    const t = tok.toLowerCase();
    if (/\(cloudfront\)$/.test(t)) vendors.add("cloudfront");
    else if (/\bvegur$|\bheroku-router$/.test(t)) vendors.add("heroku");
    else if (/^1\.1 google$/.test(t)) vendors.add("google-frontend");
    else if (/^2 fly\.io$|\bfly\.io$/.test(t)) vendors.add("fly");
    else if (/\bvarnish\b/.test(t)) hints.add("varnish");
    else if (/^kong\/[\d.]{1,12}$|\bkong\/[\d.]{1,12}$/.test(t)) gateways.add("kong");
    else if (/\bcaddy$/.test(t)) hints.add("caddy");
    else if (/\bapisix\b/.test(t)) gateways.add("apisix");
  }

  // --- Cache status
  const cacheSrc = ["cf-cache-status", "x-vercel-cache", "x-nextjs-cache", "x-cache", "x-cache-status", "x-proxy-cache"].find((n) => h[n] != null);
  if (cacheSrc) {
    const first = String(h[cacheSrc]).split(",").map((x) => x.trim());
    const c = normCache(first[first.length - 1]);
    if (c) { e.cache = c; e.cacheSrc = cacheSrc; } else unmatched++;
    if (cacheSrc === "x-cache" && /from cloudfront/i.test(h["x-cache"])) vendors.add("cloudfront");
  }
  if (h["cache-status"] != null) { const cs = parseCacheStatus(h["cache-status"]); if (cs.length) { e.cacheStatus = cs; if (!e.cache) { const last = cs[cs.length - 1]; e.cache = last.hit ? "HIT" : last.fwd ? "MISS" : undefined; if (e.cache) e.cacheSrc = "cache-status"; } if (cs.some((x) => /netlify/i.test(x.name))) vendors.add("netlify"); } else unmatched++; }
  if (h.age != null && /^\d{1,9}$/.test(h.age.trim())) e.age = +h.age.trim();

  // --- Gateways / mesh and their latencies
  if (h["x-envoy-upstream-service-time"] != null) { gateways.add("envoy"); const n = num(h["x-envoy-upstream-service-time"]); if (n != null) timing.upstreamMs = n; else unmatched++; }
  if (names.some((n) => /^x-envoy-[a-z-]{1,40}$/.test(n))) gateways.add("envoy");
  if (h["x-envoy-decorator-operation"] != null) hints.add("envoy-decorator-operation");
  for (const [n, k] of [["x-kong-upstream-latency", "kongUpstreamMs"], ["x-kong-proxy-latency", "kongProxyMs"], ["x-kong-response-latency", "kongResponseMs"]]) {
    if (h[n] == null) continue;
    gateways.add("kong");
    const v = num(h[n]); if (v != null) timing[k] = v; else unmatched++;
  }
  if (h["x-kong-request-id"] != null) { gateways.add("kong"); ids.push({ h: "x-kong-request-id", shape: idShape(h["x-kong-request-id"]) }); }
  if (h["x-amz-apigw-id"] != null || h["x-amzn-errortype"] != null || names.some((n) => /^x-amzn-remapped-/.test(n))) gateways.add("aws-api-gateway");
  if (h["x-amzn-requestid"] != null) { hints.add("aws-request-id"); ids.push({ h: "x-amzn-requestid", shape: idShape(h["x-amzn-requestid"]) }); }
  if (h["x-apigw-request-id"] != null || names.some((n) => /^x-apim-/.test(n))) gateways.add("azure-apim");
  if (h["x-runtime"] != null) { const m = /^\s*(\d{1,4}\.\d{1,9})\s*$/.exec(h["x-runtime"]); if (m) { timing.runtimeMs = Math.round(parseFloat(m[1]) * 100000) / 100; hints.add("x-runtime"); } else unmatched++; }
  if (h["x-response-time"] != null) { const v = num(h["x-response-time"]); if (v != null) timing.responseTimeMs = v; else unmatched++; }
  if (h["x-process-time"] != null) { const v = num(h["x-process-time"], 3600); if (v != null) { timing.processTime = v; hints.add("x-process-time"); } else unmatched++; }
  if (h["server-timing"] != null) {
    const st = parseServerTiming(h["server-timing"], 12);
    if (st.length) {
      e.serverTiming = st;
      if (st.some((m) => /^cf[A-Z]/.test(m.name))) vendors.add("cloudflare");
      for (const m of st) {
        if (m.name === "cfCacheStatus" && m.desc && !e.cache) { const c = normCache(m.desc); if (c) { e.cache = c; e.cacheSrc = "server-timing"; } }
        if (m.name === "cdn-cache" && m.desc && !e.cache) { const c = normCache(m.desc); if (c) { e.cache = c; e.cacheSrc = "server-timing"; } }
      }
    } else unmatched++;
  }

  // --- Trace propagation (shapes only; ids never kept)
  const tp = h.traceparent != null ? ["traceparent", h.traceparent] : h.traceresponse != null ? ["traceresponse", h.traceresponse] : null;
  if (tp) {
    const m = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/.exec(String(tp[1]).trim());
    if (m) {
      const flags = parseInt(m[4], 16);
      const t = { h: tp[0], shape: "w3c", version: m[1], sampled: !!(flags & 1), random: !!(flags & 2) };
      const epoch = parseInt(m[2].slice(0, 8), 16) * 1000;
      if (respMs && Math.abs(epoch - respMs) < 400 * 86400000) t.xrayStyle = true; // OTel AwsXRayIdGenerator puts the epoch first
      traces.push(t);
    } else { traces.push({ h: tp[0], shape: "other" }); unmatched++; }
  }
  if (h.tracestate != null) {
    const keys = new Set();
    for (const mem of String(h.tracestate).split(",").slice(0, 32)) {
      const k = (mem.split("=")[0] || "").trim().toLowerCase();
      const vendorKey = k.indexOf("@") >= 0 ? k.split("@").pop() : k;
      if (/^(dd|dt|nr|rojo|congo|es|ot|sentry|az|msft|elastic|ibm|in|sw|lightstep|honeycomb|datadog|newrelic)$/.test(vendorKey)) keys.add(vendorKey);
    }
    traces.push({ h: "tracestate", shape: "w3c-state", vendors: Array.from(keys).sort().slice(0, 8) });
  }
  if (h["x-amzn-trace-id"] != null) {
    const v = String(h["x-amzn-trace-id"]);
    const m = /(?:^|;)\s*Root=1-([0-9a-f]{8})-[0-9a-f]{24}(?:;|$)/.exec(v);
    if (m) {
      const ms = parseInt(m[1], 16) * 1000;
      const t = { h: "x-amzn-trace-id", shape: "xray", month: monthOf(ms) };
      const sk = skewS(ms, respMs); if (sk != null) t.skewS = Math.round(sk);
      const s = /(?:^|;)\s*Sampled=([01?])/.exec(v); if (s) t.sampled = s[1] === "1" ? true : s[1] === "0" ? false : null;
      if (/(?:^|;)\s*Parent=[0-9a-f]{16}/.test(v)) t.parent = true;
      traces.push(t);
    } else if (/(?:^|;)\s*(Self|Root)=/.test(v)) traces.push({ h: "x-amzn-trace-id", shape: "xray-other" });
    else { traces.push({ h: "x-amzn-trace-id", shape: "other" }); unmatched++; }
  }
  if (h.b3 != null) {
    const m = /^([0-9a-f]{16}|[0-9a-f]{32})-[0-9a-f]{16}(?:-([01d]))?(?:-[0-9a-f]{16})?$/.exec(h.b3.trim()) || /^([01d])$/.exec(h.b3.trim());
    traces.push(m ? { h: "b3", shape: "b3-single", sampled: (m[2] || m[1]) === "1" || (m[2] || m[1]) === "d" } : { h: "b3", shape: "other" });
  }
  if (h["x-b3-traceid"] != null) traces.push({ h: "x-b3-traceid", shape: "b3", sampled: h["x-b3-sampled"] != null ? /^(1|true|d)$/i.test(h["x-b3-sampled"].trim()) : undefined });
  if (h["x-datadog-trace-id"] != null) traces.push({ h: "x-datadog-trace-id", shape: /^\d{1,20}$/.test(h["x-datadog-trace-id"].trim()) ? "datadog" : "other", sampled: h["x-datadog-sampling-priority"] != null ? /^[12]$/.test(h["x-datadog-sampling-priority"].trim()) : undefined });
  if (h["sentry-trace"] != null) { const m = /^[0-9a-f]{32}-[0-9a-f]{16}(?:-([01]))?$/.exec(h["sentry-trace"].trim()); traces.push(m ? { h: "sentry-trace", shape: "sentry", sampled: m[1] === "1" ? true : m[1] === "0" ? false : undefined } : { h: "sentry-trace", shape: "other" }); }
  if (h["x-cloud-trace-context"] != null) { const m = /^[0-9a-f]{32}\/\d{1,20}(?:;o=([01]))?$/.exec(h["x-cloud-trace-context"].trim()); traces.push(m ? { h: "x-cloud-trace-context", shape: "gcp", sampled: m[1] === "1" } : { h: "x-cloud-trace-context", shape: "other" }); }
  if (h.baggage != null) {
    const keys = [], b = { h: "baggage", shape: "baggage" };
    for (const mem of String(h.baggage).split(",").slice(0, 64)) {
      const i = mem.indexOf("="); if (i < 1) continue;
      const k = mem.slice(0, i).trim(); const val = decodeURIComponentSafe(mem.slice(i + 1).split(";")[0].trim());
      if (/^[a-z][a-z0-9_.-]{0,40}$/i.test(k) && /^(sentry-[a-z_]{1,30}|dd\.[a-z_.]{1,30}|ot[a-z_.-]{0,20})$/i.test(k)) keys.push(k.toLowerCase());
      if (k === "sentry-environment" && ENV_ALLOW.test(val)) b.environment = val.toLowerCase();
      if (k === "sentry-release" && /^(?:[a-z][\w.-]{0,40}@)?v?\d{1,4}\.\d{1,4}(?:\.\d{1,6})?(?:[-+][a-z][\w.]{0,15})?$/i.test(val)) b.release = val;
    }
    b.keys = Array.from(new Set(keys)).sort().slice(0, 12);
    traces.push(b);
  }
  for (const n of ["x-request-id", "x-correlation-id", "request-id", "x-amz-request-id", "x-ms-request-id", "cf-request-id", "x-trace-id", "x-b3-spanid"]) if (h[n] != null && ids.length < 8) ids.push({ h: n, shape: idShape(h[n]) });

  // --- ETag family (responses only)
  if (o.dir !== "request" && h.etag != null) { const c = etagClass(h.etag, respMs); if (c) e.etag = c; }

  if (vendors.size) e.vendors = Array.from(vendors).sort();
  if (pops.length) e.pops = pops;
  if (gateways.size) e.gateways = Array.from(gateways).sort();
  if (hints.size) e.hints = Array.from(hints).sort();
  if (Object.keys(timing).length) e.timing = timing;
  if (traces.length) e.traces = traces.slice(0, 10);
  if (ids.length) e.ids = ids;
  if (unmatched) e.unmatched = unmatched;
  return Object.keys(e).length > 1 ? e : null;
}

function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

module.exports = { decodeEdge, etagClass, parseServerTiming, reduceServerTiming, parseCacheStatus, idShape, ulidMs, normCache };
