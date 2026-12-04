"use strict";

// Contract metadata of one operation (v3 M3), from value-free evidence:
// redacted URLs (query parameter NAMES), header names and the guarded header
// values kept at ingest (rate limits, versions), request / response shapes,
// statuses per state. Pure.

const topKeys = (shape) => (shape && shape.t === "object" ? Object.keys(shape.k || {}) : []);
const has = (shape, k) => topKeys(shape).includes(k);
const anyKey = (shape, re) => topKeys(shape).some((k) => re.test(k));

// API style of one request sample. Returns { style, signals[] }.
function apiStyle(s) {
  const path = s.path || "", mime = String(s.mime || "").toLowerCase(), q = s.query || [];
  const rk = topKeys(s.reqShape), sig = [];
  if (/graphql/i.test(path) || (rk.includes("query") && (rk.includes("variables") || rk.includes("operationName"))) || q.includes("operationName") || (q.includes("extensions") && q.includes("variables"))) return { style: "graphql", signals: ["path or request keys query/variables/operationName"] };
  if (rk.includes("jsonrpc") && rk.includes("method")) return { style: "json-rpc", signals: ["request keys jsonrpc + method"] };
  if (/\/trpc\//i.test(path)) return { style: "trpc", signals: ["/trpc/ path"] };
  if (/grpc-web/.test(mime)) return { style: "grpc-web", signals: ["content-type grpc-web"] };
  if (/connect\+|application\/proto/.test(mime) || (s.reqHeaderNames || []).includes("connect-protocol-version")) return { style: "connect", signals: ["Connect protocol headers / content type"] };
  if (/^\/[a-z][\w]*(\.[a-z][\w]*)+\/[A-Z][\w]*$/.test(path)) return { style: "rpc-service-method", signals: ["/pkg.Service/Method path"] };
  if (/\/rest\/v1\//.test(path) || (s.respHeaderNames || []).includes("content-range") && q.some((x) => /^(select|order)$/.test(x))) return { style: "postgrest", signals: ["PostgREST path / select= / Content-Range"] };
  if (/\/odata\//i.test(path) || q.some((x) => /^\$(select|filter|expand|orderby|top|skip)$/.test(x))) return { style: "odata", signals: ["OData $-query options"] };
  if (/firestore\.googleapis\.com/.test(s.host || "")) return { style: "firestore", signals: ["Firestore host"] };
  if (/vnd\.api\+json/.test(mime) || (has(s.respShape, "data") && (has(s.respShape, "included") || has(s.respShape, "links")) && has(s.respShape, "data"))) return { style: "json:api", signals: ["JSON:API media type / data + included/links"] };
  if (has(s.respShape, "_links") || has(s.respShape, "_embedded")) return { style: "hal", signals: ["_links / _embedded"] };
  if (/event-stream/.test(mime)) return { style: "sse", signals: ["text/event-stream"] };
  if (s.resourceType === "websocket") return { style: "websocket", signals: ["WebSocket"] };
  if (/json/.test(mime)) return { style: "rest-json", signals: ["JSON over HTTP"] };
  if (/xml/.test(mime)) return { style: "xml", signals: ["XML"] };
  return { style: "other", signals: sig };
}

// Authentication of an operation from all its samples.
//   samples: [{ state, status, reqHeaderNames, authScheme, cookiesSent }]
function authOf(samples) {
  const out = [];
  const bearer = samples.filter((s) => /^bearer$/i.test(s.authScheme || ""));
  if (bearer.length) out.push({ scheme: "bearer", samples: bearer.length });
  const keyHdr = new Set();
  for (const s of samples) for (const h of s.reqHeaderNames || []) if (/^(x-api-key|api-key|apikey|x-auth-token|x-access-token|x-client-key)$/i.test(h)) keyHdr.add(h.toLowerCase());
  if (keyHdr.size) out.push({ scheme: "apiKeyHeader", headers: Array.from(keyHdr) });
  const sessionCookies = new Set();
  for (const s of samples) if (s.state === "session") for (const c of s.cookiesSent || []) sessionCookies.add(c);
  if (sessionCookies.size && !bearer.length) out.push({ scheme: "cookie", cookies: Array.from(sessionCookies).slice(0, 12) });
  // Enforcement evidence: a guest denied while a session is allowed.
  const guestDeny = samples.some((s) => s.state === "guest" && (s.status === 401 || s.status === 403));
  const sessAllow = samples.some((s) => s.state === "session" && s.status >= 200 && s.status < 300);
  const guestAllow = samples.some((s) => s.state === "guest" && s.status >= 200 && s.status < 300);
  const enforcement = guestDeny && sessAllow ? { required: true, label: "CONFIRMED", reason: "guest " + samples.find((s) => s.state === "guest" && (s.status === 401 || s.status === 403)).status + ", session 2xx" }
    : guestAllow ? { required: false, label: "CONFIRMED", reason: "a guest request succeeded" }
      : sessAllow ? { required: null, label: "UNKNOWN", reason: "only observed with a session (no guest call to compare)" } : null;
  if (enforcement) out.push({ scheme: "enforcement", enforcement });
  return out;
}

const PAGE_Q = /^(page|p|page_?number|pageNumber)$/i, SIZE_Q = /^(per_?page|page_?size|pageSize|limit|size|count|first|last|take|max_?results)$/i, OFFSET_Q = /^(offset|skip|start|from)$/i, CURSOR_Q = /^(cursor|after|before|page_?token|pageToken|next_?token|continuation|since_?id|max_?id|starting_?after|ending_before)$/i;
function paginationOf(samples) {
  const q = new Set(samples.flatMap((s) => s.query || []));
  const resp = samples.map((s) => s.respShape).filter(Boolean);
  const respKeys = new Set(resp.flatMap((r) => topKeys(r)));
  const deep = (r, path) => { let x = r; for (const k of path) { if (!x || x.t !== "object" || !x.k[k]) return false; x = x.k[k]; } return true; };
  const signals = [];
  let style = null;
  if ([...q].some((x) => CURSOR_Q.test(x)) || [...respKeys].some((k) => /^(next_?cursor|nextCursor|next_?page_?token|nextPageToken|cursor|has_?more|hasMore|hasNextPage)$/.test(k)) || resp.some((r) => deep(r, ["pageInfo", "endCursor"]) || deep(r, ["data", "pageInfo"]))) { style = resp.some((r) => deep(r, ["pageInfo", "endCursor"])) ? "relay-cursor" : "cursor"; signals.push("cursor parameter / next cursor in the response"); }
  else if ([...q].some((x) => OFFSET_Q.test(x))) { style = "offset-limit"; signals.push("offset / limit parameters"); }
  else if ([...q].some((x) => PAGE_Q.test(x))) { style = "page-number"; signals.push("page parameter"); }
  if (samples.some((s) => (s.respHeaderNames || []).includes("link"))) signals.push("Link header (RFC 8288)");
  if ([...respKeys].some((k) => /^(total|total_?count|totalCount|count|total_?pages|totalPages)$/.test(k))) signals.push("total count in the response");
  if (!style && !signals.length) return null;
  return { style: style || "unknown", params: [...q].filter((x) => PAGE_Q.test(x) || SIZE_Q.test(x) || OFFSET_Q.test(x) || CURSOR_Q.test(x)), signals };
}

// IETF RateLimit (draft) and X-RateLimit-* values kept at ingest.
function rateLimitOf(samples) {
  const out = {};
  for (const s of samples) {
    const h = s.respHeaders || {};
    for (const [k, v] of Object.entries(h)) {
      if (/^\[REDACTED/.test(String(v))) continue;
      if (/^(ratelimit-policy)$/.test(k)) out.policy = String(v).slice(0, 120);
      else if (/^(ratelimit|ratelimit-limit|x-ratelimit-limit|x-rate-limit-limit)$/.test(k)) { const m = /(\d+)/.exec(String(v)); if (m) out.limit = Number(m[1]); out.header = k; }
      else if (/^(ratelimit-remaining|x-ratelimit-remaining|x-rate-limit-remaining)$/.test(k)) { const m = /(\d+)/.exec(String(v)); if (m) out.remainingSeen = Math.min(out.remainingSeen != null ? out.remainingSeen : Infinity, Number(m[1])); }
      else if (/^(ratelimit-reset|x-ratelimit-reset|x-rate-limit-reset)$/.test(k)) { const m = /(\d+)/.exec(String(v)); if (m) out.reset = Number(m[1]); }
      else if (k === "retry-after") out.retryAfterSeen = true;
    }
    if (s.status === 429) out.throttled = (out.throttled || 0) + 1;
  }
  return Object.keys(out).length ? out : null;
}

// Error envelope of 4xx/5xx responses.
function errorModelOf(samples) {
  const kinds = new Set();
  for (const s of samples) {
    if (!(s.status >= 400) || !s.respShape) continue;
    const r = s.respShape;
    if (/problem\+json/.test(String(s.mime || "")) || (has(r, "type") && has(r, "title") && (has(r, "status") || has(r, "detail")))) kinds.add("RFC 9457 problem+json");
    else if (has(r, "errors") && r.k.errors.t === "array") kinds.add("errors[] array (GraphQL / JSON:API style)");
    else if (has(r, "error") && r.k.error.t === "object") kinds.add("{ error: { code, message } }");
    else if (has(r, "error") || has(r, "message")) kinds.add("{ error | message } flat");
    else kinds.add("custom (" + topKeys(r).slice(0, 4).join(",") + ")");
  }
  return kinds.size ? Array.from(kinds) : null;
}

function versioningOf(samples) {
  const v = new Set();
  for (const s of samples) {
    const m = /\/(v\d{1,2}(?:\.\d+)?|20\d\d-\d\d-\d\d)(?=\/|$)/.exec(s.path || ""); if (m) v.add("path " + m[1]);
    for (const h of s.reqHeaderNames || []) if (/^(api-version|x-api-version|accept-version)$/i.test(h)) v.add("header " + h.toLowerCase());
    for (const k of ["api-version", "x-api-version", "deprecation", "sunset"]) if ((s.respHeaders || {})[k] && !/^\[REDACTED/.test(s.respHeaders[k])) v.add(k + ": " + String(s.respHeaders[k]).slice(0, 40));
  }
  return v.size ? Array.from(v) : null;
}

function cachingOf(samples) {
  const out = {};
  for (const s of samples) {
    if ((s.respHeaderNames || []).includes("etag")) out.etag = true;
    if ((s.reqHeaderNames || []).some((h) => /^if-none-match$/i.test(h))) out.conditional = true;
    if ((s.reqHeaderNames || []).some((h) => /^idempotency-key$/i.test(h))) out.idempotencyKey = true;
  }
  return Object.keys(out).length ? out : null;
}

module.exports = { apiStyle, authOf, paginationOf, rateLimitOf, errorModelOf, versioningOf, cachingOf, topKeys };
