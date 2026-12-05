"use strict";

// Redaction at ingest.
//
// Every CDP event and every in-page result passes through here BEFORE it is
// written to the journal or seen by a collector. Raw values never leave this
// module (and the body worker); everything downstream sees redacted data.
//
//  - URLs anywhere (url, documentURL, initiator stacks, redirect responses,
//    frames) -> redactUrl()
//  - header values: an allowlist of security-relevant headers is kept verbatim
//    (location/referer/link are URL-redacted); Cookie and Set-Cookie keep
//    names and attributes only; Authorization keeps the scheme; everything
//    else becomes [REDACTED:len=N]
//  - request bodies are reduced to key names + body type + length
//  - WebSocket/EventSource payloads are reduced to length (+ shape)
//  - a final leak guard masks any known secret shape that slipped through

const { redactUrl, redactedTag, valueShape } = require("./mask");
const { extractPostKeys } = require("../shared/capture-helpers");
const { redactFreeText } = require("./mask");
const { guardValue } = require("./guard");
const { scrubSecrets } = require("../analyzers/secrets/patterns");
const { decodeEdge, reduceServerTiming } = require("../infra/edge-decode");
const { publishServerIp } = require("../infra/ipranges");

const KEEP_HEADER_VALUES = new Set([
  "content-type", "content-length", "content-encoding", "content-language", "content-disposition",
  "cache-control", "pragma", "expires", "vary", "age", "last-modified", "date",
  "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via",
  "content-security-policy", "content-security-policy-report-only",
  "strict-transport-security", "x-frame-options", "x-content-type-options", "x-xss-protection",
  "referrer-policy", "permissions-policy", "feature-policy",
  "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
  "cross-origin-opener-policy-report-only", "cross-origin-embedder-policy-report-only",
  "access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods",
  "access-control-allow-headers", "access-control-expose-headers", "access-control-max-age",
  "access-control-request-method", "access-control-request-headers", "timing-allow-origin",
  "sourcemap", "x-sourcemap", "x-cache", "x-cache-hits", "cf-cache-status", "x-vercel-cache",
  "x-nextjs-cache", "x-nextjs-prerender", "x-middleware-rewrite", "x-middleware-redirect", "x-matched-path",
  "x-robots-tag", "report-to", "reporting-endpoints", "nel", "clear-site-data", "server-timing",
  "accept-ch", "alt-svc", "x-dns-prefetch-control", "origin-agent-cluster",
  "accept", "accept-encoding", "accept-language", "user-agent", "sec-fetch-site", "sec-fetch-mode",
  "sec-fetch-dest", "sec-fetch-user", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-gpc", "dnt",
  "upgrade-insecure-requests", "purpose", "sec-purpose", "x-requested-with", "range", "if-none-match", "if-modified-since",
  "upgrade", "connection", "sec-websocket-protocol", "sec-websocket-extensions", "sec-websocket-version",
  "non-authoritative-reason", "x-debug-token-link", "transfer-encoding", "keep-alive",
]);
const URL_HEADER_VALUES = new Set(["location", "referer", "origin", "content-location", "refresh"]);

function redactCookieHeader(v) {
  return String(v).split(/;\s*/).filter(Boolean).map((pair) => {
    const i = pair.indexOf("=");
    if (i === -1) return pair.trim().slice(0, 64);
    return pair.slice(0, i).trim().slice(0, 128) + "=" + redactedTag(pair.slice(i + 1));
  }).join("; ");
}

function redactSetCookieLine(line) {
  const parts = String(line).split(";");
  const first = parts.shift() || "";
  const i = first.indexOf("=");
  const head = i === -1 ? first.trim() : first.slice(0, i).trim() + "=" + redactedTag(first.slice(i + 1));
  const attrs = parts.map((a) => {
    const t = a.trim();
    if (/^domain=/i.test(t) || /^path=/i.test(t) || /^(secure|httponly|partitioned)$/i.test(t) || /^samesite=/i.test(t) || /^max-age=/i.test(t) || /^expires=/i.test(t) || /^priority=/i.test(t)) return t;
    return t ? t.split("=")[0].slice(0, 32) + (t.includes("=") ? "=" + redactedTag(t.slice(t.indexOf("=") + 1)) : "") : "";
  }).filter(Boolean);
  return [head].concat(attrs).join("; ");
}

function redactLinkHeader(v) {
  return String(v).replace(/<([^>]*)>/g, (m, u) => "<" + redactUrl(u) + ">");
}

function redactHeaderValue(name, value) {
  const n = String(name).toLowerCase();
  const v = value == null ? "" : String(value);
  if (n === "cookie") return redactCookieHeader(v);
  if (n === "set-cookie") return v.split("\n").map(redactSetCookieLine).join("\n");
  if (n === "authorization" || n === "proxy-authorization") {
    const m = /^(\S+)\s+(.*)$/.exec(v);
    return m ? m[1] + " " + redactedTag(m[2]) : redactedTag(v);
  }
  if (URL_HEADER_VALUES.has(n)) return v.split("\n").map((x) => (n === "refresh" ? x.replace(/url=(.*)$/i, (mm, u) => "url=" + redactUrl(u.trim())) : redactUrl(x.trim()))).join("\n");
  if (n === "link") return redactLinkHeader(v);
  if (n === "server-timing") return guardValue(reduceServerTiming(v)); // names + durations only (M7)
  if (n === "next-action") { const id = require("../protocols/next-headers").actionId(v); return id || redactedTag(v); }
  if (n === "next-router-state-tree") return require("../protocols/next-headers").reduceRouterStateTree(v);
  if (KEEP_HEADER_VALUES.has(n)) return guardValue(v.slice(0, 4000));
  if (GUARDED_HEADER.test(n) && safeHeaderValue(v)) return guardValue(v.slice(0, 200));
  return redactedTag(v);
}

// Disclosure / infrastructure headers whose value is the evidence (software
// versions, backend node names, upstream timings, rate limits). Kept only when
// the value looks like plain configuration, never like a token or a personal
// datum; otherwise redacted as before.
const GUARDED_HEADER = /^(x-runtime|x-version|x-app-version|x-backend-server|x-backend|x-served-by|x-server|x-host|x-upstream|x-envoy-[a-z-]+|x-kong-[a-z-]+|x-response-time|x-timer|x-amz-cf-pop|x-cache-status|x-proxy-cache|x-litespeed-cache|x-turbo-charged-by|x-drupal-cache|x-varnish-cache|x-akamai-staging|ratelimit|ratelimit-policy|ratelimit-(limit|remaining|reset)|x-ratelimit-(limit|remaining|reset|reset-after|used|resource)|x-rate-limit-(limit|remaining|reset)|retry-after|deprecation|sunset|api-version|x-api-version|x-total-count|content-range|accept-ranges|allow|grpc-status|grpc-encoding|cf-mitigated|x-amzn-waf-action|rsc|next-router-prefetch|next-router-segment-prefetch|x-action-revalidated|x-vercel-ai-data-stream|x-vercel-ai-ui-message-stream|openai-model|openai-version|prefer|preference-applied|accept-profile|content-profile|x-client-info|apollographql-client-name|apollographql-client-version|x-apollo-operation-name|apollo-require-preflight|x-hasura-role)$/;
function safeHeaderValue(v) {
  const s = String(v);
  if (!s || s.length > 200) return false;
  if (!/^[\w.:/\-+,;=()" \[\]*]{1,200}$/.test(s)) return false;
  if (/@/.test(s)) return false;
  // Long opaque tokens (request IDs, signatures) stay redacted.
  return !s.split(/[\s,;=]+/).some((t) => t.length >= 20 && /[0-9]/.test(t) && /[A-Za-z]/.test(t));
}

function redactHeaders(h) {
  if (!h || typeof h !== "object") return h;
  const out = {};
  for (const k of Object.keys(h)) out[k] = redactHeaderValue(k, h[k]);
  return out;
}

function redactCallFrames(stack) {
  if (!stack) return stack;
  const out = Object.assign({}, stack);
  if (Array.isArray(stack.callFrames)) out.callFrames = stack.callFrames.slice(0, 10).map((f) => ({ functionName: String(f.functionName || "").slice(0, 80), url: redactUrl(f.url), lineNumber: f.lineNumber, columnNumber: f.columnNumber, scriptId: f.scriptId }));
  if (stack.parent) out.parent = redactCallFrames(stack.parent);
  if (stack.parentId) out.parentId = stack.parentId;
  return out;
}

function redactInitiator(init) {
  if (!init) return init;
  const out = { type: init.type };
  if (init.url) out.url = redactUrl(init.url);
  if (init.lineNumber != null) out.lineNumber = init.lineNumber;
  if (init.stack) out.stack = redactCallFrames(init.stack);
  if (init.requestId) out.requestId = init.requestId;
  return out;
}

function redactRequest(r) {
  if (!r) return r;
  const out = Object.assign({}, r);
  out.url = redactUrl(r.url);
  if (r.urlFragment) out.urlFragment = redactedTag(r.urlFragment);
  try { const ed = decodeEdge(r.headers, { dir: "request" }); if (ed) out.rsEdge = ed; } catch (e) { /* decode is best effort */ }
  out.headers = redactHeaders(r.headers);
  if (r.postData != null || r.hasPostData) {
    const ct = r.headers && (r.headers["Content-Type"] || r.headers["content-type"]);
    const pk = extractPostKeys(r.postData, ct);
    out.postKeys = pk.keys; out.postBodyType = pk.bodyType; if (pk.paths) out.postKeyPaths = pk.paths;
    out.postDataLength = r.postData != null ? String(r.postData).length : null;
    out.postDataMissing = r.postData == null;
  }
  delete out.postData;
  delete out.postDataEntries;
  return out;
}

function redactResponse(resp) {
  if (!resp) return resp;
  const out = Object.assign({}, resp);
  out.url = redactUrl(resp.url);
  if (resp.securityDetails) {
    const sd = resp.securityDetails;
    out.securityDetails = { protocol: sd.protocol, keyExchange: sd.keyExchange, keyExchangeGroup: sd.keyExchangeGroup, cipher: sd.cipher, mac: sd.mac, subjectName: sd.subjectName, sanList: (sd.sanList || []).slice(0, 20), issuer: sd.issuer, validFrom: sd.validFrom, validTo: sd.validTo, signedCertificateTimestampCount: (sd.signedCertificateTimestampList || []).length, certificateTransparencyCompliance: sd.certificateTransparencyCompliance, encryptedClientHello: sd.encryptedClientHello };
  }
  // ResourceTiming is numbers only (kept: real HAR timings, edge vs origin
  // time); service-worker routing info is enums. Neither carries values.
  if (resp.timing && typeof resp.timing === "object") { const t = {}; for (const [k, v] of Object.entries(resp.timing)) if (typeof v === "number" && Number.isFinite(v)) t[k] = v; out.timing = t; } else delete out.timing;
  if (resp.serviceWorkerRouterInfo && typeof resp.serviceWorkerRouterInfo === "object") { const sw = {}; for (const [k, v] of Object.entries(resp.serviceWorkerRouterInfo)) if (typeof v === "number" || (typeof v === "string" && /^[A-Za-z-]{1,40}$/.test(v))) sw[k] = v; out.serviceWorkerRouterInfo = sw; } else delete out.serviceWorkerRouterInfo;
  // M7: decoded edge facts (value-free) before the raw values are redacted;
  // the server address is kept whole only inside a published provider range.
  try { const ed = decodeEdge(resp.headers, { responseTime: resp.responseTime }); if (ed) out.rsEdge = ed; } catch (e) { /* decode is best effort */ }
  if (resp.remoteIPAddress) out.remoteIPAddress = publishServerIp(resp.remoteIPAddress);
  out.headers = redactHeaders(resp.headers);
  if (resp.requestHeaders) out.requestHeaders = redactHeaders(resp.requestHeaders);
  delete out.headersText; delete out.requestHeadersText;
  return out;
}

function redactCookieObject(c) {
  if (!c) return c;
  const out = Object.assign({}, c);
  if ("value" in out) { out.valueLength = String(out.value).length; out.valueShape = valueShape(out.value); delete out.value; }
  return out;
}

// Redact one CDP event's params. Returns a NEW params object.
// opts.session: the event comes from a logged-in pass (page-authored text such
// as dialog messages is then kept as a length only: names are not detectable).
// Route templates a request itself declares (raw Next-Router-State-Tree
// header) -> ["/team/{member}", ...].
function declaredRoutes(headers) {
  const h = headers || {};
  const k = Object.keys(h).find((x) => x.toLowerCase() === "next-router-state-tree");
  if (!k) return [];
  try { return require("../model/ids").routeHintsOf(require("../protocols/next-headers").reduceRouterStateTree(h[k])); } catch (e) { return []; }
}
// Mask the path segments a declared route template makes dynamic, in an
// already-redacted URL: "https://h/team/quillon?_rsc=x" + "/team/{member}"
// -> "https://h/team/{member}?_rsc=x". Literal segments must all match.
function maskDeclaredRoute(url, routes) {
  if (!url || !(routes || []).length) return url;
  const m = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)(\/[^?#]*)?(.*)$/i.exec(String(url));
  if (!m) return url;
  const path = m[2] || "/";
  const t = require("../model/ids").routeHintFor(path, routes);
  if (!t) return url;
  const ps = path.split("/"), ts = t.split("/");
  const outSegs = ps.map((x, i) => (/^\{[^}]+\}$/.test(ts[i] || "") ? ts[i] : x));
  return m[1] + outSegs.join("/") + m[3];
}

function redactCdpEvent(method, params, opts) {
  const p = params || {};
  const session = !!(opts && opts.session);
  const routes = (opts && opts.routes) || null;
  switch (method) {
    case "Network.requestWillBeSent": {
      const out = Object.assign({}, p, { request: redactRequest(p.request) });
      if (routes && out.request && out.request.url) out.request = Object.assign({}, out.request, { url: maskDeclaredRoute(out.request.url, routes) });
      if (p.documentURL) out.documentURL = redactUrl(p.documentURL);
      if (p.initiator) out.initiator = redactInitiator(p.initiator);
      if (p.redirectResponse) out.redirectResponse = redactResponse(p.redirectResponse);
      return out;
    }
    case "Network.responseReceived": {
      const out = Object.assign({}, p, { response: redactResponse(p.response) });
      if (routes && out.response && out.response.url) out.response = Object.assign({}, out.response, { url: maskDeclaredRoute(out.response.url, routes) });
      return out;
    }
    case "Network.requestWillBeSentExtraInfo": {
      const out = Object.assign({}, p, { headers: redactHeaders(p.headers) });
      if (Array.isArray(p.associatedCookies)) out.associatedCookies = p.associatedCookies.map((a) => ({ blockedReasons: a.blockedReasons || [], exemptionReason: a.exemptionReason, cookie: redactCookieObject(a.cookie) }));
      return out;
    }
    case "Network.responseReceivedExtraInfo": {
      const out = Object.assign({}, p, { headers: redactHeaders(p.headers) });
      delete out.headersText;
      if (Array.isArray(p.blockedCookies)) out.blockedCookies = p.blockedCookies.map((b) => ({ blockedReasons: b.blockedReasons || [], cookieLine: b.cookieLine ? redactSetCookieLine(b.cookieLine) : null, cookie: redactCookieObject(b.cookie) }));
      if (Array.isArray(p.exemptedCookies)) out.exemptedCookies = p.exemptedCookies.map((b) => ({ exemptionReason: b.exemptionReason, cookieLine: b.cookieLine ? redactSetCookieLine(b.cookieLine) : null, cookie: redactCookieObject(b.cookie) }));
      return out;
    }
    case "Network.webSocketCreated":
      return Object.assign({}, p, { url: redactUrl(p.url), initiator: redactInitiator(p.initiator) });
    case "Network.webSocketWillSendHandshakeRequest":
      return Object.assign({}, p, { request: { headers: redactHeaders(p.request && p.request.headers) } });
    case "Network.webSocketHandshakeResponseReceived":
      return Object.assign({}, p, { response: Object.assign({}, p.response, { headers: redactHeaders(p.response && p.response.headers), requestHeaders: redactHeaders(p.response && p.response.requestHeaders), headersText: undefined, requestHeadersText: undefined }) });
    case "Network.webSocketFrameSent":
    case "Network.webSocketFrameReceived": {
      const d = p.response && p.response.payloadData;
      return Object.assign({}, p, { response: { opcode: p.response && p.response.opcode, mask: p.response && p.response.mask, payloadLength: d == null ? 0 : String(d).length, payloadShape: p.response && p.response.opcode === 1 ? valueShape(d) : "binary" } });
    }
    case "Network.eventSourceMessageReceived":
      return Object.assign({}, p, { data: undefined, dataLength: p.data == null ? 0 : String(p.data).length, dataShape: valueShape(p.data), eventId: p.eventId ? redactedTag(p.eventId) : p.eventId });
    case "Network.loadingFailed":
    case "Network.loadingFinished":
    case "Network.dataReceived":
    case "Network.requestServedFromCache":
      return p;
    case "DOMStorage.domStorageItemAdded":
    case "DOMStorage.domStorageItemUpdated":
    case "DOMStorage.domStorageItemRemoved":
    case "DOMStorage.domStorageItemsCleared": {
      const sid = p.storageId || {};
      const out = { storageId: { securityOrigin: sid.securityOrigin ? redactUrl(sid.securityOrigin) : null, storageKey: sid.storageKey ? redactUrl(String(sid.storageKey).replace(/\/$/, "")) : null, isLocalStorage: !!sid.isLocalStorage }, key: p.key != null ? guardValue(String(p.key).slice(0, 200)) : undefined };
      if (p.newValue != null) { out.newValueLength = String(p.newValue).length; out.newValueShape = valueShape(p.newValue); }
      if (p.oldValue != null) out.oldValueLength = String(p.oldValue).length;
      return out;
    }
    case "Debugger.scriptParsed":
    case "Debugger.scriptFailedToParse":
      return {
        scriptId: p.scriptId, url: p.url ? redactUrl(p.url) : "", hash: p.hash, length: p.length, isModule: !!p.isModule,
        executionContextId: p.executionContextId, hasSourceURL: !!p.hasSourceURL, embedderName: p.embedderName ? redactUrl(p.embedderName) : null,
        scriptLanguage: p.scriptLanguage, startLine: p.startLine, endLine: p.endLine,
        isolated: !!(p.executionContextAuxData && p.executionContextAuxData.type === "isolated"),
        sourceMapURL: p.sourceMapURL ? (/^data:/i.test(p.sourceMapURL) ? "data:[inline]" : redactUrl(p.sourceMapURL)) : null,
        failed: method === "Debugger.scriptFailedToParse",
      };
    case "CSS.styleSheetAdded": {
      const h = p.header || {};
      return { header: { styleSheetId: h.styleSheetId, frameId: h.frameId, sourceURL: h.sourceURL ? redactUrl(h.sourceURL) : "", origin: h.origin, isInline: !!h.isInline, isConstructed: !!h.isConstructed, isMutable: !!h.isMutable, length: h.length, hasSourceURL: !!h.hasSourceURL, sourceMapURL: h.sourceMapURL ? (/^data:/i.test(h.sourceMapURL) ? "data:[inline]" : redactUrl(h.sourceMapURL)) : null } };
    }
    case "Log.entryAdded": {
      const e = p.entry || {};
      return { entry: { source: e.source, level: e.level, text: redactFreeText(e.text, 300), textLength: String(e.text || "").length, url: e.url ? redactUrl(e.url) : null, lineNumber: e.lineNumber, networkRequestId: e.networkRequestId, workerId: e.workerId, category: e.category } };
    }
    case "Audits.issueAdded":
      return { issue: { code: p.issue && p.issue.code, details: redactIssueDetails(p.issue && p.issue.details, 0) } };
    case "Network.reportingApiReportAdded":
    case "Network.reportingApiReportUpdated": {
      const r = p.report || {};
      return { report: { id: r.id, type: r.type, url: redactUrl(r.initiatorUrl || r.url), destination: r.destination, status: r.status, depth: r.depth, bodyKeys: r.body && typeof r.body === "object" ? Object.keys(r.body).slice(0, 30) : [] } };
    }
    case "ServiceWorker.workerRegistrationUpdated":
      return { registrations: (p.registrations || []).map((r) => ({ registrationId: r.registrationId, scopeURL: redactUrl(r.scopeURL), isDeleted: !!r.isDeleted })) };
    case "ServiceWorker.workerVersionUpdated":
      return { versions: (p.versions || []).map((v) => ({ versionId: v.versionId, registrationId: v.registrationId, scriptURL: redactUrl(v.scriptURL), runningStatus: v.runningStatus, status: v.status })) };
    case "Target.attachedToTarget": {
      const ti = p.targetInfo || {};
      return { sessionId: p.sessionId, waitingForDebugger: !!p.waitingForDebugger, targetInfo: { targetId: ti.targetId, type: ti.type, url: redactUrl(ti.url), openerId: ti.openerId || null, attached: !!ti.attached, subtype: ti.subtype || null } };
    }
    case "Target.detachedFromTarget":
      return { sessionId: p.sessionId, targetId: p.targetId };
    case "Page.lifecycleEvent":
      return { frameId: p.frameId, loaderId: p.loaderId, name: p.name, timestamp: p.timestamp };
    case "Page.frameNavigated":
      return Object.assign({}, p, { frame: Object.assign({}, p.frame, { url: redactUrl(p.frame && p.frame.url), urlFragment: undefined, unreachableUrl: p.frame && p.frame.unreachableUrl ? redactUrl(p.frame.unreachableUrl) : undefined }) });
    case "Page.navigatedWithinDocument":
    case "Page.frameRequestedNavigation":
    case "Page.windowOpen":
    case "Page.frameScheduledNavigation":
      return Object.assign({}, p, { url: redactUrl(p.url) });
    case "Page.frameAttached":
      return Object.assign({}, p, { stack: redactCallFrames(p.stack) });
    case "Page.javascriptDialogOpening":
      return Object.assign({}, p, { url: redactUrl(p.url), message: session ? "[text:len=" + String(p.message || "").length + "]" : redactFreeText(p.message, 200), defaultPrompt: undefined });
    default:
      return deepRedact(p, 0);
  }
}

// Browser issue details (Audits): structure kept; the raw Set-Cookie line of
// a cookie issue is reduced to its attributes; URL fields are redacted;
// enum-like strings stay; any other text goes through the free-text redactor.
function redactIssueDetails(v, depth) {
  if (depth > 8 || v == null) return v;
  if (Array.isArray(v)) return v.slice(0, 50).map((x) => redactIssueDetails(x, depth + 1));
  if (typeof v !== "object") return typeof v === "string" ? redactFreeText(v, 300) : v;
  const out = {};
  for (const k of Object.keys(v)) {
    const val = v[k];
    if (typeof val === "string") {
      if (/^(rawCookieLine|cookieLine|setCookieLine)$/i.test(k)) out[k] = redactSetCookieLine(val);
      else if (/(^|[a-z])(url|URL|Url|origin|Origin)$/.test(k)) out[k] = redactUrl(val);
      else if (/^[A-Za-z][A-Za-z0-9_.-]{0,60}$/.test(val)) out[k] = val;
      else out[k] = redactFreeText(val, 300);
    } else if (k === "cookie" && val && typeof val === "object") out[k] = { name: val.name != null ? guardValue(String(val.name).slice(0, 128)) : undefined, domain: val.domain, path: val.path };
    else out[k] = redactIssueDetails(val, depth + 1);
  }
  return out;
}

// Generic fallback: redact URL-ish fields; any other text is free text.
function deepRedact(v, depth) {
  if (depth > 8 || v == null) return v;
  if (typeof v === "string") return /^[A-Za-z][A-Za-z0-9_.:-]{0,80}$/.test(v) ? v : redactFreeText(v, 4000);
  if (Array.isArray(v)) return v.slice(0, 500).map((x) => deepRedact(x, depth + 1));
  if (typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v)) {
      const val = v[k];
      if (typeof val === "string" && /(^|[a-z])(url|URL|Url)$/.test(k)) out[k] = redactUrl(val);
      else if (k === "headers" && val && typeof val === "object") out[k] = redactHeaders(val);
      else out[k] = deepRedact(val, depth + 1);
    }
    return out;
  }
  return v;
}

// Redact the in-page DOM scan result. Raw inline-script contents and storage
// values are removed here (they are secret-scanned by the body worker first).
// Page text is the most personal part of a DOM scan: titles, headings and
// link texts of logged-in pages hold names and e-mails, headings below a wall
// are article text. Counts and lengths are kept; text only where it is public
// page chrome (guest passes), through the free-text redactor. Session passes
// keep no page text at all (opts.session).
function redactDomResult(dom, opts) {
  if (!dom || typeof dom !== "object") return dom;
  const o = opts || {};
  const d = JSON.parse(JSON.stringify(dom));
  const textOf = (t, max) => (t == null ? t : o.session ? "[text:len=" + String(t).length + "]" : redactFreeText(String(t), max || 160));
  if (d.title != null) d.title = textOf(d.title, 160);
  if (d.headings && d.headings.samples) {
    const s = {};
    for (const [k, arr] of Object.entries(d.headings.samples)) s[k] = o.session || k !== "h1" ? [] : (arr || []).slice(0, 3).map((t) => textOf(t, 120));
    d.headings.samples = s;
  }
  if (d.links && Array.isArray(d.links.sample)) d.links.sample = d.links.sample.map((l) => ({ href: l.href, textLength: l.text ? String(l.text).length : 0, rel: l.rel || null }));
  if (Array.isArray(d.iframes)) d.iframes = d.iframes.map((f) => Object.assign({}, f, { title: f.title ? textOf(f.title, 80) : f.title }));
  if (d.authUi && d.authUi.samples) d.authUi.samples = {};
  // Upgrade-path link templates: path only, through the URL redactor.
  if (d.gateUi && Array.isArray(d.gateUi.links)) d.gateUi.links = d.gateUi.links.slice(0, 12).map((l) => ({ cls: String(l.cls || "").slice(0, 20), path: decodeURIComponent(redactUrl("https://h.invalid" + String(l.path || "/").replace(/[{}]/g, (c) => (c === "{" ? "%7B" : "%7D"))).replace(/^https:\/\/h\.invalid/, "")).slice(0, 120), host: l.host ? redactUrl("https://" + l.host).replace(/^https:\/\//, "") : null }));
  if (d.location) { d.location.href = redactUrl(d.location.href); d.location.origin = redactUrl(d.location.origin); delete d.location.pathname; }
  if (d.referrer) d.referrer = redactUrl(d.referrer);
  if (d.links && Array.isArray(d.links.sample)) d.links.sample = d.links.sample.map((l) => Object.assign({}, l, { href: redactUrl(l.href) }));
  if (d.scripts && Array.isArray(d.scripts.external)) d.scripts.external = d.scripts.external.map((s) => Object.assign({}, s, { src: redactUrl(s.src) }));
  if (Array.isArray(d.stylesheets)) d.stylesheets = d.stylesheets.map(redactUrl);
  if (Array.isArray(d.iframes)) d.iframes = d.iframes.map((f) => Object.assign({}, f, { src: f.src ? redactUrl(f.src) : f.src }));
  if (Array.isArray(d.forms)) d.forms = d.forms.map((f) => Object.assign({}, f, { action: f.action ? redactUrl(f.action) : f.action }));
  if (Array.isArray(d.sensitiveInputs)) d.sensitiveInputs = d.sensitiveInputs.map((x) => Object.assign({}, x, { formAction: x.formAction ? redactUrl(x.formAction) : x.formAction, name: x.name ? guardValue(x.name) : x.name }));
  if (d.metaSecurity && d.metaSecurity.csp) d.metaSecurity.csp = guardValue(d.metaSecurity.csp);
  if (d.paywall && Array.isArray(d.paywall.providerScripts)) d.paywall.providerScripts = d.paywall.providerScripts.map(redactUrl);
  if (Array.isArray(d.inlineSourceMaps)) d.inlineSourceMaps = d.inlineSourceMaps.map((m) => (String(m).startsWith("data:") ? "data:[inline]" : redactUrl(m)));
  if (Array.isArray(d.inlineScripts)) d.inlineScripts = d.inlineScripts.map((s) => ({ index: s.index, length: s.length }));
  if (Array.isArray(d.storageValues)) {
    d.storageShapes = d.storageValues.map((e) => ({ kind: e.kind, key: guardValue(String(e.key).slice(0, 200)), length: String(e.value).length, shape: valueShape(e.value) }));
    delete d.storageValues;
  }
  if (d.meta) for (const k of Object.keys(d.meta)) d.meta[k] = /url|image/i.test(k) ? redactUrl(d.meta[k]) : /^(generator|robots|viewport|referrer|theme-color|og:type|twitter:card|content-type|application-name)$/i.test(k) ? guardValue(String(d.meta[k]).slice(0, 200)) : textOf(d.meta[k], 160);
  if (d.storage) for (const k of ["localStorageKeys", "sessionStorageKeys", "documentCookieNames"]) if (Array.isArray(d.storage[k])) d.storage[k] = d.storage[k].map((x) => guardValue(String(x).slice(0, 200)));
  return d;
}

module.exports = { declaredRoutes, maskDeclaredRoute, safeHeaderValue, GUARDED_HEADER, redactCdpEvent, redactHeaders, redactHeaderValue, redactSetCookieLine, redactCookieHeader, redactDomResult, deepRedact, KEEP_HEADER_VALUES };
