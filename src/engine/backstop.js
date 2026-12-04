"use strict";

// Network-layer backstops, independent of CDP:
//  - session.webRequest (non-blocking listeners): every request the
//    partition completed or failed, including requests made before a CDP
//    attach completed, popups, workers, prefetch and unload beacons. Compared
//    with what CDP reported -> "CDP saw X of Y requests".
//  - Chromium net log (default capture mode, written by the network stack):
//    reduced to a summary (request/session counts, hosts, protocols) and the
//    raw file is DELETED immediately - it contains full URLs.

const fs = require("fs");
const { redactUrl } = require("../redact/mask");
const { redactHeaderValue } = require("../redact/ingest");

function startWebRequestTap(ses) {
  const seen = []; // { method, url (raw, memory only), status, fromCache, error, resourceType }
  let dropped = 0;
  const onDone = (details) => { if (seen.length >= 5000) { dropped++; return; } seen.push({ method: details.method, url: details.url, status: details.statusCode || null, fromCache: !!details.fromCache, resourceType: details.resourceType, error: details.error || null, responseHeaders: details.responseHeaders || null, ip: details.ip || null }); };
  try {
    ses.webRequest.onCompleted(onDone);
    ses.webRequest.onErrorOccurred(onDone);
  } catch (e) { return { stop: () => ({ ok: false, error: e.message, seen: [] }) }; }
  return {
    stop() {
      try { ses.webRequest.onCompleted(null); ses.webRequest.onErrorOccurred(null); } catch (e) {}
      return { ok: true, seen, dropped, cap: 5000 };
    },
  };
}

// cdpRequests: [{ method, rawUrl }]. Returns a redacted reconciliation summary.
function reconcile(tap, cdpRequests) {
  if (!tap || !tap.ok) return { ok: false, error: tap && tap.error || "webRequest tap unavailable" };
  const key = (m, u) => String(m || "GET").toUpperCase() + " " + String(u || "").split("#")[0];
  const bare = (u) => String(u || "").split("#")[0];
  // Per-request matching (multisets): a URL fetched three times by the page
  // must be matched three times, not once.
  const count = (m, k) => m.set(k, (m.get(k) || 0) + 1);
  const cdp = new Map(); for (const r of cdpRequests.filter((x) => x.method)) count(cdp, key(r.method, r.rawUrl));
  // Requests CDP only knows from a response (method unknown) match by URL.
  const cdpUrlOnly = new Map(); for (const r of cdpRequests.filter((x) => !x.method)) count(cdpUrlOnly, bare(r.rawUrl));
  const take = (m, k) => { const n = m.get(k) || 0; if (!n) return false; m.set(k, n - 1); return true; };
  const wr = tap.seen.filter((s) => /^https?:/i.test(s.url));
  const methodHints = [];
  const missing = wr.filter((s) => {
    if (take(cdp, key(s.method, s.url))) return false;
    if (take(cdpUrlOnly, bare(s.url))) { methodHints.push({ url: redactUrl(s.url), method: s.method, resourceType: s.resourceType }); return false; }
    return true;
  });
  const byType = {};
  missing.forEach((m) => { byType[m.resourceType || "other"] = (byType[m.resourceType || "other"] || 0) + 1; });
  return {
    ok: true,
    webRequestTotal: wr.length,
    webRequestDropped: tap.dropped || 0, webRequestCap: tap.cap || null,
    cdpTotal: cdpRequests.filter((r) => /^https?:/i.test(r.rawUrl || "")).length,
    seenByBoth: wr.length - missing.length,
    missingFromCdp: missing.length,
    missingByType: byType,
    methodHints: methodHints.slice(0, 500),
    missingSample: missing.slice(0, 10).map((m) => ({ method: m.method, url: redactUrl(m.url), resourceType: m.resourceType, status: m.status })),
    // Every request only the network layer saw, as redacted evidence records.
    missingRequests: missing.slice(0, 500).map((m) => {
      const h = {};
      for (const [k, v] of Object.entries(m.responseHeaders || {})) h[k.toLowerCase()] = redactHeaderValue(k, Array.isArray(v) ? v.join("\n") : v);
      return { method: m.method, url: redactUrl(m.url), resourceType: m.resourceType, status: m.status, fromCache: m.fromCache, error: m.error, respHeaders: h, remoteIPAddress: m.ip ? require("../infra/ipranges").publishServerIp(m.ip) : m.ip };
    }),
  };
}

async function startNetLog(ses, file, maxBytes) {
  try {
    await ses.netLog.startLogging(file, { captureMode: "default", maxFileSize: maxBytes || 15 * 1024 * 1024 });
    return { file, ok: true };
  } catch (e) { return { file, ok: false, error: e.message }; }
}

// Stop, summarize, delete. Never returns raw URLs.
async function stopNetLog(ses, h) {
  if (!h || !h.ok) return { ok: false, error: h && h.error || "not started" };
  try { await ses.netLog.stopLogging(); } catch (e) {}
  const out = { ok: false, requests: 0, hosts: {}, http2Sessions: 0, quicSessions: 0, socketConnects: 0, bytes: 0, truncated: false };
  try {
    const raw = fs.readFileSync(h.file, "utf-8");
    out.bytes = raw.length;
    let j;
    try { j = JSON.parse(raw); } catch (e) { j = JSON.parse(raw.replace(/,?\s*$/, "") + "]}"); out.truncated = true; }
    const src = (j.constants && j.constants.logSourceType) || {};
    const evt = (j.constants && j.constants.logEventTypes) || {};
    const URL_REQUEST = src.URL_REQUEST, H2 = src.HTTP2_SESSION, QUIC = src.QUIC_SESSION, SOCK = src.SOCKET;
    const START = evt.URL_REQUEST_START_JOB, ALIVE = evt.REQUEST_ALIVE;
    const reqIds = new Set(), h2 = new Set(), quic = new Set(), sock = new Set();
    for (const e of j.events || []) {
      const s = e.source || {};
      if (s.type === URL_REQUEST) {
        reqIds.add(s.id);
        if ((e.type === START || e.type === ALIVE) && e.params && e.params.url) {
          try { const u = new URL(e.params.url); if (/^https?:$/.test(u.protocol)) out.hosts[u.host] = (out.hosts[u.host] || 0) + 1; } catch (x) {}
        }
      } else if (s.type === H2) h2.add(s.id);
      else if (s.type === QUIC) quic.add(s.id);
      else if (s.type === SOCK) sock.add(s.id);
    }
    out.requests = reqIds.size; out.http2Sessions = h2.size; out.quicSessions = quic.size; out.socketConnects = sock.size;
    out.ok = true;
  } catch (e) { out.error = "net log unreadable: " + e.message; }
  try { fs.unlinkSync(h.file); } catch (e) {}
  out.hostCount = Object.keys(out.hosts).length;
  return out;
}

module.exports = { startWebRequestTap, reconcile, startNetLog, stopNetLog };
