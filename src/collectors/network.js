"use strict";

// Network collector: a pure reducer over REDACTED journal events.
//
// Live scans and the offline replay tool feed it the same events, so the
// evidence it produces is reproducible from the journal alone. It also
// exposes live state (in-flight requests, load event time) for the settle
// logic and the end-of-pass body sweep.

const STREAMING_TYPES = /^(eventsource|websocket)$/;
const FRAME_RESOURCE_TYPES = /^(document|script|stylesheet|image|font|media)$/;

function createNetworkCollector(opts) {
  const o = opts || {};
  const valueAllow = o.headerValueAllowlist || new Set(["content-type", "sourcemap", "x-sourcemap"]);
  const requests = new Map();
  const order = [];
  const redirectChain = [];
  const inflight = new Map(); // requestId -> { started, responded, lastData }
  const extraInfo = new Map(); // requestId -> { statusCode, headers }
  const st = { mainFrameId: null, sawMainDoc: false, mainStatus: null, mainStatusText: null, mainFinalUrl: null, loadEventAt: 0, lastActivity: 0 };
  const bodyStats = { captured: 0, failed: 0, truncated: 0, skippedCap: 0, skippedType: 0, skippedNoBody: 0, unfinished: 0, capturedLate: 0, statusFromExtraInfo: 0 };

  const isMainDocument = (p) => p.type === "Document" && (st.mainFrameId ? p.frameId === st.mainFrameId : !st.sawMainDoc);

  function onEvent(ev) {
    const m = ev.m, p = ev.p || {}, t = ev.t || 0;
    switch (m) {
      case "rs.frameTree": st.mainFrameId = p.mainFrameId || null; break;
      case "Network.requestWillBeSent": {
        const r = p.request || {};
        st.lastActivity = t;
        const existing = requests.get(p.requestId);
        if (p.redirectResponse) {
          const hop = { url: p.redirectResponse.url, status: p.redirectResponse.status };
          if (existing) existing.redirects.push(hop);
          if (existing && existing.isDocument) redirectChain.push(hop);
        }
        if (existing) { Object.assign(existing, { url: r.url, method: r.method || existing.method }); break; }
        const type = String(p.type || "Other").toLowerCase();
        const isDoc = isMainDocument(p);
        if (isDoc) st.sawMainDoc = true;
        const init = p.initiator;
        const rec = {
          requestId: p.requestId,
          url: r.url,
          method: r.method || "GET",
          resourceType: type,
          frameId: p.frameId || null,
          initiator: init ? { type: init.type, url: (init.stack && init.stack.callFrames && init.stack.callFrames[0] && init.stack.callFrames[0].url) || init.url || null } : null,
          reqHeaderNames: r.headers ? Object.keys(r.headers) : [],
          postKeys: r.postKeys || [], postBodyType: r.postBodyType || null,
          postDataMissing: !!r.postDataMissing,
          status: null, statusText: null, mimeType: null, respHeaderNames: [], respHeaders: {}, respSampleKeys: [],
          bodyCaptured: false, bodyStatus: null, sizeBytes: null, redirects: [], failed: null,
          fromCache: false, fromServiceWorker: false, finished: false,
          isDocument: isDoc, startedAt: t,
        };
        requests.set(p.requestId, rec); order.push(p.requestId);
        if (!STREAMING_TYPES.test(type)) inflight.set(p.requestId, { started: t, responded: false, lastData: 0 });
        break;
      }
      case "Network.responseReceived": {
        const rec = requests.get(p.requestId); if (!rec) break;
        const resp = p.response || {};
        rec.status = resp.status; rec.statusText = resp.statusText; rec.mimeType = resp.mimeType;
        rec.respHeaderNames = resp.headers ? Object.keys(resp.headers) : [];
        for (const k of rec.respHeaderNames) if (valueAllow.has(k.toLowerCase())) rec.respHeaders[k.toLowerCase()] = String(resp.headers[k]).slice(0, 500);
        rec.fromCache = !!(resp.fromDiskCache || resp.fromPrefetchCache);
        rec.fromServiceWorker = !!resp.fromServiceWorker;
        if (resp.protocol) rec.protocol = resp.protocol;
        if (resp.remoteIPAddress) rec.remoteIPAddress = resp.remoteIPAddress;
        if (rec.isDocument) { st.mainStatus = resp.status; st.mainStatusText = resp.statusText; st.mainFinalUrl = resp.url; }
        const inf = inflight.get(p.requestId); if (inf) { inf.responded = true; inf.lastData = t; }
        st.lastActivity = t;
        break;
      }
      case "Network.responseReceivedExtraInfo":
        extraInfo.set(p.requestId, { statusCode: p.statusCode, headers: p.headers || {} });
        break;
      case "Page.loadEventFired": st.loadEventAt = t; break;
      case "Network.dataReceived": {
        const inf = inflight.get(p.requestId); if (inf) { inf.lastData = t; st.lastActivity = t; }
        break;
      }
      case "Network.loadingFinished": {
        const rec = requests.get(p.requestId);
        if (rec) { rec.sizeBytes = p.encodedDataLength; rec.finished = true; }
        inflight.delete(p.requestId); st.lastActivity = t;
        break;
      }
      case "Network.loadingFailed": {
        inflight.delete(p.requestId); st.lastActivity = t;
        const rec = requests.get(p.requestId);
        if (rec) rec.failed = { errorText: p.errorText || null, canceled: !!p.canceled, blockedReason: p.blockedReason || null, corsError: (p.corsErrorStatus && p.corsErrorStatus.corsError) || null };
        break;
      }
      case "rs.body": {
        const rec = requests.get(p.requestId); if (!rec) break;
        rec.bodyStatus = p.bodyStatus || p.outcome;
        if (p.outcome === "captured") {
          rec.bodyCaptured = true; bodyStats.captured++;
          if (p.via === "sweep") bodyStats.capturedLate++;
          if (p.truncated) { bodyStats.truncated++; rec.bodyTruncated = true; }
          if (Array.isArray(p.topKeys) && p.topKeys.length) rec.respSampleKeys = p.topKeys;
          rec.bodySha256 = p.sha256 || null; rec.bodySri384 = p.sri384 || null; rec.bodySize = p.size || null; rec.bodyStored = !!p.stored;
          if (p.sourceMapRef) rec.sourceMapRef = p.sourceMapRef;
          if (p.inlineMap) rec.inlineMap = p.inlineMap;
        } else if (p.outcome === "failed") bodyStats.failed++;
        else if (p.outcome === "skippedCap") bodyStats.skippedCap++;
        else if (p.outcome === "skippedType") bodyStats.skippedType++;
        else if (p.outcome === "skippedNoBody") bodyStats.skippedNoBody++;
        break;
      }
      case "rs.sweep":
        bodyStats.unfinished = p.unfinished || 0;
        break;
      default: break;
    }
  }

  // Requests whose responseReceived never arrived get status/headers from the
  // raw ExtraInfo event (idempotent; called before the sweep and in finalize).
  function mergeExtraInfo() {
    let merged = 0;
    for (const rec of requests.values()) {
      const ex = extraInfo.get(rec.requestId);
      if (!ex) continue;
      if (rec.status == null && ex.statusCode) {
        rec.status = ex.statusCode; rec.statusSource = "responseReceivedExtraInfo"; merged++;
        rec.respHeaderNames = Object.keys(ex.headers);
        const ctKey = Object.keys(ex.headers).find((k) => k.toLowerCase() === "content-type");
        rec.mimeType = ctKey ? String(ex.headers[ctKey]).split(";")[0].trim() : null;
      }
      for (const k of Object.keys(ex.headers)) if (valueAllow.has(k.toLowerCase()) && rec.respHeaders[k.toLowerCase()] == null) rec.respHeaders[k.toLowerCase()] = String(ex.headers[k]).slice(0, 500);
    }
    bodyStats.statusFromExtraInfo += merged; // idempotent: a second call merges 0
    return merged;
  }

  // Live network activity for settle.
  function activity(now, idleMs, longLivedMs) {
    let active = 0, longLived = 0;
    for (const [id, e] of inflight) {
      const rec = requests.get(id);
      if (st.loadEventAt && e.started <= st.loadEventAt && rec && FRAME_RESOURCE_TYPES.test(rec.resourceType)) continue;
      if (e.responded) { if (now - e.lastData < idleMs) active++; }
      else if (now - e.started >= longLivedMs) longLived++;
      else active++;
    }
    return { active, longLived, pending: inflight.size };
  }

  function finalize() {
    mergeExtraInfo();
    const stats = Object.assign({}, bodyStats);
    const reqs = order.map((id) => requests.get(id)).filter(Boolean).map((r) => { const c = Object.assign({}, r); delete c.startedAt; return c; });
    return {
      status: "ok",
      data: {
        requests: reqs, redirectChain: redirectChain.slice(), mainStatus: st.mainStatus, mainStatusText: st.mainStatusText,
        mainFinalUrl: st.mainFinalUrl, mainFrameId: st.mainFrameId, loadEventSeen: !!st.loadEventAt, bodyStats: stats,
      },
    };
  }

  return { name: "network", version: 2, onEvent, finalize, mergeExtraInfo, activity, requests, state: st };
}

module.exports = { createNetworkCollector };
