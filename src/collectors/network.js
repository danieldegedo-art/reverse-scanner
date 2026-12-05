"use strict";

// Network collector: a pure reducer over REDACTED journal events.
//
// Live scans and the offline replay tool feed it the same events, so the
// evidence it produces is reproducible from the journal alone. It also
// exposes live state (in-flight requests, load event time) for the settle
// logic and the end-of-pass body sweep.

const STREAMING_TYPES = /^(eventsource|websocket)$/;
const FRAME_RESOURCE_TYPES = /^(document|script|stylesheet|image|font|media)$/;

function lowerKeys(h) { const o = {}; for (const k of Object.keys(h || {})) o[k.toLowerCase()] = String(h[k]).slice(0, 2000); return o; }

function createNetworkCollector() {
  const requests = new Map();
  // Provenance fingerprints computed before the (redacted) request event is
  // journaled wait here until their request record exists.
  const pendingVp = new Map();
  const addVp = (rec, p) => {
    const vp = rec.vp || (rec.vp = { consumers: [], producers: [] });
    for (const c of p.consumers || []) if (vp.consumers.length < 24) vp.consumers.push(c);
    for (const x of p.producers || []) if (vp.producers.length < 24) vp.producers.push(x);
  };
  const order = [];
  const redirectChain = [];
  const inflight = new Map(); // requestId -> { started, responded, lastData }
  const extraInfo = new Map(); // key -> { statusCode, headers, blockedCookies }
  const reqExtra = new Map();  // key -> { headers, cookies }
  const sockets = new Map();   // key -> WebSocket / EventSource channel
  const st = { mainFrameId: null, sawMainDoc: false, mainStatus: null, mainStatusText: null, mainFinalUrl: null, loadEventAt: 0, lastActivity: 0, step: 1, docSteps: {} };
  const bodyStats = { captured: 0, failed: 0, truncated: 0, skippedCap: 0, skippedType: 0, skippedNoBody: 0, skippedDuplicate: 0, unfinished: 0, capturedLate: 0, statusFromExtraInfo: 0 };

  const isMainDocument = (p, sid) => !sid && p.type === "Document" && (st.mainFrameId ? p.frameId === st.mainFrameId : !st.sawMainDoc);
  const channel = (k, url) => { if (!sockets.has(k)) sockets.set(k, { key: k, url: url || null, kind: "websocket", sent: 0, received: 0, errors: 0, closed: false, handshakeStatus: null, keys: new Set(), sentBytes: 0, receivedBytes: 0 }); return sockets.get(k); };

  function onEvent(ev) {
    const m = ev.m, p = ev.p || {}, t = ev.t || 0;
    const sid = ev.sid || "";
    const K = (id) => (sid ? sid + "|" + id : id);
    switch (m) {
      case "rs.frameTree": st.mainFrameId = p.mainFrameId || null; break;
      case "rs.load.start":
        st.step = p.step || 1; st.sawMainDoc = false; st.loadEventAt = 0;
        // A recorded step cut after the fact (the recorder was busy): requests
        // sent since the step's own time belong to it.
        if (p.at) for (const r of requests.values()) if (r.startedAt >= p.at && (r.step || 1) < st.step) r.step = st.step;
        break;
      case "Network.requestWillBeSent": {
        const r = p.request || {};
        st.lastActivity = t;
        const key = K(p.requestId);
        const existing = requests.get(key);
        if (p.redirectResponse) {
          const hop = { url: p.redirectResponse.url, status: p.redirectResponse.status };
          if (existing) existing.redirects.push(hop);
          if (existing && existing.isDocument && (existing.step || 1) === 1) redirectChain.push(hop);
        }
        if (existing) { Object.assign(existing, { url: r.url, method: r.method || existing.method }); break; }
        const type = String(p.type || "Other").toLowerCase();
        const isDoc = isMainDocument(p, sid);
        if (isDoc) st.sawMainDoc = true;
        const init = p.initiator;
        const rec = {
          requestId: key, cdpRequestId: p.requestId, sid,
          url: r.url,
          method: r.method || "GET",
          resourceType: type,
          frameId: p.frameId || null,
          // Call site: the top frames of the initiator stack (which script and
          // function made the request; links code to endpoints).
          initiator: init ? { type: init.type, url: (init.stack && init.stack.callFrames && init.stack.callFrames[0] && init.stack.callFrames[0].url) || init.url || null,
            frames: init.stack && Array.isArray(init.stack.callFrames) ? init.stack.callFrames.slice(0, 3).map((f) => ({ fn: f.functionName ? String(f.functionName).slice(0, 80) : null, url: f.url || null, line: f.lineNumber, col: f.columnNumber })) : null } : null,
          reqHeaderNames: r.headers ? Object.keys(r.headers) : [],
          postKeys: r.postKeys || [], postBodyType: r.postBodyType || null, postKeyPaths: r.postKeyPaths || null,
          mixedContentType: r.mixedContentType || null, referrerPolicy: r.referrerPolicy || null, hasUrlFragment: !!r.urlFragment,
          postDataMissing: !!r.postDataMissing, postDataLength: r.postDataLength != null ? r.postDataLength : null,
          reqHeaders: lowerKeys(r.headers), cookiesSent: null, blockedCookies: [], security: null,
          status: null, statusText: null, mimeType: null, respHeaderNames: [], respHeaders: {}, respSampleKeys: [],
          // A redirect event for a request whose first requestWillBeSent was not
          // seen still carries the previous hop in redirectResponse.
          bodyCaptured: false, bodyStatus: null, sizeBytes: null, redirects: p.redirectResponse ? [{ url: p.redirectResponse.url, status: p.redirectResponse.status }] : [], failed: null,
          fromCache: false, fromServiceWorker: false, finished: false,
          isDocument: isDoc, startedAt: t, step: st.step,
        };
        if (r.rsEdge) rec.reqEdge = r.rsEdge;
        requests.set(key, rec); order.push(key); if (pendingVp.has(key)) { for (const pv of pendingVp.get(key)) addVp(rec, pv); pendingVp.delete(key); }
        if (!STREAMING_TYPES.test(type)) inflight.set(key, { started: t, responded: false, lastData: 0 });
        break;
      }
      case "Network.responseReceived": {
        let rec = requests.get(K(p.requestId));
        const resp = p.response || {};
        if (!rec) {
          // A child session can report a response whose request was announced
          // elsewhere (e.g. an OOPIF's own document): keep it, so its body can
          // still be read through the session that holds it.
          const key = K(p.requestId);
          rec = { requestId: key, cdpRequestId: p.requestId, sid, url: resp.url, method: "GET", resourceType: String(p.type || "Other").toLowerCase(), frameId: p.frameId || null,
            initiator: null, reqHeaderNames: [], postKeys: [], postBodyType: null, postDataMissing: false, postDataLength: null, reqHeaders: {}, cookiesSent: null, blockedCookies: [], security: null,
            status: null, statusText: null, mimeType: null, respHeaderNames: [], respHeaders: {}, respSampleKeys: [], bodyCaptured: false, bodyStatus: null, sizeBytes: null, redirects: [], failed: null,
            fromCache: false, fromServiceWorker: false, finished: false, isDocument: false, startedAt: t, source: "responseReceived" };
          requests.set(key, rec); order.push(key); if (pendingVp.has(key)) { for (const pv of pendingVp.get(key)) addVp(rec, pv); pendingVp.delete(key); }
        }
        rec.status = resp.status; rec.statusText = resp.statusText; rec.mimeType = resp.mimeType;
        if (resp.timing && typeof resp.timing === "object") rec.timing = resp.timing;
        if (resp.serviceWorkerRouterInfo) rec.swRouter = resp.serviceWorkerRouterInfo;
        rec.respHeaderNames = resp.headers ? Object.keys(resp.headers) : [];
        Object.assign(rec.respHeaders, lowerKeys(resp.headers));
        rec.fromCache = !!(resp.fromDiskCache || resp.fromPrefetchCache);
        rec.fromServiceWorker = !!resp.fromServiceWorker;
        if (resp.protocol) rec.protocol = resp.protocol;
        if (resp.remoteIPAddress) rec.remoteIPAddress = resp.remoteIPAddress;
        if (resp.rsEdge) rec.edge = resp.rsEdge;
        if (resp.securityState) rec.securityState = resp.securityState;
        if (resp.securityDetails) rec.security = resp.securityDetails;
        if (rec.isDocument) {
          st.docSteps[rec.step || 1] = { status: resp.status, url: resp.url, requestId: rec.requestId };
          if ((rec.step || 1) === 1) { st.mainStatus = resp.status; st.mainStatusText = resp.statusText; st.mainFinalUrl = resp.url; }
        }
        const inf = inflight.get(K(p.requestId)); if (inf) { inf.responded = true; inf.lastData = t; }
        st.lastActivity = t;
        break;
      }
      case "Network.responseReceivedExtraInfo":
        extraInfo.set(K(p.requestId), { statusCode: p.statusCode, headers: p.headers || {}, blockedCookies: p.blockedCookies || [], cookiePartitionKey: p.cookiePartitionKey || null });
        break;
      case "Network.requestWillBeSentExtraInfo":
        reqExtra.set(K(p.requestId), { headers: p.headers || {}, cookies: p.associatedCookies || [] });
        break;
      case "Page.loadEventFired": if (!sid) st.loadEventAt = t; break;
      case "Network.dataReceived": {
        const inf = inflight.get(K(p.requestId)); if (inf) { inf.lastData = t; st.lastActivity = t; }
        break;
      }
      case "Network.loadingFinished": {
        const rec = requests.get(K(p.requestId));
        if (rec) { rec.sizeBytes = p.encodedDataLength; rec.finished = true; rec.tEnd = t; }
        inflight.delete(K(p.requestId)); st.lastActivity = t;
        break;
      }
      case "Network.webSocketCreated": { const c = channel(K(p.requestId), p.url); c.url = p.url; break; }
      case "Network.webSocketHandshakeResponseReceived": { const c = channel(K(p.requestId)); c.handshakeStatus = p.response && p.response.status; c.respHeaders = lowerKeys(p.response && p.response.headers); break; }
      case "Network.webSocketFrameSent": { const c = channel(K(p.requestId)); c.sent++; c.sentBytes += (p.response && p.response.payloadLength) || 0; break; }
      case "Network.webSocketFrameReceived": { const c = channel(K(p.requestId)); c.received++; c.receivedBytes += (p.response && p.response.payloadLength) || 0; break; }
      case "Network.webSocketFrameError": { const c = channel(K(p.requestId)); c.errors++; break; }
      case "Network.webSocketClosed": { const c = channel(K(p.requestId)); c.closed = true; break; }
      case "Network.eventSourceMessageReceived": {
        const rec = requests.get(K(p.requestId));
        const c = channel(K(p.requestId), rec && rec.url); c.kind = "eventsource"; c.received++; c.receivedBytes += p.dataLength || 0;
        break;
      }
      case "rs.wsKeys": { const c = sockets.get(p.requestId); if (c) for (const k of p.keys || []) if (c.keys.size < 40) c.keys.add(k); break; }
      case "rs.jsintel": { const rec = requests.get(p.requestId); if (rec) rec.jsintel = Object.assign({}, p, { requestId: undefined }); break; }
      case "rs.reqShape": { const rec = requests.get(p.requestId); if (rec) { if (p.shape) rec.reqShape = p.shape; if (p.decoded) rec.reqDecoded = p.decoded; } break; }
      case "rs.vp": {
        const rec = requests.get(p.requestId);
        if (rec) addVp(rec, p);
        else if (pendingVp.size < 5000) (pendingVp.get(p.requestId) || pendingVp.set(p.requestId, []).get(p.requestId)).push(p);
        break;
      }
      case "rs.protoSig": { const c = sockets.get(p.requestId); if (c) { c.decoded = c.decoded || { records: [], stats: {} }; for (const r of p.records || []) if (c.decoded.records.length < 500) c.decoded.records.push(r); for (const [k, v] of Object.entries(p.stats || {})) { const s = c.decoded.stats[k] || (c.decoded.stats[k] = { frames: 0, records: 0 }); s.frames += v.frames || 0; s.records += v.records || 0; if (v.error) s.error = v.error; } } break; }
      case "rs.postData": {
        const rec = requests.get(p.requestId); if (!rec) break;
        if (p.ok) { rec.postKeys = p.keys || []; rec.postBodyType = p.bodyType; rec.postDataLength = p.length; rec.postDataMissing = false; rec.postDataVia = "Network.getRequestPostData"; }
        else rec.postDataError = p.error;
        break;
      }
      case "Network.loadingFailed": {
        inflight.delete(K(p.requestId)); st.lastActivity = t;
        const rec = requests.get(K(p.requestId));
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
          if (p.shape) rec.respShape = p.shape;
          if (p.decoded) rec.decoded = p.decoded;
          rec.bodySha256 = p.sha256 || null; rec.bodySri384 = p.sri384 || null; rec.bodyHmac = p.hmac || null; rec.bodyHashBasis = p.hashBasis || null; rec.bodySize = p.size || null; rec.bodyStored = !!p.stored; if (p.storeSkipped) rec.bodyStoreSkipped = p.storeSkipped;
          if (p.sourceMapRef) rec.sourceMapRef = p.sourceMapRef;
          if (p.inlineMap) rec.inlineMap = p.inlineMap;
          if (p.content) rec.content = p.content;
          if (p.static) rec.static = p.static;
          if (p.wasm) rec.wasm = p.wasm;
          if (p.pii) rec.pii = p.pii;
          if (p.errors) rec.errorDisclosure = p.errors;
          if (p.jsonp) rec.jsonp = true;
        } else if (p.outcome === "failed") bodyStats.failed++;
        else if (p.outcome === "skippedCap") bodyStats.skippedCap++;
        else if (p.outcome === "skippedType") bodyStats.skippedType++;
        else if (p.outcome === "skippedNoBody") bodyStats.skippedNoBody++;
        else if (p.outcome === "skippedDuplicate") bodyStats.skippedDuplicate++;
        break;
      }
      case "rs.backstop": {
        for (const h of p.methodHints || []) {
          for (const rec of requests.values()) if (rec.source === "responseReceived" && rec.url === h.url && !rec.methodFromBackstop) { rec.method = h.method; rec.methodFromBackstop = true; if (h.resourceType && rec.resourceType === "other") rec.resourceType = String(h.resourceType).toLowerCase(); }
        }
        let n = 0;
        for (const m of p.missingRequests || []) {
          const key = "wr:" + (++n);
          requests.set(key, { requestId: key, sid: "", url: m.url, method: m.method || "GET", resourceType: String(m.resourceType || "other").toLowerCase(), frameId: null, initiator: null,
            reqHeaderNames: [], postKeys: [], postBodyType: null, postDataMissing: false, postDataLength: null, reqHeaders: {}, cookiesSent: null, blockedCookies: [], security: null,
            status: m.status || null, statusText: null, mimeType: (m.respHeaders && m.respHeaders["content-type"] ? String(m.respHeaders["content-type"]).split(";")[0].trim() : null),
            respHeaderNames: Object.keys(m.respHeaders || {}), respHeaders: m.respHeaders || {}, respSampleKeys: [], bodyCaptured: false,
            bodyStatus: "not available (seen only by the network-layer backstop)", sizeBytes: null, redirects: [], failed: m.error ? { errorText: m.error } : null,
            fromCache: !!m.fromCache, fromServiceWorker: false, finished: true, isDocument: false, source: "webRequest-backstop", remoteIPAddress: m.remoteIPAddress || null });
          order.push(key);
        }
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
      const rx = reqExtra.get(rec.requestId);
      if (rx && !rec.cookiesSent) {
        rec.reqHeaders = Object.assign({}, rec.reqHeaders, lowerKeys(rx.headers));
        rec.reqHeaderNames = Array.from(new Set(rec.reqHeaderNames.concat(Object.keys(rx.headers))));
        rec.cookiesSent = rx.cookies.filter((c) => !(c.blockedReasons || []).length).map((c) => c.cookie && c.cookie.name).filter(Boolean).slice(0, 60);
        const blockedSend = rx.cookies.filter((c) => (c.blockedReasons || []).length).map((c) => ({ name: c.cookie && c.cookie.name, reasons: c.blockedReasons, dir: "send" }));
        rec.blockedCookies = rec.blockedCookies.concat(blockedSend).slice(0, 40);
      }
      const ex = extraInfo.get(rec.requestId);
      if (!ex) continue;
      if (!rec._exMerged) {
        rec._exMerged = true;
        Object.assign(rec.respHeaders, lowerKeys(ex.headers));
        const blockedSet = (ex.blockedCookies || []).map((b) => ({ name: (b.cookie && b.cookie.name) || String(b.cookieLine || "").split("=")[0], reasons: b.blockedReasons, dir: "set", line: b.cookieLine || null }));
        rec.blockedCookies = rec.blockedCookies.concat(blockedSet).slice(0, 40);
        if (ex.cookiePartitionKey) rec.cookiePartitionKey = typeof ex.cookiePartitionKey === "string" ? ex.cookiePartitionKey : JSON.stringify(ex.cookiePartitionKey);
      }
      if (rec.status == null && ex.statusCode) {
        rec.status = ex.statusCode; rec.statusSource = "responseReceivedExtraInfo"; merged++;
        rec.respHeaderNames = Object.keys(ex.headers);
        const ctKey = Object.keys(ex.headers).find((k) => k.toLowerCase() === "content-type");
        rec.mimeType = ctKey ? String(ex.headers[ctKey]).split(";")[0].trim() : null;
      }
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
    const reqs = order.map((id) => requests.get(id)).filter(Boolean).map((r) => { const c = Object.assign({}, r); c.tStart = r.startedAt || null; delete c.startedAt; delete c._exMerged; return c; });
    const channels = Array.from(sockets.values()).map((c) => Object.assign({}, c, { keys: Array.from(c.keys) }));
    return {
      status: "ok",
      data: {
        requests: reqs, redirectChain: redirectChain.slice(), mainStatus: st.mainStatus, mainStatusText: st.mainStatusText,
        mainFinalUrl: st.mainFinalUrl, mainFrameId: st.mainFrameId, loadEventSeen: !!st.loadEventAt, bodyStats: stats, channels, documentsByLoad: st.docSteps,
      },
    };
  }

  return { name: "network", version: 3, onEvent, finalize, mergeExtraInfo, activity, requests, state: st };
}

module.exports = { createNetworkCollector };
