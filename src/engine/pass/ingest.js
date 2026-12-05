"use strict";

// Pass module: raw CDP event ingest (v3 M2 pass split). Raw-value work
// before redaction (secret scans, request shapes, protobuf request bodies,
// WebSocket frames to the protocol decoders), then redact -> journal ->
// collectors. Shares the pass context P.

const VP = require("../../protocols/provenance-fp");
const { MAX_URL_SCAN, jsonKeys, urlNeedsSecretScan, urlSignals } = require("../pass-helpers");
const { declaredRoutes, redactCdpEvent } = require("../../redact/ingest");
const { extractPostKeys } = require("../../shared/capture-helpers");
const { redactUrl } = require("../../redact/mask");
const { MAX_WS_FRAMES_SCANNED, STREAM_MIME } = require("./shared");

function createIngest(P) {
  const { FRAME_BATCH, MAX_FRAMES_DECODED, addOwn, capHit, capabilities, caps, ctx, declaredByHost, emit, frameBatches, keyOf, label, net, pending, rawMethod, rawUrl, routeOfReq, scanForSecrets, sidExtra, streams, target, useSession, wsFrameScans } = P;
  const flushFrames = (key, sid) => {
    const fb = frameBatches.get(key); if (!fb || !fb.frames.length) return;
    const frames = fb.frames; fb.frames = []; fb.bytes = 0;
    pending.push(ctx.pool.run({ op: "frames", frames, url: fb.url, wsProtocol: fb.wsProtocol, fpKey: ctx.runKey, state: fb.state }).then((r) => {
      if (!r || !r.decoded) return;
      fb.state = r.state || fb.state;
      if (r.decoded.records.length || Object.keys(r.decoded.stats || {}).length) emit("rs.protoSig", { requestId: key, records: r.decoded.records.slice(0, 500), stats: r.decoded.stats }, sidExtra(sid));
    }));
  };
  const queueFrame = (key, sid, dir, f) => {
    let fb = frameBatches.get(key);
    if (!fb) { fb = { frames: [], bytes: 0, url: rawUrl.get(key) || "", wsProtocol: null, state: {}, decoded: 0 }; frameBatches.set(key, fb); }
    if (fb.decoded >= MAX_FRAMES_DECODED) { capHit("frames decoded per socket", MAX_FRAMES_DECODED); return; }
    fb.decoded++;
    fb.frames.push(Object.assign({ dir }, f)); fb.bytes += (f.text || f.b64 || "").length;
    if (fb.frames.length >= FRAME_BATCH || fb.bytes > 256 * 1024) P.flushFrames(key, sid);
  };
  function handleEvent(mux, sid, cdpSid, prefix, method, params) {
    // Raw-value ingest work, before redaction.
    if (method === "Network.requestWillBeSent" && params.request) {
      const k = keyOf(sid, params.requestId);
      if (!rawUrl.has(k) || params.redirectResponse) rawUrl.set(k, params.request.url);
      rawMethod.set(k, params.request.method || "GET");
      if (urlNeedsSecretScan(params.request.url)) scanForSecrets(String(params.request.url).slice(0, MAX_URL_SCAN), "[" + label + "] request URL: " + redactUrl(params.request.url), "url");
      if (params.request.postData && /json/i.test(JSON.stringify(params.request.headers || {}))) requestShape(k, params.request.postData, sid);
      else if (params.request.postData != null || (params.request.postDataEntries || []).length) {
        // Inline protobuf / gRPC-web / Connect body: the exact bytes come from
        // postDataEntries (base64); postData is Chromium's UTF-8 rendering.
        const h = params.request.headers || {};
        const ct = String(h["Content-Type"] || h["content-type"] || "");
        if (/grpc|protobuf|\/proto\b|connect\+proto/i.test(ct)) {
          const ents = (params.request.postDataEntries || []).filter((e) => e && typeof e.bytes === "string");
          const bytes = ents.length ? Buffer.concat(ents.map((e) => Buffer.from(e.bytes, "base64"))) : Buffer.from(String(params.request.postData), "utf-8");
          if (!params.redirectResponse) requestProto(k, bytes, ct, sid);
        }
      }
      if (params.request.postData) scanForSecrets(params.request.postData, "[" + label + "] request body: " + (params.request.method || "POST") + " " + redactUrl(params.request.url), /json/i.test(JSON.stringify(params.request.headers || {})) ? "json" : "url");
      // Value provenance (v3 M8): keyed fingerprints of what this request
      // sends back (path / query values, anti-CSRF headers) and of what a
      // redirect produced (Location query values, cookies it set).
      try {
        const vc = VP.consumerFps(params.request.url, params.request.headers || {}, ctx.runKey);
        const vpp = params.redirectResponse ? VP.producerFps(params.redirectResponse.headers || {}, ctx.runKey) : [];
        if (vc.length || vpp.length) emit("rs.vp", { requestId: k, consumers: vc, producers: vpp }, sidExtra(sid));
      } catch (e) { /* provenance is best effort */ }
      const sig = urlSignals(params.request.url, params.request.headers || {}, target);
      if (sig) emit("rs.urlSignals", Object.assign({ requestId: k }, sig), sidExtra(sid));
      const hdrs = params.request.headers || {};
      for (const hk of Object.keys(hdrs)) {
        if (/^(authorization|x-auth-token|x-api-key|x-access-token)$/i.test(hk)) { const hv = String(hdrs[hk]); addOwn(hv.replace(/^(Bearer|Basic|Token)\s+/i, ""), hk.toLowerCase() + " header"); addOwn(hv, hk.toLowerCase() + " header"); }
      }
      // Exactly once per request, and only when the body was not inline (> 64 KB or binary).
      if (params.request.hasPostData && params.request.postData == null && !params.redirectResponse) fetchPostData(mux, sid, cdpSid, params.requestId, params.request);
    } else if (method === "Network.responseReceivedExtraInfo" && params.headers) {
      // Set-Cookie values only appear here: fingerprint them (provenance).
      try { const vpp = VP.producerFps(params.headers, ctx.runKey).filter((x) => /^set-cookie:/.test(x.at)); if (vpp.length) emit("rs.vp", { requestId: keyOf(sid, params.requestId), consumers: [], producers: vpp }, sidExtra(sid)); } catch (e) { /* best effort */ }
    } else if (method === "Network.responseReceived" && params.response) {
      // Responses whose requestWillBeSent never arrived (Chromium 120 OOPIF race).
      const k = keyOf(sid, params.requestId);
      try { const vpp = VP.producerFps(params.response.headers || {}, ctx.runKey).filter((x) => !/^set-cookie:/.test(x.at)); if (vpp.length) emit("rs.vp", { requestId: k, consumers: [], producers: vpp }, sidExtra(sid)); } catch (e) { /* best effort */ }
      if (!rawUrl.has(k)) { rawUrl.set(k, params.response.url); rawMethod.set(k, null); }
      if (capabilities.streamResourceContent === "ok" && (caps.maxStreamBytes || 0) > 0 && STREAM_MIME.test(params.response.mimeType || "") && !streams.has(k)) {
        const st = { chunks: [], bytes: 0, truncated: false, done: false };
        streams.set(k, st);
        pending.push(mux.send("Network.streamResourceContent", { requestId: params.requestId }, { sessionId: cdpSid, timeoutMs: 4000 }).then((r) => {
          if (r && r.bufferedData) P.addStreamChunk(st, r.bufferedData);
          else if (r && (r.__error || r.__timeout)) st.error = r.__error || "timeout";
        }));
      }
    } else if (method === "Network.dataReceived" && params.data) {
      const st = streams.get(keyOf(sid, params.requestId));
      if (st) P.addStreamChunk(st, params.data);
    } else if (method === "Network.webSocketCreated") {
      rawUrl.set(keyOf(sid, params.requestId), params.url);
    } else if (method === "Network.webSocketHandshakeResponseReceived" && params.response) {
      const h = params.response.headers || {};
      const proto = h["Sec-WebSocket-Protocol"] || h["sec-websocket-protocol"] || null;
      const k = keyOf(sid, params.requestId);
      const fb = frameBatches.get(k) || { frames: [], bytes: 0, url: rawUrl.get(k) || "", wsProtocol: null, state: {}, decoded: 0 };
      fb.wsProtocol = proto ? String(proto).slice(0, 80) : null; fb.url = fb.url || rawUrl.get(k) || "";
      frameBatches.set(k, fb);
    } else if (method === "Network.webSocketFrameSent" || method === "Network.webSocketFrameReceived") {
      const n = (wsFrameScans.get(sid + params.requestId) || 0) + 1;
      wsFrameScans.set(sid + params.requestId, n);
      const d = params.response && params.response.payloadData;
      if (n > MAX_WS_FRAMES_SCANNED) capHit("WebSocket frames scanned per socket", MAX_WS_FRAMES_SCANNED);
      if (d != null) { const fk = keyOf(sid, params.requestId); queueFrame(fk, sid, method.endsWith("Sent") ? "sent" : "received", params.response.opcode === 1 ? { text: String(d).slice(0, 256 * 1024) } : { b64: String(d).slice(0, 350 * 1024) }); }
      if (n <= MAX_WS_FRAMES_SCANNED && d && params.response.opcode === 1) {
        scanForSecrets(d, "[" + label + "] WebSocket " + (method.endsWith("Sent") ? "sent" : "received") + " frame");
        emit("rs.wsKeys", { requestId: keyOf(sid, params.requestId), dir: method.endsWith("Sent") ? "sent" : "received", keys: jsonKeys(d) }, sidExtra(sid));
      }
    } else if (method === "Network.eventSourceMessageReceived") {
      if (params.data) { queueFrame(keyOf(sid, params.requestId), sid, "received", { text: String(params.data).slice(0, 256 * 1024), event: String(params.eventName || "").slice(0, 60) }); scanForSecrets(params.data, "[" + label + "] EventSource message"); emit("rs.wsKeys", { requestId: keyOf(sid, params.requestId), dir: "received", keys: jsonKeys(params.data), sse: true, eventName: String(params.eventName || "").slice(0, 60) }, sidExtra(sid)); }
    } else if (/^DOMStorage\.domStorageItem(Added|Updated)$/.test(method) && params.newValue) {
      scanForSecrets(params.newValue, "[" + label + "] storage write " + (params.storageId && params.storageId.isLocalStorage ? "localStorage" : "sessionStorage") + "[" + String(params.key).slice(0, 80) + "]", "storage");
      addOwn(params.newValue, (params.storageId && params.storageId.isLocalStorage ? "localStorage" : "sessionStorage") + "[" + String(params.key).slice(0, 80) + "]");
    } else if (method === "Log.entryAdded" && params.entry && params.entry.text) {
      scanForSecrets(params.entry.text, "[" + label + "] browser log (" + params.entry.source + ")");
    }
    // Streamed chunks (params.data) are held in memory above, never journaled.
    if (method === "Network.dataReceived") { emit(method, { requestId: params.requestId, dataLength: params.dataLength }, sidExtra(sid)); return; }
    if (!/^(Network|Page|DOMStorage|Debugger|CSS|Log|Audits|ServiceWorker|Target)\./.test(method)) return;
    if (method === "Target.targetCreated" || method === "Target.targetInfoChanged" || method === "Target.targetDestroyed") return;
    // Side effect first: a child waiting for the debugger is set up and resumed
    // even if redacting or journaling this event throws.
    if (method === "Target.attachedToTarget") P.onAttached(mux, sid, prefix, params);
    // Routes the page declared (Next router-state trees), per host: their
    // dynamic segments are masked in journaled URLs from then on.
    let routes = null;
    if (method === "Network.requestWillBeSent" && params.request) {
      const dr = declaredRoutes(params.request.headers);
      let h = null; try { h = new URL(params.request.url).host; } catch (e) {}
      if (dr.length && h) { const set = declaredByHost.get(h) || new Set(); for (const x of dr) if (set.size < 200) set.add(x); declaredByHost.set(h, set); }
      if (h && declaredByHost.has(h)) { routes = Array.from(declaredByHost.get(h)); routeOfReq.set(keyOf(sid, params.requestId), routes); }
    } else if (method === "Network.responseReceived" && params.requestId) routes = routeOfReq.get(keyOf(sid, params.requestId)) || null;
    emit(method, redactCdpEvent(method, params, { session: !!useSession, routes }), sidExtra(sid));

    if (method === "Network.loadingFinished") {
      const rec = net.requests.get(keyOf(sid, params.requestId));
      if (rec) P.queueBody(rec, "loadingFinished");
    } else if (method === "Target.detachedFromTarget") {
      const childSid = prefix ? prefix + "/" + params.sessionId : params.sessionId;
      routes.delete(childSid);
      emit("rs.target.detached", { sid: childSid });
    } else if (method === "Page.javascriptDialogOpening") {
      // Dialogs block the page: dismiss (never accept) and record.
      mux.send("Page.handleJavaScriptDialog", { accept: false }, { sessionId: cdpSid, timeoutMs: 3000 });
      emit("rs.dialog", { type: params.type, dismissed: true }, sidExtra(sid));
    }
  }
  // Value-free shape of a JSON request body (computed in the worker).
  function requestShape(key, text, sid) {
    pending.push(ctx.pool.run({ op: "shape", text: String(text), fpKey: ctx.runKey, url: rawUrl.get(key) || "", method: rawMethod.get(key) || "POST", mime: "application/json" }).then((r) => { if (r && (r.shape || r.decoded)) emit("rs.reqShape", { requestId: key, shape: r.shape || null, decoded: r.decoded || null }, sidExtra(sid)); }));
  }
  function requestProto(key, bytes, mime, sid) {
    if (bytes.length > 4 * 1024 * 1024) return;
    pending.push(ctx.pool.run({ op: "shape", b64: bytes.toString("base64"), fpKey: ctx.runKey, url: rawUrl.get(key) || "", method: rawMethod.get(key) || "POST", mime }).then((r) => { if (r && r.decoded) emit("rs.reqShape", { requestId: key, shape: null, decoded: r.decoded }, sidExtra(sid)); }));
  }
  function fetchPostData(mux, sid, cdpSid, requestId, req) {
    pending.push((async () => {
      const r = await mux.send("Network.getRequestPostData", { requestId }, { sessionId: cdpSid, timeoutMs: 5000 });
      if (!r || r.__error || r.__timeout || r.postData == null) { emit("rs.postData", { requestId: keyOf(sid, requestId), ok: false, error: (r && (r.__error || (r.__timeout && "timeout"))) || "no data" }, sidExtra(sid)); return; }
      const ct = req.headers && (req.headers["Content-Type"] || req.headers["content-type"]);
      // base64Encoded (Chromium >= 121, binary bodies): decode to bytes first.
      const bytes = r.base64Encoded ? Buffer.from(String(r.postData), "base64") : null;
      const text = bytes ? bytes.toString("utf-8") : String(r.postData);
      const pk = bytes && !/(json|x-www-form-urlencoded|text\/)/i.test(String(ct || "")) ? { keys: [], bodyType: "binary" } : extractPostKeys(text, ct);
      emit("rs.postData", { requestId: keyOf(sid, requestId), ok: true, length: bytes ? bytes.length : text.length, keys: pk.keys, bodyType: pk.bodyType, binary: !!bytes }, sidExtra(sid));
      if (!bytes && /json/i.test(String(ct || ""))) requestShape(keyOf(sid, requestId), text, sid);
      // Protobuf / gRPC-web / Connect request bodies: wire schema only (value-free).
      else if (/grpc|protobuf|\/proto\b|connect\+proto/i.test(String(ct || ""))) requestProto(keyOf(sid, requestId), bytes || Buffer.from(text, "utf-8"), String(ct), sid);
      scanForSecrets(text, "[" + label + "] request body: " + (req.method || "POST") + " " + redactUrl(req.url), /json/i.test(String(ct || "")) ? "json" : "url");
    })());
  }
  return { flushFrames, handleEvent };
}

module.exports = { createIngest };
