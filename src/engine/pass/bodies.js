"use strict";

// Pass module: response bodies (v3 M2 pass split). Queue, fetch and analyze
// response bodies in the worker (budget, caps, streamed chunks, source-map
// references, spec-declared routes). Shares the pass context P.

const astSched = require("../../workers/ast-sched");
const { redactStatic } = require("../pass-helpers");
const { redactUrl } = require("../../redact/mask");
const { BIN_API_MIME, TEXT_MIME, isWasmRec } = require("./shared");

function createBodies(P) {
  const { bodyState, budget, capHit, caps, ctx, declaredByHost, emit, fault, isCodeBody, label, mapRefs, pending, rawChunks, rawMethod, rawUrl, routes, streams, textMem, useSession } = P;
  function addStreamChunk(st, b64) {
    if (st.truncated) return;
    const buf = Buffer.from(String(b64), "base64");
    const room = Math.min((caps.maxStreamBytes || 0) - st.bytes, (caps.maxStreamBytesPerPass || 0) - P.streamBytesTotal);
    if (room <= 0) { st.truncated = true; capHit("streamed body bytes", caps.maxStreamBytes + " per stream / " + caps.maxStreamBytesPerPass + " per pass"); return; }
    const part = buf.length > room ? buf.subarray(0, room) : buf;
    if (buf.length > room) { st.truncated = true; capHit("streamed body bytes", caps.maxStreamBytes + " per stream / " + caps.maxStreamBytesPerPass + " per pass"); }
    st.chunks.push(Buffer.from(part)); st.bytes += part.length; P.streamBytesTotal += part.length;
  }
  // ---- body capture --------------------------------------------------------
  function bodyEvent(rec, outcome, bodyStatus, extra) {
    emit("rs.body", Object.assign({ requestId: rec.requestId, outcome, bodyStatus }, extra || {}));
  }
  function queueBody(rec, via) {
    const bs = bodyState.get(rec.requestId) || {};
    if (bs.queued) return;
    if (!rec.status && via === "loadingFinished") { bs.deferred = true; bodyState.set(rec.requestId, bs); return; }
    const mark = () => { bs.queued = true; bodyState.set(rec.requestId, bs); };
    if (!rec.status || rec.status === 204 || rec.status === 304 || (rec.status >= 300 && rec.status < 400)) { mark(); return bodyEvent(rec, "skippedNoBody", "no body"); }
    if (!TEXT_MIME.test(rec.mimeType || "") && !BIN_API_MIME.test(rec.mimeType || "") && !isWasmRec(rec)) { mark(); return bodyEvent(rec, "skippedType", "not text (" + (rec.mimeType || "?") + ")"); }
    const code = isCodeBody(rec);
    // The same code file loaded again (a later load of this pass) was read
    // already: it is not read twice and costs no budget.
    const codeKey = code ? (rawUrl.get(rec.requestId) || rec.url) : null;
    if (code && P.codeRead && P.codeRead.has(codeKey)) { mark(); return bodyEvent(rec, "skippedDuplicate", "same code file already read in this scan"); }
    // A separate code budget (the automatic plan: read all of the site's own
    // code) or the shared budget where code may use 40%.
    const ownCodeBudget = caps.maxCodeBodiesPerPass != null;
    if ((!code || !ownCodeBudget) && (P.totalBodyBytes >= caps.maxTotalBodyBytesPerPass || P.bodiesQueued >= caps.maxBodiesPerPass)) { mark(); capHit("bodies per pass", caps.maxBodiesPerPass + " bodies / " + caps.maxTotalBodyBytesPerPass + " bytes"); return bodyEvent(rec, "skippedCap", "skipped (pass cap)"); }
    if (code && ownCodeBudget && (budget.codeBytes >= caps.maxCodeBytesPerPass || budget.codeCount >= caps.maxCodeBodiesPerPass)) { mark(); capHit("code bodies per pass", caps.maxCodeBodiesPerPass + " files / " + caps.maxCodeBytesPerPass + " bytes"); return bodyEvent(rec, "skippedCap", "skipped (code budget of the pass reached)"); }
    if (code && !ownCodeBudget && (budget.codeBytes >= caps.maxTotalBodyBytesPerPass * 0.4 || budget.codeCount >= Math.ceil(caps.maxBodiesPerPass * 0.4))) { mark(); capHit("code bodies (40% share)", "40% of the body budget"); return bodyEvent(rec, "skippedCap", "skipped (code share of the body budget reached; 60% is reserved for API responses)"); }
    mark(); if (!code || !ownCodeBudget) P.bodiesQueued++; if (code) { budget.codeCount++; if (P.codeRead) P.codeRead.add(codeKey); }
    if (fault("bodies")) return bodyEvent(rec, "failed", "fetch failed: injected fault", { via });
    const route = routes.get(rec.sid || "");
    if (!route) return bodyEvent(rec, "failed", "target gone (session closed before the body was read)", { via });
    const cdpRequestId = rec.cdpRequestId || rec.requestId;
    pending.push((async () => {
      let res = null, source = "Network.getResponseBody";
      const st = streams.get(rec.requestId);
      if (st && st.bytes) { st.done = true; res = { body: Buffer.concat(st.chunks).toString("base64"), base64Encoded: true }; source = "Network.streamResourceContent" + (st.truncated ? " (truncated)" : ""); st.chunks = []; }
      else res = await route.mux.send("Network.getResponseBody", { requestId: cdpRequestId }, { timeoutMs: 8000, sessionId: route.cdpSid });
      const raw = rawUrl.get(rec.requestId) || rec.url;
      if ((!res || res.__timeout || res.__error || res.body == null) && rec.frameId && /^(document|script|stylesheet)$/.test(rec.resourceType)) {
        const alt = await route.mux.send("Page.getResourceContent", { frameId: rec.frameId, url: raw }, { timeoutMs: 8000, sessionId: route.cdpSid });
        if (alt && !alt.__timeout && !alt.__error && alt.content != null) { res = { body: alt.content, base64Encoded: !!alt.base64Encoded }; source = "Page.getResourceContent"; }
      }
      if (!res || res.__timeout || res.__error || res.body == null) return bodyEvent(rec, "failed", "fetch " + (res && res.__timeout ? "timeout" : "failed" + (res && res.__error ? ": " + res.__error : "")), { via });
      // Base64 bodies go to the worker as bytes, so hashes cover the wire bytes.
      let text = res.base64Encoded ? null : res.body;
      let b64 = res.base64Encoded ? res.body : null;
      const approx = b64 ? Math.floor(b64.length * 3 / 4) : text.length;
      const maxB = astSched.bodyCap(caps, rec); // scripts: caps.maxJsBodyBytes (v3 M5)
      if (code && caps.maxCodeBodiesPerPass != null) { if (budget.codeBytes + Math.min(approx, maxB) > caps.maxCodeBytesPerPass) { capHit("code bytes per pass", caps.maxCodeBytesPerPass); return bodyEvent(rec, "skippedCap", "skipped (code budget of the pass reached)", { via }); } }
      else if (P.totalBodyBytes + Math.min(approx, maxB) > caps.maxTotalBodyBytesPerPass) { capHit("bytes per pass", caps.maxTotalBodyBytesPerPass); return bodyEvent(rec, "skippedCap", "skipped (pass cap)", { via }); }
      let truncated = false;
      if (approx > maxB) {
        truncated = true; capHit(maxB === caps.maxBodyBytes ? "body size" : "script body size", maxB);
        if (b64) b64 = b64.slice(0, Math.floor(maxB / 3) * 4); else text = text.slice(0, maxB);
      }
      const took = Math.min(approx, maxB);
      if (!code || caps.maxCodeBodiesPerPass == null) P.totalBodyBytes += took; if (code) budget.codeBytes += took;
      const wantContent = ctx.contentKey && /^(document|xhr|fetch|other)$/.test(rec.resourceType || "");
      const r = await ctx.pool.run({ op: "body", text, b64, fpKey: ctx.runKey, idVolume: !!caps.idVolumeEstimate, method: rawMethod.get(rec.requestId) || rec.method || null, status: rec.status || null, headers: rec.respHeaders || {}, label: "[" + label + "] " + rec.url, mime: rec.mimeType, url: raw, kind: "body", resourceType: rec.resourceType || null, storeRoot: ctx.storeRoot, contentKey: wantContent ? ctx.contentKey : null, sessionPass: !!useSession, cacheControl: rec.respHeaders ? (rec.respHeaders["cache-control"] || null) : null, truncated });
      const astJob = astSched.submitFor(ctx, { rec, text, b64, body: r, truncated }); // v3 M5 AST stage (second worker)
      text = null; b64 = null;
      if (astJob) pending.push(astJob.then((x) => { if (x) emit("rs.jsintel", Object.assign({ requestId: rec.requestId }, x)); }));
      if (!r || r.error) return bodyEvent(rec, "failed", "analysis failed: " + (r && r.error), { via });
      if (r.memChunks) { rawChunks.push(Object.assign({ from: raw, requestId: rec.requestId }, r.memChunks)); delete r.memChunks; }
      if (r.mem) { textMem.bodies.set(rec.requestId, Object.assign(r.mem, { step: rec.step || 1, isDocument: !!rec.isDocument, baseUrl: raw })); delete r.mem; }
      let mapRef = null;
      if (r.sourceMapRef && r.sourceMapRef !== "data:[inline]") {
        try { const abs = new URL(r.sourceMapRef, raw).href; mapRefs.push({ requestId: rec.requestId, ref: abs, via: /css/i.test(rec.mimeType || "") ? "css comment" : "js comment", from: rec.url }); mapRef = redactUrl(abs); } catch (e) {}
      } else if (r.sourceMapRef === "data:[inline]") mapRef = "data:[inline]";
      const hdr = rec.respHeaders && (rec.respHeaders["sourcemap"] || rec.respHeaders["x-sourcemap"]);
      if (hdr && !/^\[REDACTED/.test(hdr)) { try { const abs = new URL(hdr, raw).href; mapRefs.push({ requestId: rec.requestId, ref: abs, via: "header", from: rec.url, header: true }); } catch (e) {} }
      if (st && /stream/.test(source) && st.truncated) truncated = true;
      bodyEvent(rec, "captured", (truncated ? "captured (truncated)" : "captured") + (via === "sweep" ? " (late, via " + source + ")" : /stream/.test(source) ? " (streamed)" : ""), {
        via, truncated, sha256: r.sha256 || null, sri384: r.sri384 || null, hmac: r.hmac || null, hashBasis: r.hashBasis || null, size: r.size, stored: !!r.stored, storeSkipped: r.storeSkipped || null, topKeys: r.topKeys || [],
        shape: r.shape || null, decoded: r.decoded || null, sourceMapRef: mapRef, inlineMap: r.inlineMap ? Object.assign({}, r.inlineMap, { static: r.inlineMap.static ? redactStatic(r.inlineMap.static) : null }) : null, hitCount: (r.hits || []).length, content: r.content || null,
        static: r.static && !r.static.error ? redactStatic(r.static) : null, wasm: r.wasm || null, pii: r.pii || null, errors: r.errors || null, jsonp: !!r.jsonp, secretStats: r.secretStats && (r.secretStats.suppressed || r.secretStats.partial || r.secretStats.obfuscator) ? r.secretStats : null,
      });
      if (r.hits && r.hits.length) emit("rs.secrets", { source: "[" + label + "] " + rec.url, requestId: rec.requestId, hits: r.hits.map((h) => Object.assign(h, { pass: label })) });
      // An API spec the page loaded declares this host's path templates:
      // later URLs are masked by them (like router-state trees).
      for (const x of (r.decoded && r.decoded.records) || []) if (x && x.kind === "openapi.paths") {
        let h = null; try { h = new URL(raw).host; } catch (e) {}
        if (!h) continue;
        const set = declaredByHost.get(h) || new Set();
        for (const p of x.paths || []) if (set.size < 500 && Array.isArray(p.segs) && p.segs.length && p.segs.every((s) => typeof s === "string" && !/^\[/.test(s))) set.add("/" + p.segs.join("/")); // literal routes too: an exact route wins over a template
        declaredByHost.set(h, set);
      }
    })().catch((e) => bodyEvent(rec, "failed", "error: " + e.message, { via })));
  }
  return { addStreamChunk, queueBody };
}

module.exports = { createBodies };
