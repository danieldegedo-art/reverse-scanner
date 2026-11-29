"use strict";

// One capture pass = one fresh partition, one hidden window, one auth state,
// one navigation + settle.
//
// Pipeline for every raw CDP event:
//   raw  -> ingest work that needs raw values (URL/post-body secret scan)
//        -> redactCdpEvent()            (src/redact/ingest.js)
//        -> journal.append()            (guarded NDJSON on disk)
//        -> collectors.onEvent()        (pure reducers -> evidence)
//        -> pass hooks (body capture decisions)
// Raw bodies go straight to the worker pool (hash, secret scan, scrub, store
// code) and only masked results come back as rs.body / rs.secrets events.

const path = require("path");
const { BrowserWindow, session } = require("electron");
const { CdpMux, withTimeout, cdpStatus } = require("./cdp");
const { settle } = require("./settle");
const { Journal } = require("../store/journal");
const { createCollectors, finalizeAll } = require("../collectors");
const { redactCdpEvent, redactDomResult } = require("../redact/ingest");
const { redactUrl } = require("../redact/mask");
const { DOMSCAN_SOURCE } = require("../collectors/inpage/domscan");
const { GLOBALS_PROBE_SOURCE } = require("../collectors/inpage/globals-probe");
const { hardenPartition } = require("../app/security");

// Isolated JS world for the structural DOM scan (Electron uses 999 for
// preloads; 0 is the page's main world). The page cannot monkeypatch the
// APIs this world sees.
const SCAN_WORLD_ID = 1001;
const sessionLib = require("../sessions/apply");

const TEXT_MIME = /(javascript|json|html|xml|css|text\/|ecmascript|graphql|x-component)/i;
const URL_SECRET_HINT = /[?&#].*(key|token|secret|password|sig|signature|access|code)=/i;
const HEADER_VALUE_ALLOWLIST = new Set(["content-type", "sourcemap", "x-sourcemap"]);

function loadWithTimeout(win, url, ms) {
  return new Promise((resolve) => {
    let done = false, timer = null;
    const finish = (res) => { if (!done) { done = true; cleanup(); resolve(res); } };
    const onFail = (_e, errorCode, errorDesc, validatedURL, isMainFrame) => {
      if (isMainFrame && errorCode !== -3 /* ABORTED */) finish({ ok: false, error: errorDesc + " (" + errorCode + ")" });
    };
    const onStop = () => finish({ ok: true });
    function cleanup() {
      clearTimeout(timer);
      try { win.webContents.removeListener("did-fail-load", onFail); } catch (e) {}
      try { win.webContents.removeListener("did-finish-load", onStop); } catch (e) {}
    }
    win.webContents.on("did-fail-load", onFail);
    win.webContents.on("did-finish-load", onStop);
    win.webContents.loadURL(url).then(() => finish({ ok: true })).catch((e) => finish({ ok: false, error: e.message }));
    timer = setTimeout(() => finish({ ok: true, timedOut: true }), ms);
  });
}

async function runPass(ctx, spec) {
  const { label, partition, useSession, state, targetUrl } = spec;
  // live: scan INSIDE the named session's persistent partition (cookies,
  // all-origin storage, IndexedDB and service workers exactly as after login).
  const live = !!spec.live;
  const caps = ctx.caps;
  const target = (() => { try { return new URL(targetUrl); } catch (e) { return null; } })();
  const journal = new Journal(path.join(ctx.scanDir.passDir(label), "events.ndjson"), { maxBytes: caps.journalMaxBytes });
  const collectors = createCollectors({ headerValueAllowlist: HEADER_VALUE_ALLOWLIST });
  const net = collectors.find((c) => c.name === "network");

  // In-memory only (never journaled): raw URLs for body/map fetching.
  const rawUrl = new Map();
  const mapRefs = []; // { requestId, ref (raw, absolute), via }
  const pending = [];
  const bodyState = new Map(); // requestId -> { queued, deferred }
  let totalBodyBytes = 0, bodiesQueued = 0;

  const emit = (m, p, extra) => {
    const ev = Object.assign({ t: Date.now(), m, p }, extra || {});
    ev.seq = journal.append(ev);
    for (const c of collectors) { try { c.onEvent(ev); } catch (e) {} }
    return ev.seq;
  };
  const step = (name, status, detail) => emit("rs.step", { name, status, detail: detail || null });
  // Test-mode fault injection (RS_FAULT=domscan,bodies): proves that a failed
  // capture step renders as NOT CAPTURED / NOT DETERMINED, never as "none".
  const fault = (name) => !!ctx.testMode && String(process.env.RS_FAULT || "").split(",").includes(name);
  const scanForSecrets = (text, sourceLabel) => {
    if (!text) return;
    pending.push(ctx.pool.run({ op: "text", text, label: sourceLabel }).then((r) => {
      if (r && r.hits && r.hits.length) emit("rs.secrets", { source: sourceLabel, hits: r.hits.map((h) => Object.assign(h, { pass: label })) });
    }));
  };

  emit("rs.pass.start", { label, url: redactUrl(targetUrl), useSession: !!useSession });
  const ses = session.fromPartition(partition);
  hardenPartition(ses, {
    permission: (d) => emit("rs.permission", { kind: d.kind, permission: d.permission, origin: d.origin ? redactUrl(d.origin) : null }),
    download: (d) => emit("rs.download", { url: redactUrl(d.url), mime: d.mime, filename: String(d.filename || "").slice(0, 120) }),
  });
  if (live) {
    // Never wipe a live session: only the HTTP cache is cleared.
    step("clearPartition", await withTimeout(ses.clearCache().then(() => "ok (HTTP cache only - live session partition)", (e) => "failed: " + e.message), 5000, "timeout"));
    let n = 0; try { n = (await ses.cookies.get({})).length; } catch (e) {}
    const restore = { mode: "partition", total: n, applied: n, failed: [], skipped: [] };
    emit("rs.restore", { result: restore });
    step("cookieRestore", n ? "ok" : "partial", { mode: "partition", cookiesInPartition: n });
  } else {
    step("clearPartition", await withTimeout(Promise.all([ses.clearStorageData(), ses.clearCache()]).then(() => "ok", (e) => "failed: " + e.message), 5000, "timeout"));
  }

  if (!live && useSession && state) {
    const restore = await sessionLib.restoreCookies(ses, state.cookies || []);
    emit("rs.restore", { result: restore });
    step("cookieRestore", restore.failed.length ? "partial" : "ok", { applied: restore.applied, total: restore.total, failed: restore.failed.length, skipped: restore.skipped.length });
  }

  const win = new BrowserWindow({
    show: false, width: 1280, height: 900,
    webPreferences: { partition, contextIsolation: true, nodeIntegration: false, sandbox: true, backgroundThrottling: false },
  });
  win.webContents.setAudioMuted(true);
  win.webContents.setWindowOpenHandler((d) => { emit("rs.popup", { url: redactUrl(d.url), disposition: d.disposition }); return { action: "deny" }; });

  // Load about:blank FIRST so a renderer exists before CDP domains are enabled.
  try { await loadWithTimeout(win, "about:blank", 8000); } catch (e) {}

  const mux = new CdpMux(win.webContents);
  let attached = false;
  try { mux.attach(); attached = true; step("debugger", "ok"); }
  catch (e) { step("debugger", "failed: " + e.message); ctx.progress("Debugger attach failed: " + e.message, "warn"); }

  // ---- body capture --------------------------------------------------------
  function bodyEvent(rec, outcome, bodyStatus, extra) {
    emit("rs.body", Object.assign({ requestId: rec.requestId, outcome, bodyStatus }, extra || {}));
  }
  function queueBody(rec, via) {
    const bs = bodyState.get(rec.requestId) || {};
    if (bs.queued) return;
    if (!rec.status && via === "loadingFinished") { bs.deferred = true; bodyState.set(rec.requestId, bs); return; }
    if (!rec.status || rec.status === 204 || rec.status === 304 || (rec.status >= 300 && rec.status < 400)) { bs.queued = true; bodyState.set(rec.requestId, bs); return bodyEvent(rec, "skippedNoBody", "no body"); }
    if (!TEXT_MIME.test(rec.mimeType || "")) { bs.queued = true; bodyState.set(rec.requestId, bs); return bodyEvent(rec, "skippedType", "not text (" + (rec.mimeType || "?") + ")"); }
    if (totalBodyBytes >= caps.maxTotalBodyBytesPerPass || bodiesQueued >= caps.maxBodiesPerPass) { bs.queued = true; bodyState.set(rec.requestId, bs); return bodyEvent(rec, "skippedCap", "skipped (pass cap)"); }
    bs.queued = true; bodyState.set(rec.requestId, bs); bodiesQueued++;
    if (fault("bodies")) return bodyEvent(rec, "failed", "fetch failed: injected fault", { via });
    pending.push((async () => {
      let res = await mux.send("Network.getResponseBody", { requestId: rec.requestId }, { timeoutMs: 8000 });
      let source = "Network.getResponseBody";
      const raw = rawUrl.get(rec.requestId) || rec.url;
      if ((!res || res.__timeout || res.__error || res.body == null) && rec.frameId && /^(document|script|stylesheet)$/.test(rec.resourceType)) {
        const alt = await mux.send("Page.getResourceContent", { frameId: rec.frameId, url: raw }, { timeoutMs: 8000 });
        if (alt && !alt.__timeout && !alt.__error && alt.content != null) { res = { body: alt.content, base64Encoded: !!alt.base64Encoded }; source = "Page.getResourceContent"; }
      }
      if (!res || res.__timeout || res.__error || res.body == null) return bodyEvent(rec, "failed", "fetch " + (res && res.__timeout ? "timeout" : "failed" + (res && res.__error ? ": " + res.__error : "")), { via });
      let text = res.body;
      if (res.base64Encoded) { try { text = Buffer.from(res.body, "base64").toString("utf-8"); } catch (e) { return bodyEvent(rec, "failed", "decode failed", { via }); } }
      if (totalBodyBytes + Math.min(text.length, caps.maxBodyBytes) > caps.maxTotalBodyBytesPerPass) return bodyEvent(rec, "skippedCap", "skipped (pass cap)", { via });
      let truncated = false;
      if (text.length > caps.maxBodyBytes) { truncated = true; text = text.slice(0, caps.maxBodyBytes); }
      totalBodyBytes += text.length;
      const r = await ctx.pool.run({ op: "body", text, label: "[" + label + "] " + rec.url, mime: rec.mimeType, url: raw, kind: "body", storeRoot: ctx.storeRoot });
      text = null;
      if (!r || r.error) return bodyEvent(rec, "failed", "analysis failed: " + (r && r.error), { via });
      let mapRef = null;
      if (r.sourceMapRef && r.sourceMapRef !== "data:[inline]") {
        try { const abs = new URL(r.sourceMapRef, raw).href; mapRefs.push({ requestId: rec.requestId, ref: abs, via: /css/i.test(rec.mimeType || "") ? "css comment" : "js comment", from: rec.url }); mapRef = redactUrl(abs); } catch (e) {}
      } else if (r.sourceMapRef === "data:[inline]") mapRef = "data:[inline]";
      const hdr = rec.respHeaders && (rec.respHeaders["sourcemap"] || rec.respHeaders["x-sourcemap"]);
      if (hdr) { try { const abs = new URL(hdr, raw).href; mapRefs.push({ requestId: rec.requestId, ref: abs, via: "header", from: rec.url, header: true }); } catch (e) {} }
      bodyEvent(rec, "captured", (truncated ? "captured (truncated)" : "captured") + (via === "sweep" ? " (late, via " + source + ")" : ""), {
        via, truncated, sha256: r.sha256, sri384: r.sri384, size: r.size, stored: !!r.stored, topKeys: r.topKeys || [],
        sourceMapRef: mapRef, inlineMap: r.inlineMap || null, hitCount: (r.hits || []).length,
      });
      if (r.hits && r.hits.length) emit("rs.secrets", { source: "[" + label + "] " + rec.url, requestId: rec.requestId, hits: r.hits.map((h) => Object.assign(h, { pass: label })) });
    })().catch((e) => bodyEvent(rec, "failed", "error: " + e.message, { via })));
  }

  let mainFrameId = null;
  if (attached) {
    mux.on(({ method, params, sessionId }) => {
      // Raw-value ingest work, before redaction.
      if (method === "Network.requestWillBeSent" && params.request) {
        if (!rawUrl.has(params.requestId) || params.redirectResponse) rawUrl.set(params.requestId, params.request.url);
        if (URL_SECRET_HINT.test(params.request.url || "")) scanForSecrets(params.request.url, "[" + label + "] request URL: " + redactUrl(params.request.url));
        if (params.request.postData) scanForSecrets(params.request.postData, "[" + label + "] request body: " + (params.request.method || "POST") + " " + redactUrl(params.request.url));
      }
      if (!/^(Network|Page)\./.test(method)) return;
      if (method === "Network.dataReceived") { emit(method, { requestId: params.requestId, dataLength: params.dataLength }, sessionId ? { sid: sessionId } : null); return; }
      emit(method, redactCdpEvent(method, params), sessionId ? { sid: sessionId } : null);
      if (method === "Network.loadingFinished") {
        const rec = net.requests.get(params.requestId);
        if (rec) queueBody(rec, "loadingFinished");
      }
    });
    step("network", cdpStatus(await mux.send("Network.enable", { maxPostDataSize: 65536 })));
    step("page", cdpStatus(await mux.send("Page.enable", {})));
    const tree = await mux.send("Page.getFrameTree", {}, { timeoutMs: 5000 });
    if (tree && tree.frameTree && tree.frameTree.frame) mainFrameId = tree.frameTree.frame.id;
    emit("rs.frameTree", { mainFrameId });

    // Seed saved storage for the target origin before the page's scripts run
    // (cookie-restore fallback only; a live partition already has it).
    if (!live && useSession && state && target) {
      const originEntry = (state.origins || []).find((o) => o.origin === target.origin);
      if (originEntry && (Object.keys(originEntry.localStorage || {}).length || Object.keys(originEntry.sessionStorage || {}).length)) {
        const seed = "(() => { try { if (location.origin !== " + JSON.stringify(target.origin) + ") return;" +
          " if (sessionStorage.getItem('__rs_seeded')) return; sessionStorage.setItem('__rs_seeded','1');" +
          " const ls = " + JSON.stringify(originEntry.localStorage || {}) + "; for (const k in ls) try { localStorage.setItem(k, ls[k]); } catch(e){}" +
          " const ss = " + JSON.stringify(originEntry.sessionStorage || {}) + "; for (const k in ss) try { sessionStorage.setItem(k, ss[k]); } catch(e){} } catch(e){} })();";
        const r = await mux.send("Page.addScriptToEvaluateOnNewDocument", { source: seed });
        step("storageSeed", cdpStatus(r), { origin: target.origin, keys: Object.keys(originEntry.localStorage || {}).length + Object.keys(originEntry.sessionStorage || {}).length });
      } else {
        step("storageSeed", "not applicable", { reason: "no saved storage for " + (target && target.origin) });
      }
    }
  }

  // ---- navigate + settle ----------------------------------------------------
  const navStarted = Date.now();
  const nav = await loadWithTimeout(win, targetUrl, caps.navTimeoutMs);
  step("navigation", nav.timedOut ? "timeout" : nav.ok ? "ok" : "failed: " + nav.error);
  const s = await settle({
    activity: (now, idle, ll) => net.activity(now, idle, ll), lastActivity: () => net.state.lastActivity,
    maxMs: caps.settleMaxMs, idleMs: caps.settleIdleMs, minDwellMs: caps.minDwellMs, longLivedMs: caps.longLivedMs, signal: ctx.signal,
  });
  step("settle", s.status === "idle" ? "ok" : s.status === "cancelled" ? "cancelled" : "timeout", { waitedMs: s.waitedMs, pendingAtEnd: s.pendingAtEnd, longLived: s.longLived });

  // ---- body sweep: responses whose loadingFinished never arrived ------------
  net.mergeExtraInfo();
  let unfinished = 0;
  for (const rec of net.requests.values()) {
    const bs = bodyState.get(rec.requestId) || {};
    if (bs.queued || rec.failed || /^(eventsource|websocket)$/.test(rec.resourceType)) continue;
    if (bs.deferred) { queueBody(rec, "sweep"); continue; }
    if (rec.status != null && !rec.finished) { unfinished++; queueBody(rec, "sweep"); }
  }
  emit("rs.sweep", { unfinished });

  // ---- in-page structural analysis (no user activation) ---------------------
  let dom = null, domStatus;
  try {
    if (fault("domscan")) dom = { ok: false, errors: ["injected fault"] };
    else dom = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: DOMSCAN_SOURCE }], false), caps.domscanTimeoutMs, { ok: false, errors: ["domscan timeout"], timedOut: true });
  } catch (e) { dom = { ok: false, errors: ["domscan failed: " + e.message] }; }
  // Page-world globals probe (names/booleans only; labelled page-reported).
  if (dom && dom.ok) {
    const g = await withTimeout(win.webContents.executeJavaScript(GLOBALS_PROBE_SOURCE, false).catch(() => null), 4000, null);
    if (g && Array.isArray(g.frameworks)) {
      dom.pageGlobals = { frameworks: g.frameworks.slice(0, 40), hydration: (g.hydration || []).slice(0, 20), webpack: !!g.webpack, dataLayer: g.dataLayer };
      dom.frameworks = Array.from(new Set((dom.frameworks || []).concat(g.frameworks)));
    }
    step("globalsProbe", g ? "ok" : "failed: no result");
  }
  domStatus = dom && dom.ok ? "ok" : (dom && dom.timedOut ? "timeout" : "failed: " + ((dom && dom.errors && dom.errors[0]) || "unknown"));
  if (dom) {
    for (const sc of dom.inlineScripts || []) scanForSecrets(sc.content, "[" + label + "] inline <script> #" + sc.index);
    for (const e of dom.storageValues || []) scanForSecrets(e.value, "[" + label + "] " + e.kind + "[" + e.key + "]");
    for (const ref of dom.inlineSourceMaps || []) {
      if (/^data:/i.test(ref)) continue;
      try { mapRefs.push({ requestId: null, ref: new URL(ref, (dom.location && dom.location.href) || targetUrl).href, via: "inline script", from: redactUrl((dom.location && dom.location.href) || targetUrl) }); } catch (e) {}
    }
    emit("rs.dom", { result: redactDomResult(dom) });
  }
  step("domscan", domStatus);
  dom = null;

  // ---- drain ----------------------------------------------------------------
  const drained = await withTimeout(Promise.allSettled(pending.slice()).then(() => Promise.allSettled(pending.slice())).then(() => "ok"), caps.bodyDrainMs, "timeout");
  const bstats = net.finalize().data.bodyStats;
  step("bodies", drained === "ok" ? (bstats.failed ? "partial" : "ok") : "timeout", Object.assign({}, bstats));

  if (attached) { try { await mux.send("Network.disable", {}, { timeoutMs: 4000 }); } catch (e) {} mux.detach(); }
  try { win.destroy(); } catch (e) {}
  emit("rs.pass.end", { label, navMs: Date.now() - navStarted, navOk: !!nav.ok, navTimedOut: !!nav.timedOut, navError: nav.ok ? null : nav.error || null });
  const journalSummary = await journal.close();
  return { label, collectors: finalizeAll(collectors), journal: journalSummary, raw: { mapRefs, rawUrl } };
}

module.exports = { runPass, loadWithTimeout };
