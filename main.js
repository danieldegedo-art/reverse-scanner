"use strict";

/*
 * Reverse Scanner - main process.
 *
 * Lightweight, pure-Electron tool (no Playwright, no backend, zero runtime npm
 * deps) for authorized, evidence-based analysis of a paywall's observable
 * structure, behavior, endpoints, network activity and exposed secrets.
 *
 * SESSION STATE MECHANISM: the capture/restore approach (open a BrowserWindow
 * bound to a persistent session partition, let the user log in manually, then on
 * an explicit confirm read cookies via `session.cookies.get({})`, persist them to
 * a JSON file, and restore them later with `session.cookies.set(...)`) is reused
 * from the RedPilot desktop app. Everything else here is new.
 */

const { app, BrowserWindow, ipcMain, session, dialog, net } = require("electron");
const path = require("path");
const fs = require("fs");

const { DOMSCAN_SOURCE } = require("./lib/domscan");
const secrets = require("./lib/secrets");
const { buildReport } = require("./lib/report");
const sessionLib = require("./lib/session");
const capture = require("./lib/capture-helpers");
const { registrableDomain } = require("./lib/psl");
const { redactUrl, valueShape } = require("./lib/redact");

const APP_VERSION = "1.0.0";

// Test-mode hooks. Inert unless RS_TEST=1 on an unpackaged app (see
// test/e2e/harness.js). They isolate userData, map *.test fixture hostnames to
// the local fixture server, bypass any system proxy, and trust only the
// fixture server's own self-signed certificate.
const TEST_MODE = process.env.RS_TEST === "1" && !app.isPackaged;
if (TEST_MODE) {
  if (process.env.RS_USER_DATA) app.setPath("userData", process.env.RS_USER_DATA);
  if (process.env.RS_HOST_RULES) app.commandLine.appendSwitch("host-resolver-rules", process.env.RS_HOST_RULES);
  app.commandLine.appendSwitch("no-proxy-server");
  if (process.env.RS_TEST_CERT_SHA256) {
    const crypto = require("crypto");
    const expected = process.env.RS_TEST_CERT_SHA256;
    app.on("session-created", (ses) => {
      ses.setCertificateVerifyProc((req, cb) => {
        let fp = null;
        try { fp = crypto.createHash("sha256").update(new crypto.X509Certificate(req.certificate.data).raw).digest("hex"); } catch (e) {}
        cb(fp === expected ? 0 : -3);
      });
    });
  }
}

const STATE_DIR = path.join(app.getPath("userData"), "reverse-scanner");
const SESSION_STATE_PATH = path.join(STATE_DIR, "session_state.json");

// Partitions. "persist:" keeps the login partition on disk so the manual login
// survives (cookies the browser sets during login live here until confirmed).
const LOGIN_PARTITION = "persist:rs-login";
const SCAN_PARTITION = "rs-scan";   // in-memory, cleared each run
const GUEST_PARTITION = "rs-guest"; // in-memory, no session applied

// Bounds (kept conservative for a 2015 MacBook Air). Every cap is disclosed in
// the report's CAPTURE COVERAGE section.
const NAV_TIMEOUT_MS = 30000;
const SETTLE_MAX_MS = 12000;      // same for every pass (fair comparison)
const SETTLE_IDLE_MS = 1500;
const MIN_DWELL_MS = 2000;        // minimum observation after load, every pass
const LONG_LIVED_MS = 5000;       // pending this long = long-lived (SSE/long-poll); ignored for idle
const DOMSCAN_TIMEOUT_MS = 12000;
const BODY_DRAIN_MS = 10000;
const MAX_BODY_BYTES = 3 * 1024 * 1024;
const MAX_TOTAL_BODY_BYTES = 40 * 1024 * 1024;
const MAX_BODIES = 400;
const MAX_SOURCEMAPS = 5;
const MAX_SOURCEMAP_BYTES = 15 * 1024 * 1024;
const LOGIN_STORAGE_TIMEOUT_MS = 5000;
const TEXT_MIME = /(javascript|json|html|xml|css|text\/|ecmascript|graphql|x-component)/i;
// Response header VALUES kept (names of all others are kept; values redacted).
const HEADER_VALUE_ALLOWLIST = new Set(["content-type", "sourcemap", "x-sourcemap"]);

const CAPS = {
  navTimeoutMs: NAV_TIMEOUT_MS, settleMaxMs: SETTLE_MAX_MS, settleIdleMs: SETTLE_IDLE_MS,
  minDwellMs: MIN_DWELL_MS, longLivedMs: LONG_LIVED_MS, maxBodyBytes: MAX_BODY_BYTES,
  maxTotalBodyBytesPerPass: MAX_TOTAL_BODY_BYTES, maxBodiesPerPass: MAX_BODIES,
  maxSourceMaps: MAX_SOURCEMAPS, maxSourceMapBytes: MAX_SOURCEMAP_BYTES,
};

let mainWindow = null;
let loginWindow = null;
let lastReport = null;
let lastReportName = null;
let scanning = false;

// --------------------------------------------------------------------------
// Window
// --------------------------------------------------------------------------

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 760,
    height: 680,
    minWidth: 560,
    minHeight: 520,
    backgroundColor: "#f4f4f4",
    title: "Reverse Scanner",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  mainWindow.loadFile("index.html");
}

function send(channel, data) {
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send(channel, data);
}
// Progress is routed through a swappable emitter so the scan pipeline is
// decoupled from the UI (the IPC path and the headless smoke test share it).
let emitFn = null;
function progress(text, kind) { if (emitFn) { try { emitFn({ text, kind: kind || "info" }); } catch (e) {} } }

function withTimeout(p, ms, fallback) {
  let t;
  return Promise.race([
    Promise.resolve(p).finally(() => clearTimeout(t)),
    new Promise((r) => { t = setTimeout(() => r(fallback), ms); }),
  ]);
}

// --------------------------------------------------------------------------
// Session state  (capture/restore mechanism reused from RedPilot)
// --------------------------------------------------------------------------

function ensureStateDir() { if (!fs.existsSync(STATE_DIR)) fs.mkdirSync(STATE_DIR, { recursive: true }); }
function hasSession() { return fs.existsSync(SESSION_STATE_PATH); }

function loadSessionState() {
  if (!hasSession()) return null;
  try { return JSON.parse(fs.readFileSync(SESSION_STATE_PATH, "utf-8")); }
  catch (e) { return null; }
}

function sessionSummary() {
  const s = loadSessionState();
  if (!s) return { present: false };
  return {
    present: true,
    cookieCount: (s.cookies || []).length,
    cookieNames: (s.cookies || []).map((c) => c.name).slice(0, 60),
    origins: (s.origins || []).map((o) => o.origin),
    savedAt: s.savedAt || null,
  };
}

const STORAGE_SNAPSHOT_JS =
  "(() => { const r = { localStorage:{}, sessionStorage:{} };" +
  " try { for (let i=0;i<localStorage.length;i++){ const k=localStorage.key(i); r.localStorage[k]=localStorage.getItem(k);} } catch(e){}" +
  " try { for (let i=0;i<sessionStorage.length;i++){ const k=sessionStorage.key(i); r.sessionStorage[k]=sessionStorage.getItem(k);} } catch(e){}" +
  " return r; })()";

// Open a real Electron browser window for MANUAL login. No script is injected
// into the page and no credentials are automated. Session State is saved only
// after the user explicitly confirms (presses Enter / clicks Save in the app).
async function openLoginBrowser(url) {
  if (loginWindow && !loginWindow.isDestroyed()) { loginWindow.focus(); return { success: false, error: "Login window already open" }; }
  const loginSession = session.fromPartition(LOGIN_PARTITION);
  loginWindow = new BrowserWindow({
    width: 1180,
    height: 820,
    title: "Reverse Scanner - Manual Login (log in, then return to the app and press Enter)",
    webPreferences: { partition: LOGIN_PARTITION, contextIsolation: true, nodeIntegration: false },
  });
  const win = loginWindow;

  // Every origin the login flow visits (SSO, identity providers, iframes).
  const visitedOrigins = new Set();
  const noteOrigin = (u) => { try { const o = new URL(u).origin; if (o && o !== "null") visitedOrigins.add(o); } catch (e) {} };
  win.webContents.on("did-navigate", (_e, u) => noteOrigin(u));
  win.webContents.on("did-frame-navigate", (_e, u) => noteOrigin(u));

  // The confirm listener is registered BEFORE the page loads, so pressing
  // Enter during a slow load is never lost.
  const result = new Promise((resolve) => {
    let resolved = false;

    const finish = async () => {
      if (resolved) return;
      resolved = true;
      ipcMain.removeListener("confirm-login", finish);
      try {
        // 1) Cookies, with every attribute needed for a faithful restore.
        const cookies = await loginSession.cookies.get({});
        const mapped = cookies.map(sessionLib.captureCookie);
        // 2) Storage for every frame/origin currently loaded (bounded per frame).
        const byOrigin = new Map();
        let frames = [];
        try { frames = win.webContents.mainFrame.framesInSubtree; } catch (e) { frames = []; }
        for (const fr of frames) {
          let origin = null;
          try { origin = fr.origin || new URL(fr.url).origin; } catch (e) {}
          if (!origin || origin === "null" || byOrigin.has(origin)) continue;
          const snap = await withTimeout(fr.executeJavaScript(STORAGE_SNAPSHOT_JS, false).catch(() => null), LOGIN_STORAGE_TIMEOUT_MS, null);
          if (snap) byOrigin.set(origin, { origin, localStorage: snap.localStorage || {}, sessionStorage: snap.sessionStorage || {} });
        }
        const origins = Array.from(byOrigin.values());
        const uncapturedOrigins = Array.from(visitedOrigins).filter((o) => !byOrigin.has(o));

        const state = { version: 2, savedAt: new Date().toISOString(), cookies: mapped, origins, uncapturedOrigins };
        ensureStateDir();
        fs.writeFileSync(SESSION_STATE_PATH, JSON.stringify(state, null, 2));
        try { fs.chmodSync(SESSION_STATE_PATH, 0o600); } catch (e) {}

        if (win && !win.isDestroyed()) win.close();
        loginWindow = null;
        resolve({ success: true, cookieCount: mapped.length, origins: origins.map((o) => o.origin), uncapturedOrigins });
      } catch (err) {
        resolve({ success: false, error: err.message });
      }
    };

    ipcMain.on("confirm-login", finish);

    win.on("closed", () => {
      ipcMain.removeListener("confirm-login", finish);
      loginWindow = null;
      if (!resolved) { resolved = true; resolve({ success: false, error: "Login window closed before the session was saved" }); }
    });
  });

  try { await win.loadURL(url); }
  catch (e) { /* page may still be usable (e.g. redirect); surface but continue */ progress("Login page load warning: " + e.message, "warn"); }
  return result;
}

// --------------------------------------------------------------------------
// Scan helpers
// --------------------------------------------------------------------------

function parseUrlSafe(u) { try { return new URL(u); } catch (e) { return null; } }
function hostOf(u) { const p = parseUrlSafe(u); return p ? p.hostname : ""; }

function loadWithTimeout(win, url, ms) {
  return new Promise((resolve) => {
    let done = false;
    let timer = null;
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

// Timeout-guarded CDP command. Returns {__timeout} or {__error} instead of
// hanging, so a stalled DevTools command can never freeze the whole scan.
function cdpSend(dbg, method, params, timeoutMs) {
  return Promise.race([
    Promise.resolve().then(() => dbg.sendCommand(method, params || {})).catch((e) => ({ __error: e.message })),
    new Promise((r) => setTimeout(() => r({ __timeout: true }), timeoutMs || 8000)),
  ]);
}
function cdpStatus(res) {
  if (!res) return "failed: no result";
  if (res.__timeout) return "timeout";
  if (res.__error) return "failed: " + res.__error;
  return "ok";
}

// Run one capture pass. Returns structured, evidence-only data plus a
// per-step coverage record (every failure is reported, never swallowed).
async function capturePass(targetUrl, opts) {
  const { useSession, partition, state, label } = opts;
  const trace = (m) => { if (process.env.RS_DEBUG) progress("[trace " + (label || "") + "] " + m, "muted"); };
  const target = parseUrlSafe(targetUrl);
  const ses = session.fromPartition(partition);
  const coverage = { pass: label, steps: {} };
  const step = (name, status, detail) => { coverage.steps[name] = Object.assign({ status }, detail || {}); };

  trace("clear storage + HTTP cache");
  const cleared = await withTimeout(Promise.all([ses.clearStorageData(), ses.clearCache()]).then(() => "ok", (e) => "failed: " + e.message), 5000, "timeout");
  step("clearPartition", cleared);

  let sessionRestore = null;
  if (useSession && state) {
    sessionRestore = await sessionLib.restoreCookies(ses, state.cookies || []);
    step("cookieRestore", sessionRestore.failed.length ? "partial" : "ok", { applied: sessionRestore.applied, total: sessionRestore.total, failed: sessionRestore.failed.length, skipped: sessionRestore.skipped.length });
  }

  const requests = new Map();
  const order = [];
  const redirectChain = [];
  const bodies = [];           // { source, text, mimeType, status, pass }
  const inflight = new Map();  // requestId -> { started, responded, lastData } (each id counted once)
  const popupsBlocked = [];
  const bodyStats = { captured: 0, failed: 0, truncated: 0, skippedCap: 0, skippedType: 0, skippedNoBody: 0, unfinished: 0, capturedLate: 0 };
  let totalBodyBytes = 0;
  let lastActivity = Date.now();
  const bodyPromises = [];
  let mainStatus = null, mainStatusText = null, mainFinalUrl = targetUrl, sawMainDoc = false;
  let mainFrameId = null;
  let loadEventAt = 0;           // Page.loadEventFired (main frame)
  const extraInfo = new Map();   // requestId -> { statusCode, headers } from responseReceivedExtraInfo

  const win = new BrowserWindow({
    show: false,
    width: 1280,
    height: 900,
    webPreferences: { partition, contextIsolation: true, nodeIntegration: false, backgroundThrottling: false },
  });
  // Popups are denied (and recorded as evidence) - never opened invisibly.
  win.webContents.setWindowOpenHandler((d) => { popupsBlocked.push({ url: d.url, disposition: d.disposition }); return { action: "deny" }; });

  // IMPORTANT: load about:blank FIRST so a renderer exists. Enabling CDP
  // domains on a brand-new webContents that has never navigated can hang in
  // some environments; once a renderer is present, CDP commands resolve.
  trace("load about:blank");
  try { await loadWithTimeout(win, "about:blank", 8000); } catch (e) {}

  const dbg = win.webContents.debugger;
  let attached = false;
  try { dbg.attach("1.3"); attached = true; step("debugger", "ok"); }
  catch (e) { step("debugger", "failed: " + e.message); progress("Debugger attach failed: " + e.message, "warn"); }

  const isMainDocument = (params) => params.type === "Document" && (mainFrameId ? params.frameId === mainFrameId : !sawMainDoc);

  // Body capture for one request. Called on loadingFinished and again by the
  // end-of-pass sweep for responses whose loadingFinished never arrived
  // (Chromium omits it for the main document and parser-blocking scripts on
  // pages with iframes). Page.getResourceContent is the fallback for frame
  // resources (document/script/stylesheet).
  function queueBody(rec, via) {
    if (rec.bodyQueued) return;
    // loadingFinished can arrive before any status is known (responseReceived
    // missing); the end-of-pass sweep decides once ExtraInfo is merged.
    if (!rec.status && via === "loadingFinished") { rec.deferred = true; return; }
    if (!rec.status || rec.status === 204 || rec.status === 304 || (rec.status >= 300 && rec.status < 400)) { bodyStats.skippedNoBody++; rec.bodyStatus = "no body"; return; }
    if (!TEXT_MIME.test(rec.mimeType || "")) { bodyStats.skippedType++; rec.bodyStatus = "not text (" + (rec.mimeType || "?") + ")"; return; }
    if (totalBodyBytes >= MAX_TOTAL_BODY_BYTES || bodies.length + bodyPromises.length >= MAX_BODIES) { bodyStats.skippedCap++; rec.bodyStatus = "skipped (pass cap)"; return; }
    rec.bodyQueued = true;
    const p = (async () => {
      let res = await cdpSend(dbg, "Network.getResponseBody", { requestId: rec.requestId }, 8000);
      let source = "Network.getResponseBody";
      if ((!res || res.__timeout || res.__error || res.body == null) && rec.frameId && /^(document|script|stylesheet)$/.test(rec.resourceType)) {
        const alt = await cdpSend(dbg, "Page.getResourceContent", { frameId: rec.frameId, url: rec.url }, 8000);
        if (alt && !alt.__timeout && !alt.__error && alt.content != null) { res = { body: alt.content, base64Encoded: !!alt.base64Encoded }; source = "Page.getResourceContent"; }
      }
      if (!res || res.__timeout || res.__error || res.body == null) {
        bodyStats.failed++; rec.bodyStatus = "fetch " + (res && res.__timeout ? "timeout" : "failed" + (res && res.__error ? ": " + res.__error : ""));
        return;
      }
      let text = res.body;
      if (res.base64Encoded) { try { text = Buffer.from(res.body, "base64").toString("utf-8"); } catch (e) { bodyStats.failed++; rec.bodyStatus = "decode failed"; return; } }
      if (totalBodyBytes + Math.min(text.length, MAX_BODY_BYTES) > MAX_TOTAL_BODY_BYTES) { bodyStats.skippedCap++; rec.bodyStatus = "skipped (pass cap)"; return; }
      if (text.length > MAX_BODY_BYTES) { bodyStats.truncated++; rec.bodyTruncated = true; text = text.slice(0, MAX_BODY_BYTES); }
      totalBodyBytes += text.length;
      rec.bodyCaptured = true;
      rec.bodyStatus = (rec.bodyTruncated ? "captured (truncated)" : "captured") + (via === "sweep" ? " (late, via " + source + ")" : "");
      bodyStats.captured++;
      if (via === "sweep") bodyStats.capturedLate = (bodyStats.capturedLate || 0) + 1;
      if (/json/i.test(rec.mimeType || "")) rec.respSampleKeys = capture.topLevelKeys(text);
      bodies.push({ source: rec.url, mimeType: rec.mimeType, status: rec.status, text, headers: rec.respHeaders, pass: label });
    })().catch(() => { bodyStats.failed++; });
    bodyPromises.push(p);
  }

  if (attached) {
    const cdpTrace = TEST_MODE && process.env.RS_CDP_TRACE ? fs.createWriteStream(process.env.RS_CDP_TRACE + "." + label + ".ndjson") : null;
    dbg.on("message", (_event, method, params) => {
      if (cdpTrace && /^Network\./.test(method)) { try { cdpTrace.write(JSON.stringify({ t: Date.now(), m: method, id: params.requestId, url: params.request && params.request.url, type: params.type, st: params.response && params.response.status, err: params.errorText }) + "\n"); } catch (e) {} }
      try {
        if (method === "Network.requestWillBeSent") {
          const r = params.request || {};
          lastActivity = Date.now();
          const existing = requests.get(params.requestId);
          if (params.redirectResponse) {
            const hop = { url: params.redirectResponse.url, status: params.redirectResponse.status };
            if (existing) existing.redirects.push(hop);
            if (existing && existing.isDocument) redirectChain.push(hop);
          }
          if (existing) {
            // Redirect continuation: same requestId, new URL. Never re-counted.
            Object.assign(existing, { url: r.url, method: r.method || existing.method });
            return;
          }
          const ct = r.headers && (r.headers["Content-Type"] || r.headers["content-type"]);
          const post = (r.hasPostData || r.postData) ? capture.extractPostKeys(r.postData, ct) : { keys: [], bodyType: null };
          const type = (params.type || "Other").toLowerCase();
          const isDoc = isMainDocument(params);
          if (isDoc) sawMainDoc = true;
          const rec = {
            requestId: params.requestId,
            url: r.url,
            method: r.method || "GET",
            resourceType: type,
            frameId: params.frameId || null,
            initiator: params.initiator ? { type: params.initiator.type, url: (params.initiator.stack && params.initiator.stack.callFrames && params.initiator.stack.callFrames[0] && params.initiator.stack.callFrames[0].url) || params.initiator.url || null } : null,
            reqHeaderNames: r.headers ? Object.keys(r.headers) : [],
            postKeys: post.keys, postBodyType: post.bodyType,
            postDataMissing: !!(r.hasPostData && r.postData == null),
            status: null, statusText: null, mimeType: null, respHeaderNames: [], respHeaders: {}, respSampleKeys: [],
            bodyCaptured: false, bodyStatus: null, sizeBytes: null, redirects: [], failed: null,
            fromCache: false, fromServiceWorker: false,
            isDocument: isDoc,
          };
          requests.set(params.requestId, rec); order.push(params.requestId);
          if (type !== "eventsource" && type !== "websocket") inflight.set(params.requestId, { started: Date.now(), responded: false, lastData: 0 });
        } else if (method === "Network.responseReceived") {
          const rec = requests.get(params.requestId); if (!rec) return;
          const resp = params.response || {};
          rec.status = resp.status; rec.statusText = resp.statusText; rec.mimeType = resp.mimeType;
          rec.respHeaderNames = resp.headers ? Object.keys(resp.headers) : [];
          for (const k of rec.respHeaderNames) if (HEADER_VALUE_ALLOWLIST.has(k.toLowerCase())) rec.respHeaders[k.toLowerCase()] = String(resp.headers[k]).slice(0, 500);
          rec.fromCache = !!(resp.fromDiskCache || resp.fromPrefetchCache);
          rec.fromServiceWorker = !!resp.fromServiceWorker;
          if (rec.isDocument) { mainStatus = resp.status; mainStatusText = resp.statusText; mainFinalUrl = resp.url; }
          const inf = inflight.get(params.requestId); if (inf) { inf.responded = true; inf.lastData = Date.now(); }
          lastActivity = Date.now();
        } else if (method === "Network.responseReceivedExtraInfo") {
          // Raw response status/headers. Chromium sometimes never emits
          // responseReceived (seen for parser-blocking scripts on pages with
          // iframes); this is then the only source of status and headers.
          extraInfo.set(params.requestId, { statusCode: params.statusCode, headers: params.headers || {} });
        } else if (method === "Page.loadEventFired") {
          loadEventAt = Date.now();
        } else if (method === "Network.dataReceived") {
          const inf = inflight.get(params.requestId); if (inf) { inf.lastData = Date.now(); lastActivity = Date.now(); }
        } else if (method === "Network.loadingFinished") {
          const rec = requests.get(params.requestId); if (rec) rec.sizeBytes = params.encodedDataLength;
          inflight.delete(params.requestId); lastActivity = Date.now();
          if (!rec) return;
          rec.finished = true;
          queueBody(rec, "loadingFinished");
        } else if (method === "Network.loadingFailed") {
          inflight.delete(params.requestId); lastActivity = Date.now();
          const rec = requests.get(params.requestId);
          if (rec) rec.failed = { errorText: params.errorText || null, canceled: !!params.canceled, blockedReason: params.blockedReason || null, corsError: (params.corsErrorStatus && params.corsErrorStatus.corsError) || null };
        }
      } catch (e) { /* never let a CDP event crash the scan */ }
    });

    trace("enabling CDP domains");
    step("network", cdpStatus(await cdpSend(dbg, "Network.enable", { maxPostDataSize: 65536 }, 8000)));
    step("page", cdpStatus(await cdpSend(dbg, "Page.enable", {}, 8000)));
    const tree = await cdpSend(dbg, "Page.getFrameTree", {}, 5000);
    if (tree && tree.frameTree && tree.frameTree.frame) mainFrameId = tree.frameTree.frame.id;

    // Seed storage for the target origin BEFORE the page's own scripts run.
    if (useSession && state && target) {
      const originEntry = (state.origins || []).find((o) => o.origin === target.origin);
      if (originEntry && (Object.keys(originEntry.localStorage || {}).length || Object.keys(originEntry.sessionStorage || {}).length)) {
        const seed = "(() => { try { if (location.origin !== " + JSON.stringify(target.origin) + ") return;" +
          " if (sessionStorage.getItem('__rs_seeded')) return; sessionStorage.setItem('__rs_seeded','1');" +
          " const ls = " + JSON.stringify(originEntry.localStorage || {}) + "; for (const k in ls) try { localStorage.setItem(k, ls[k]); } catch(e){}" +
          " const ss = " + JSON.stringify(originEntry.sessionStorage || {}) + "; for (const k in ss) try { sessionStorage.setItem(k, ss[k]); } catch(e){} } catch(e){} })();";
        const r = await cdpSend(dbg, "Page.addScriptToEvaluateOnNewDocument", { source: seed }, 8000);
        step("storageSeed", cdpStatus(r), { origin: target.origin, keys: Object.keys(originEntry.localStorage || {}).length + Object.keys(originEntry.sessionStorage || {}).length });
        if (cdpStatus(r) === "ok") progress("Restored saved localStorage/sessionStorage for " + target.origin, "muted");
      } else {
        step("storageSeed", "not applicable", { reason: "no saved storage for " + (target && target.origin) });
      }
    }
  }

  // Navigate.
  trace("navigate target");
  const navStarted = Date.now();
  const nav = await loadWithTimeout(win, targetUrl, NAV_TIMEOUT_MS);
  step("navigation", nav.timedOut ? "timeout" : nav.ok ? "ok" : "failed: " + nav.error);

  // Settle: equal for every pass. Network idle (ignoring long-lived requests
  // such as SSE/long-poll), plus a minimum dwell after load, bounded overall.
  const settleStart = Date.now();
  let settleStatus = "max-wait";
  let longLived = 0;
  while (Date.now() - settleStart < SETTLE_MAX_MS) {
    await new Promise((r) => setTimeout(r, 250));
    const now = Date.now();
    let active = 0; longLived = 0;
    for (const [id, e] of inflight) {
      // After the load event, frame subresources that started before it are
      // complete from the page's point of view (load waits for them), even
      // when Chromium never reports their loadingFinished.
      const rec = requests.get(id);
      if (loadEventAt && e.started <= loadEventAt && rec && /^(document|script|stylesheet|image|font|media)$/.test(rec.resourceType)) continue;
      if (e.responded) { if (now - e.lastData < SETTLE_IDLE_MS) active++; }
      else if (now - e.started >= LONG_LIVED_MS) longLived++;
      else active++;
    }
    if (active === 0 && now - lastActivity >= SETTLE_IDLE_MS && now - settleStart >= MIN_DWELL_MS) { settleStatus = "idle"; break; }
  }
  step("settle", settleStatus === "idle" ? "ok" : "timeout", { waitedMs: Date.now() - settleStart, pendingAtEnd: inflight.size, longLived });

  // Merge raw response info for requests whose responseReceived never came.
  let statusFromExtraInfo = 0;
  for (const rec of requests.values()) {
    const ex = extraInfo.get(rec.requestId);
    if (!ex) continue;
    if (rec.status == null && ex.statusCode) {
      rec.status = ex.statusCode; rec.statusSource = "responseReceivedExtraInfo"; statusFromExtraInfo++;
      rec.respHeaderNames = Object.keys(ex.headers);
      const ct = capture.headerValue(ex.headers, "content-type");
      rec.mimeType = ct ? String(ct).split(";")[0].trim() : null;
    }
    for (const k of Object.keys(ex.headers)) if (HEADER_VALUE_ALLOWLIST.has(k.toLowerCase()) && rec.respHeaders[k.toLowerCase()] == null) rec.respHeaders[k.toLowerCase()] = String(ex.headers[k]).slice(0, 500);
  }
  bodyStats.statusFromExtraInfo = statusFromExtraInfo;

  // Body sweep: responses that never reported loadingFinished.
  let unfinished = 0;
  for (const rec of requests.values()) {
    if (rec.bodyQueued || rec.failed || rec.resourceType === "eventsource" || rec.resourceType === "websocket") continue;
    if (rec.deferred) { queueBody(rec, "sweep"); continue; }
    if (rec.status != null && !rec.finished) { unfinished++; queueBody(rec, "sweep"); }
  }
  bodyStats.unfinished = unfinished;

  // In-page structural analysis (bounded so a wedged renderer can't hang us).
  // userGesture=false: the scan must not grant the page user activation.
  let dom = null;
  try {
    dom = await withTimeout(win.webContents.executeJavaScript(DOMSCAN_SOURCE, false), DOMSCAN_TIMEOUT_MS, { ok: false, errors: ["domscan timeout"], timedOut: true });
  } catch (e) { dom = { ok: false, errors: ["domscan failed: " + e.message] }; }
  step("domscan", dom && dom.ok ? "ok" : (dom && dom.timedOut ? "timeout" : "failed: " + ((dom && dom.errors && dom.errors[0]) || "unknown")));
  if (dom && dom.location && dom.location.href) mainFinalUrl = dom.location.href;

  // Drain response-body fetches before detaching (bounded).
  const drained = await withTimeout(Promise.allSettled(bodyPromises).then(() => "ok"), BODY_DRAIN_MS, "timeout");
  step("bodies", drained === "ok" ? (bodyStats.failed ? "partial" : "ok") : "timeout", Object.assign({}, bodyStats));

  if (attached) { try { await cdpSend(dbg, "Network.disable", {}, 4000); } catch (e) {} try { dbg.detach(); } catch (e) {} }
  try { win.destroy(); } catch (e) {}

  const reqArray = order.map((id) => requests.get(id)).filter(Boolean);
  const reachable = !!(nav.ok && !nav.timedOut && mainStatus != null);
  return {
    ok: reachable,
    reachable,
    label,
    requestedUrl: targetUrl,
    finalUrl: mainFinalUrl,
    status: mainStatus,
    statusText: mainStatusText,
    loadError: nav.ok ? null : nav.error,
    navTimedOut: !!nav.timedOut,
    navMs: Date.now() - navStarted,
    redirectChain,
    dom,
    requests: reqArray,
    bodies,
    bodyStats,
    popupsBlocked,
    sessionRestore,
    coverage,
  };
}

// Discover source-map references: response headers (SourceMap / X-SourceMap,
// which beat comments), the LAST sourceMappingURL comment in JS and CSS
// bodies, and inline-script references. First-party only (registrable domain).
function discoverSourceMaps(bodies, dom, pageUrl, targetHost) {
  const refs = [];
  const seen = new Set();
  const add = (ref, base, via) => {
    let abs;
    try { abs = ref.startsWith("data:") ? ref : new URL(ref, base).href; } catch (e) { return; }
    const key = abs.startsWith("data:") ? via + ":" + base : abs;
    if (seen.has(key)) return; seen.add(key);
    refs.push({ url: abs, from: base, via });
  };
  for (const b of bodies) {
    const isJs = /javascript|ecmascript/i.test(b.mimeType || "") || /\.m?js(\?|$)/i.test(b.source);
    const isCss = /css/i.test(b.mimeType || "") || /\.css(\?|$)/i.test(b.source);
    if (!isJs && !isCss) continue;
    const hdr = b.headers && (b.headers["sourcemap"] || b.headers["x-sourcemap"]);
    if (hdr) { add(hdr, b.source, "header"); continue; }
    const ref = capture.findSourceMapRef(b.text, isCss ? "css" : "js");
    if (ref) add(ref, b.source, isCss ? "css comment" : "js comment");
  }
  for (const s of (dom && dom.inlineScripts) || []) {
    const ref = capture.findSourceMapRef(s.content, "js");
    if (ref) add(ref, pageUrl, "inline script #" + s.index);
  }
  const firstParty = [], skipped = [];
  for (const r of refs) {
    if (r.url.startsWith("data:")) { firstParty.push(r); continue; }
    const h = parseUrlSafe(r.url);
    if (!h || !/^https?:$/.test(h.protocol)) continue;
    if (registrableDomain(h.hostname) !== registrableDomain(targetHost)) { skipped.push(Object.assign({ reason: "third-party (not fetched)" }, r)); continue; }
    firstParty.push(r);
  }
  return { firstParty, skipped };
}

// Fetch & analyze source maps (bounded, first-party only). Every failure is
// recorded on its entry and shown in the report.
async function fetchSourceMaps(discovered, ses) {
  const results = [];
  const todo = discovered.firstParty.slice(0, MAX_SOURCEMAPS);
  const overCap = Math.max(0, discovered.firstParty.length - MAX_SOURCEMAPS);
  for (const ref of todo) {
    const inline = ref.url.startsWith("data:");
    const entry = { url: inline ? "(inline data: URI in " + ref.from + ")" : ref.url, via: ref.via, inline, fetched: false, status: null, bytes: 0, sourceCount: null, sampleSources: [], secretsFound: 0, sources: [], error: null };
    try {
      let text;
      if (inline) {
        const d = capture.decodeDataUri(ref.url, MAX_SOURCEMAP_BYTES);
        if (!d.ok) throw new Error(d.error);
        text = d.text; entry.fetched = true; entry.bytes = d.bytes;
      } else {
        const res = await fetchText(ref.url, ses, 15000, MAX_SOURCEMAP_BYTES);
        entry.fetched = true; entry.status = res.status; entry.bytes = res.bytes;
        if (res.truncated) throw new Error("map exceeds " + MAX_SOURCEMAP_BYTES + " bytes (not parsed)");
        if (res.status >= 400) throw new Error("HTTP " + res.status);
        text = res.body;
      }
      const map = JSON.parse(text);
      const sections = Array.isArray(map.sections) ? map.sections.map((s) => s.map).filter(Boolean) : [map];
      let sourcesAll = [], contentsAll = [];
      for (const m of sections) { sourcesAll = sourcesAll.concat(m.sources || []); contentsAll = contentsAll.concat(m.sourcesContent || []); }
      entry.sourceCount = sourcesAll.length;
      entry.sampleSources = sourcesAll.slice(0, 8).map((s) => String(s).split("/").slice(-1)[0]);
      contentsAll.forEach((src, i) => {
        if (!src) return;
        const label = "sourcemap:" + (inline ? "inline" : entry.url.split("/").slice(-1)[0]) + " -> " + (sourcesAll[i] || ("source#" + i));
        const hits = secrets.scanText(src, redactUrl(label));
        entry.secretsFound += hits.length;
        entry.sources.push(...hits);
      });
    } catch (e) { entry.error = e.message; }
    results.push(entry);
  }
  return { results, overCap, skippedThirdParty: discovered.skipped.map((s) => ({ url: s.url, reason: s.reason })) };
}

function fetchText(url, ses, timeoutMs, maxBytes) {
  const cap = maxBytes || MAX_BODY_BYTES;
  return new Promise((resolve, reject) => {
    let request;
    try { request = net.request({ url, session: ses, useSessionCookies: true }); }
    catch (e) { return reject(e); }
    const to = setTimeout(() => { try { request.abort(); } catch (e) {} reject(new Error("timeout")); }, timeoutMs || 10000);
    request.on("response", (response) => {
      const chunks = []; let size = 0; let truncated = false;
      response.on("data", (chunk) => { size += chunk.length; if (size <= cap) chunks.push(chunk); else truncated = true; });
      // Decode once at the end: per-chunk decoding corrupts multibyte characters.
      response.on("end", () => { clearTimeout(to); resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString("utf-8"), bytes: size, truncated }); });
      response.on("error", (e) => { clearTimeout(to); reject(e); });
    });
    request.on("error", (e) => { clearTimeout(to); reject(e); });
    request.end();
  });
}

// What can honestly be said about the authentication mechanism from the
// evidence available in this pass. (The Cookie request header is not visible
// to Network.requestWillBeSent; it is captured from ExtraInfo events later.)
function inferAuthContext(authPass, sessionApplied) {
  const observed = [];
  const inferred = [];
  const reqs = authPass.requests || [];
  if (sessionApplied) observed.push("saved session cookies applied (" + authPass.sessionRestore.applied + ")");
  if (reqs.some((r) => (r.reqHeaderNames || []).some((h) => /^authorization$/i.test(h)))) observed.push("Authorization header sent by the page");
  if (reqs.some((r) => (r.reqHeaderNames || []).some((h) => /csrf|xsrf/i.test(h)))) observed.push("CSRF/XSRF request header");
  const lsKeys = (authPass.dom && authPass.dom.storage && authPass.dom.storage.localStorageKeys) || [];
  const tokenKeys = lsKeys.filter((k) => /token|auth|jwt|session|access/i.test(k));
  if (tokenKeys.length) inferred.push("token-like localStorage keys: " + tokenKeys.slice(0, 6).join(", "));
  return { observed, inferred, mechanisms: observed.concat(inferred) };
}

// Secret-scan every captured source of one pass. Sources are labelled with the
// pass. HTML bodies are scanned whole (inline scripts included); duplicates
// with the DOM-captured inline scripts collapse in secrets.dedupe().
function scanPassSecrets(pass) {
  const out = [];
  const tag = (arr) => arr.map((f) => Object.assign(f, { pass: pass.label }));
  for (const b of pass.bodies) {
    out.push(...tag(secrets.scanText(b.text, "[" + pass.label + "] " + redactUrl(b.source))));
  }
  for (const s of (pass.dom && pass.dom.inlineScripts) || []) {
    out.push(...tag(secrets.scanText(s.content, "[" + pass.label + "] inline <script> #" + s.index)));
  }
  for (const e of (pass.dom && pass.dom.storageValues) || []) {
    out.push(...tag(secrets.scanText(e.value, "[" + pass.label + "] " + e.kind + "[" + e.key + "]")));
  }
  for (const r of pass.requests) {
    if (/[?&#].*(key|token|secret|password|sig|signature|access|code)=/i.test(r.url)) {
      out.push(...tag(secrets.scanText(r.url, "[" + pass.label + "] request URL: " + redactUrl(r.url))));
    }
  }
  return out;
}

// After scanning, raw storage values and inline-script text are dropped from
// the evidence: only name, length and shape remain.
function reduceSensitiveDom(dom) {
  if (!dom) return;
  if (Array.isArray(dom.storageValues)) {
    dom.storageShapes = dom.storageValues.map((e) => ({ kind: e.kind, key: e.key, length: String(e.value).length, shape: valueShape(e.value) }));
    delete dom.storageValues;
  }
  if (Array.isArray(dom.inlineScripts)) {
    dom.inlineScripts = dom.inlineScripts.map((s) => ({ index: s.index, length: s.length }));
  }
}

// --------------------------------------------------------------------------
// Orchestration
// --------------------------------------------------------------------------

// Pure-ish scan pipeline: emits progress via `emit`, returns the result object.
// Does NOT touch the UI directly, so it can run under the headless smoke test.
async function performScan(targetUrl, emit) {
  emitFn = emit || (() => {});
  const startedAt = new Date();
  const diagnostics = [];
  const state = loadSessionState();
  const target = parseUrlSafe(targetUrl);
  if (!target) { progress("Invalid target URL.", "error"); return { ok: false, error: "invalid-url" }; }

  try {
    progress("Target: " + redactUrl(targetUrl), "muted");
    progress(state ? ("Saved Session State found (" + (state.cookies || []).length + " cookies)") : "No saved Session State - scanning as a guest only.", state ? "info" : "warn");

    // 1) Primary pass: with the saved session if there is one.
    progress(state ? "Session pass: restoring saved session, capturing network + DOM..." : "Primary pass (guest, no session): capturing network + DOM...", "info");
    const primary = await capturePass(targetUrl, { useSession: !!state, partition: SCAN_PARTITION, state, label: state ? "session" : "guest-primary" });
    const restore = primary.sessionRestore;
    const sessionApplied = !!(state && restore && restore.applied > 0);
    if (state) {
      progress("Session cookies applied: " + restore.applied + " of " + restore.total +
        (restore.failed.length ? " (" + restore.failed.length + " failed: " + restore.failed.map((f) => f.name).slice(0, 6).join(", ") + ")" : "") +
        (restore.skipped.length ? " (" + restore.skipped.length + " skipped)" : ""), restore.failed.length || !restore.applied ? "warn" : "ok");
    }
    progress((sessionApplied ? "Session" : "Primary") + " pass: HTTP " + (primary.status || "?") + " | " + primary.requests.length + " requests | " + primary.bodies.length + " bodies captured", primary.ok ? "ok" : "warn");
    if (primary.loadError) diagnostics.push("Primary navigation error: " + primary.loadError);
    if (primary.navTimedOut) diagnostics.push("Primary navigation hit the " + NAV_TIMEOUT_MS / 1000 + "s timeout.");

    // 2) Guest comparison pass: same capture and timing, fresh partition, no session.
    let guestPass = { attempted: false };
    if (state) {
      try {
        progress("Guest comparison pass (no session, same capture and timing)...", "info");
        const g = await capturePass(targetUrl, { useSession: false, partition: GUEST_PARTITION, state: null, label: "guest" });
        guestPass = Object.assign({ attempted: true }, g);
        progress("Guest pass: HTTP " + (g.status || "?") + " | " + g.requests.length + " requests", g.ok ? "ok" : "warn");
      } catch (e) { guestPass = { attempted: true, ok: false, error: e.message }; diagnostics.push("Guest pass failed: " + e.message); }
    } else {
      guestPass = { attempted: false, skippedReason: "no saved session - the primary pass already is the guest view" };
    }

    // 3) Source maps (bounded, first-party, incl. inline data: maps and headers).
    progress("Checking for source maps...", "info");
    let sourceMaps = { results: [], overCap: 0, skippedThirdParty: [] };
    try {
      const disc = discoverSourceMaps(primary.bodies, primary.dom, primary.finalUrl || targetUrl, target.hostname);
      sourceMaps = await fetchSourceMaps(disc, session.fromPartition(SCAN_PARTITION));
    } catch (e) { diagnostics.push("Source map step failed: " + e.message); sourceMaps.error = e.message; }
    if (sourceMaps.results.length) progress("Source maps found: " + sourceMaps.results.length + " (first-party)", "warn");

    // 4) Secret / credential scanning over all observed evidence of every pass.
    progress("Scanning observed resources for exposed credentials/secrets...", "info");
    let allSecrets = scanPassSecrets(primary);
    if (guestPass.attempted && guestPass.requests) allSecrets.push(...scanPassSecrets(guestPass));
    for (const sm of sourceMaps.results) if (sm.sources && sm.sources.length) allSecrets.push(...sm.sources.map((f) => Object.assign(f, { pass: primary.label })));
    allSecrets = secrets.sortFindings(secrets.dedupe(allSecrets));
    const confirmedCount = allSecrets.filter((s) => s.confidence === "confirmed" && !s.publicByDesign).length;
    progress("Secret scan complete: " + confirmedCount + " confirmed, " + allSecrets.filter((s) => s.confidence === "suspected").length + " suspected.", confirmedCount ? "warn" : "ok");

    // Raw values never leave this function: bodies dropped, storage reduced.
    reduceSensitiveDom(primary.dom);
    if (guestPass.dom) reduceSensitiveDom(guestPass.dom);
    for (const sm of sourceMaps.results) delete sm.sources;
    const primaryBodyCount = primary.bodies.length;
    primary.bodies = []; if (guestPass.bodies) guestPass.bodies = [];

    // 5) Assemble the evidence object and build the report.
    const finishedAt = new Date();
    const authContext = inferAuthContext(primary, sessionApplied);
    const data = {
      meta: { name: "reverse-scanner", version: APP_VERSION, generatedAt: finishedAt.toISOString() },
      scan: {
        targetUrl,
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        durationMs: finishedAt - startedAt,
        usedSession: sessionApplied,
        sessionPresent: !!state,
        sessionRestore: restore,
        sessionInfo: state ? { cookieCount: (state.cookies || []).length, origins: (state.origins || []).map((o) => o.origin), uncapturedOrigins: state.uncapturedOrigins || [], savedAt: state.savedAt } : null,
        sessionCookieNames: state ? (state.cookies || []).map((c) => c.name).slice(0, 60) : [],
        authContext,
        caps: CAPS,
        notes: [
          "One page load of the target URL " + (sessionApplied ? "with the saved session" : "without a session") + " (no crawling, no endpoint guessing, no fuzzing).",
          sessionApplied || state ? "One guest load with identical capture and timing for access comparison." : "No guest comparison: without a saved session the primary load already is the guest view.",
          "Network, DOM, storage and response bodies (any status, text types) captured via Chrome DevTools Protocol.",
          "Secrets scanned from captured bodies (HTML incl. inline scripts), DOM inline scripts, storage values, request URLs and first-party source maps.",
        ],
      },
      auth: primary,
      guest: guestPass,
      network: primary.requests,
      bodies: { capturedCount: primaryBodyCount, stats: primary.bodyStats },
      sourceMaps: sourceMaps.results,
      sourceMapInfo: { overCap: sourceMaps.overCap, skippedThirdParty: sourceMaps.skippedThirdParty, error: sourceMaps.error || null },
      secrets: allSecrets,
      coverage: [primary.coverage].concat(guestPass.coverage ? [guestPass.coverage] : []),
      diagnostics,
    };

    progress("Building report...", "info");
    const report = buildReport(data);
    const stamp = finishedAt.toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const reportName = "reverse-scan_" + (target.hostname || "target").replace(/[^a-z0-9.-]/gi, "_") + "_" + stamp + ".txt";
    const hosts = new Set(primary.requests.map((r) => hostOf(r.url)).filter(Boolean));
    const summary = {
      status: primary.status,
      requests: primary.requests.length,
      hosts: hosts.size,
      confirmedSecrets: confirmedCount,
      suspectedSecrets: allSecrets.filter((s) => s.confidence === "suspected").length,
      paywallIndicators: (primary.dom && primary.dom.paywall && primary.dom.paywall.totalIndicators) || 0,
      sessionApplied,
    };
    progress("Scan complete. Report ready (" + report.length + " chars).", "ok");
    return { ok: true, report, reportName, summary, data };
  } catch (err) {
    progress("Scan failed: " + err.message, "error");
    return { ok: false, error: err.message };
  }
}

// --------------------------------------------------------------------------
// IPC
// --------------------------------------------------------------------------

ipcMain.handle("has-session", () => sessionSummary());
ipcMain.handle("open-login-browser", (_e, url) => openLoginBrowser(url));
ipcMain.handle("clear-session", async () => {
  try { if (fs.existsSync(SESSION_STATE_PATH)) fs.unlinkSync(SESSION_STATE_PATH); } catch (e) {}
  try { await session.fromPartition(LOGIN_PARTITION).clearStorageData(); } catch (e) {}
  return sessionSummary();
});
ipcMain.handle("run-scan", async (_e, url) => {
  if (scanning) return false;
  scanning = true;
  lastReport = null; lastReportName = null;
  send("scan-start", {});
  try {
    const res = await performScan(url, (p) => send("scan-progress", p));
    if (res && res.ok) {
      lastReport = res.report; lastReportName = res.reportName;
      send("scan-done", { ok: true, summary: res.summary, reportName: res.reportName });
    } else {
      send("scan-done", { ok: false, error: (res && res.error) || "unknown" });
    }
  } catch (e) {
    send("scan-done", { ok: false, error: e.message });
  } finally { scanning = false; }
  return true;
});
ipcMain.handle("save-report", async () => {
  if (!lastReport) return { success: false, error: "No report available yet" };
  const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
    title: "Save scan report",
    defaultPath: lastReportName || "reverse-scan.txt",
    filters: [{ name: "Text", extensions: ["txt"] }],
  });
  if (canceled || !filePath) return { success: false, error: "cancelled" };
  try { fs.writeFileSync(filePath, lastReport, "utf-8"); return { success: true, filePath }; }
  catch (e) { return { success: false, error: e.message }; }
});

// --------------------------------------------------------------------------
// Lifecycle
// --------------------------------------------------------------------------

// Headless smoke test: `RS_SMOKE_URL=<url> electron .` runs one scan, writes the
// report to RS_SMOKE_OUT (default ./smoke-report.txt) and exits. Used only for
// automated verification; it has no effect on normal interactive use.
// Seeding a Session State (RS_SEED_STATE) is only allowed with an isolated
// test userData directory, so it can never overwrite a real saved session.
async function runSmokeTest() {
  const url = process.env.RS_SMOKE_URL;
  const out = process.env.RS_SMOKE_OUT || path.join(process.cwd(), "smoke-report.txt");
  const watchdogMs = parseInt(process.env.RS_SMOKE_TIMEOUT_MS || "240000", 10);
  const watchdog = setTimeout(() => { console.error("[smoke] WATCHDOG: no result after " + watchdogMs + "ms"); app.exit(2); }, watchdogMs);
  let code = 1;
  console.log("[smoke] scanning " + redactUrl(url));
  try {
    if (process.env.RS_SEED_STATE) {
      if (!(TEST_MODE && process.env.RS_USER_DATA)) throw new Error("RS_SEED_STATE requires RS_TEST=1 and an isolated RS_USER_DATA directory");
      ensureStateDir();
      fs.copyFileSync(process.env.RS_SEED_STATE, SESSION_STATE_PATH);
      console.log("[smoke] seeded session state into isolated userData");
    }
    const res = await performScan(url, (p) => console.log("[smoke] " + (p.kind || "info") + ": " + p.text));
    if (res && res.ok) {
      fs.writeFileSync(out, res.report, "utf-8");
      // Test mode only: structured evidence next to the report, for assertions.
      if (TEST_MODE) fs.writeFileSync(out + ".evidence.json", JSON.stringify(res.data, null, 1), "utf-8");
      console.log("[smoke] OK -> " + out + " (" + res.report.length + " chars)  summary=" + JSON.stringify(res.summary));
      code = 0;
    } else {
      console.error("[smoke] FAILED: " + (res && res.error));
    }
  } catch (e) {
    console.error("[smoke] EXCEPTION: " + (e.stack || e.message));
  } finally {
    clearTimeout(watchdog);
    setTimeout(() => app.exit(code), 200);
  }
}

app.whenReady().then(() => {
  if (process.env.RS_SMOKE_URL) { runSmokeTest(); return; }
  createWindow();
});
app.on("activate", () => { if (!process.env.RS_SMOKE_URL && BrowserWindow.getAllWindows().length === 0) createWindow(); });
// In smoke mode there is no persistent UI window, so closing a transient scan
// window must NOT quit the app - runSmokeTest controls the lifecycle itself.
app.on("window-all-closed", () => { if (!process.env.RS_SMOKE_URL) app.quit(); });
