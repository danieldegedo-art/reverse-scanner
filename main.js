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

// Bounds (kept conservative for a 2015 MacBook Air).
const NAV_TIMEOUT_MS = 30000;
const SETTLE_MAX_MS = 12000;
const SETTLE_IDLE_MS = 1500;
const MAX_BODY_BYTES = 3 * 1024 * 1024;
const MAX_TOTAL_BODY_BYTES = 40 * 1024 * 1024;
const MAX_BODIES = 400;
const MAX_SOURCEMAPS = 5;
const TEXT_MIME = /(javascript|json|html|xml|css|text\/plain|ecmascript|graphql)/i;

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
  try { await loginWindow.loadURL(url); }
  catch (e) { /* page may still be usable (e.g. redirect); surface but continue */ progress("Login page load warning: " + e.message, "warn"); }

  return new Promise((resolve) => {
    let resolved = false;

    const finish = async () => {
      if (resolved) return;
      resolved = true;
      ipcMain.removeListener("confirm-login", finish);
      try {
        // 1) Cookies (the reused mechanism).
        const cookies = await loginSession.cookies.get({});
        const mapped = cookies.map((c) => ({
          name: c.name, value: c.value, domain: c.domain, path: c.path,
          expires: c.expirationDate || -1, httpOnly: c.httpOnly, secure: c.secure,
          sameSite: c.sameSite || "lax",
        }));
        // 2) Storage snapshot for the window's current origin (helps token auth).
        const origins = [];
        try {
          const curUrl = loginWindow.webContents.getURL();
          const origin = new URL(curUrl).origin;
          const snap = await loginWindow.webContents.executeJavaScript(
            "(() => { const r = { localStorage:{}, sessionStorage:{} };" +
            " try { for (let i=0;i<localStorage.length;i++){ const k=localStorage.key(i); r.localStorage[k]=localStorage.getItem(k);} } catch(e){}" +
            " try { for (let i=0;i<sessionStorage.length;i++){ const k=sessionStorage.key(i); r.sessionStorage[k]=sessionStorage.getItem(k);} } catch(e){}" +
            " return r; })()", true).catch(() => ({ localStorage: {}, sessionStorage: {} }));
          origins.push({ origin, localStorage: snap.localStorage || {}, sessionStorage: snap.sessionStorage || {} });
        } catch (e) { /* no storage captured */ }

        const state = { version: 1, savedAt: new Date().toISOString(), cookies: mapped, origins };
        ensureStateDir();
        fs.writeFileSync(SESSION_STATE_PATH, JSON.stringify(state, null, 2));
        try { fs.chmodSync(SESSION_STATE_PATH, 0o600); } catch (e) {}

        if (loginWindow && !loginWindow.isDestroyed()) loginWindow.close();
        loginWindow = null;
        resolve({ success: true, cookieCount: mapped.length, origins: origins.map((o) => o.origin) });
      } catch (err) {
        resolve({ success: false, error: err.message });
      }
    };

    ipcMain.on("confirm-login", finish);

    loginWindow.on("closed", () => {
      ipcMain.removeListener("confirm-login", finish);
      loginWindow = null;
      if (!resolved) { resolved = true; resolve({ success: false, error: "Login window closed before the session was saved" }); }
    });
  });
}

function applyCookies(ses, state) {
  const jobs = [];
  for (const c of state.cookies || []) {
    const domain = (c.domain || "").replace(/^\./, "");
    if (!domain || !c.name) continue;
    const cookie = {
      url: (c.secure ? "https" : "http") + "://" + domain + (c.path || "/"),
      name: c.name, value: c.value, domain: c.domain, path: c.path || "/",
      secure: !!c.secure, httpOnly: !!c.httpOnly,
    };
    if (c.expires && c.expires > 0) cookie.expirationDate = c.expires;
    jobs.push(ses.cookies.set(cookie).catch(() => {}));
  }
  return Promise.allSettled(jobs);
}

// --------------------------------------------------------------------------
// Scan helpers
// --------------------------------------------------------------------------

function parseUrlSafe(u) { try { return new URL(u); } catch (e) { return null; } }

function extractPostKeys(postData, contentType) {
  if (!postData) return [];
  try {
    if (/json/i.test(contentType || "") || /^[\s]*[{[]/.test(postData)) {
      const obj = JSON.parse(postData);
      if (obj && typeof obj === "object") return Object.keys(Array.isArray(obj) ? (obj[0] || {}) : obj).slice(0, 30);
    }
  } catch (e) {}
  if (/application\/x-www-form-urlencoded/i.test(contentType || "") || /=/.test(postData)) {
    try { return Array.from(new URLSearchParams(postData).keys()).slice(0, 30); } catch (e) {}
  }
  return [];
}

function topLevelKeys(text) {
  try { const o = JSON.parse(text); if (o && typeof o === "object") return Object.keys(Array.isArray(o) ? (o[0] || {}) : o).slice(0, 30); }
  catch (e) {}
  return [];
}

function loadWithTimeout(win, url, ms) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (res) => { if (!done) { done = true; cleanup(); resolve(res); } };
    const onFail = (_e, errorCode, errorDesc, validatedURL, isMainFrame) => {
      if (isMainFrame && errorCode !== -3 /* ABORTED */) finish({ ok: false, error: errorDesc + " (" + errorCode + ")" });
    };
    const onStop = () => finish({ ok: true });
    function cleanup() {
      try { win.webContents.removeListener("did-fail-load", onFail); } catch (e) {}
      try { win.webContents.removeListener("did-finish-load", onStop); } catch (e) {}
    }
    win.webContents.on("did-fail-load", onFail);
    win.webContents.on("did-finish-load", onStop);
    win.webContents.loadURL(url).then(() => finish({ ok: true })).catch((e) => finish({ ok: false, error: e.message }));
    setTimeout(() => finish({ ok: true, timedOut: true }), ms);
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

// Run one capture pass. Returns structured, evidence-only data.
async function capturePass(targetUrl, opts) {
  const { useSession, light, partition, state, label } = opts;
  const trace = (m) => { if (process.env.RS_DEBUG) progress("[trace " + (label || "") + "] " + m, "muted"); };
  const target = parseUrlSafe(targetUrl);
  const ses = session.fromPartition(partition);
  trace("clearStorageData");
  try { await Promise.race([ses.clearStorageData(), new Promise((r) => setTimeout(r, 5000))]); } catch (e) {}

  if (useSession && state) {
    await applyCookies(ses, state);
  }

  const requests = new Map();
  const order = [];
  const redirectChain = [];
  const bodies = [];           // { source, text }
  let totalBodyBytes = 0;
  let bodiesSkipped = 0;
  let inflight = 0;
  let lastActivity = Date.now();
  const bodyPromises = [];
  let mainStatus = null, mainStatusText = null, mainFinalUrl = targetUrl;

  const win = new BrowserWindow({
    show: false,
    width: 1280,
    height: 900,
    webPreferences: { partition, contextIsolation: true, nodeIntegration: false, backgroundThrottling: false },
  });

  // IMPORTANT: load about:blank FIRST so a renderer exists. Enabling CDP
  // domains on a brand-new webContents that has never navigated can hang in
  // some environments; once a renderer is present, CDP commands resolve.
  trace("load about:blank");
  try { await loadWithTimeout(win, "about:blank", 8000); } catch (e) {}
  trace("about:blank done");

  const dbg = win.webContents.debugger;
  let attached = false;
  try { dbg.attach("1.3"); attached = true; } catch (e) { progress("Debugger attach failed: " + e.message, "warn"); }

  if (attached) {
    dbg.on("message", (_event, method, params) => {
      try {
        if (method === "Network.requestWillBeSent") {
          const r = params.request || {};
          // redirect hop on the same requestId
          if (params.redirectResponse && params.type === "Document") {
            redirectChain.push({ url: params.redirectResponse.url, status: params.redirectResponse.status });
          }
          inflight++; lastActivity = Date.now();
          const rec = {
            requestId: params.requestId,
            url: r.url,
            method: r.method || "GET",
            resourceType: (params.type || "Other").toLowerCase(),
            initiator: params.initiator ? { type: params.initiator.type, url: (params.initiator.stack && params.initiator.stack.callFrames && params.initiator.stack.callFrames[0] && params.initiator.stack.callFrames[0].url) || params.initiator.url || null } : null,
            reqHeaderNames: r.headers ? Object.keys(r.headers) : [],
            postKeys: r.hasPostData || r.postData ? extractPostKeys(r.postData, r.headers && (r.headers["Content-Type"] || r.headers["content-type"])) : [],
            status: null, statusText: null, mimeType: null, respHeaderNames: [], respSampleKeys: [], bodyCaptured: false, sizeBytes: null,
            isDocument: params.type === "Document",
          };
          if (!requests.has(params.requestId)) { requests.set(params.requestId, rec); order.push(params.requestId); }
          else Object.assign(requests.get(params.requestId), { url: r.url, method: rec.method, resourceType: rec.resourceType });
        } else if (method === "Network.responseReceived") {
          const rec = requests.get(params.requestId); if (!rec) return;
          const resp = params.response || {};
          rec.status = resp.status; rec.statusText = resp.statusText; rec.mimeType = resp.mimeType;
          rec.respHeaderNames = resp.headers ? Object.keys(resp.headers) : [];
          if (rec.isDocument) { mainStatus = resp.status; mainStatusText = resp.statusText; mainFinalUrl = resp.url; }
          lastActivity = Date.now();
        } else if (method === "Network.loadingFinished") {
          const rec = requests.get(params.requestId); if (rec) rec.sizeBytes = params.encodedDataLength;
          inflight = Math.max(0, inflight - 1); lastActivity = Date.now();
          if (!light && rec && rec.status && rec.status < 400 && TEXT_MIME.test(rec.mimeType || "") && totalBodyBytes < MAX_TOTAL_BODY_BYTES && bodies.length < MAX_BODIES) {
            const p = cdpSend(dbg, "Network.getResponseBody", { requestId: params.requestId }, 8000).then((res) => {
              if (!res || res.__timeout || res.__error || res.body == null) return;
              let text = res.body;
              if (res.base64Encoded) { try { text = Buffer.from(res.body, "base64").toString("utf-8"); } catch (e) { return; } }
              if (text.length > MAX_BODY_BYTES) { bodiesSkipped++; text = text.slice(0, MAX_BODY_BYTES); }
              totalBodyBytes += text.length;
              rec.bodyCaptured = true;
              if (/json/i.test(rec.mimeType || "")) rec.respSampleKeys = topLevelKeys(text);
              bodies.push({ source: rec.url, mimeType: rec.mimeType, text });
            }).catch(() => {});
            bodyPromises.push(p);
          }
        } else if (method === "Network.loadingFailed") {
          inflight = Math.max(0, inflight - 1); lastActivity = Date.now();
        }
      } catch (e) { /* never let a CDP event crash the scan */ }
    });

    trace("enabling CDP domains");
    await cdpSend(dbg, "Network.enable", { maxPostDataSize: 65536 }, 8000);
    await cdpSend(dbg, "Page.enable", {}, 8000);
    trace("CDP enabled");

    // Seed storage for the target origin BEFORE the page's own scripts run.
    if (useSession && state && target) {
      const originEntry = (state.origins || []).find((o) => o.origin === target.origin);
      if (originEntry && (Object.keys(originEntry.localStorage || {}).length || Object.keys(originEntry.sessionStorage || {}).length)) {
        const seed = "(() => { try { if (location.origin !== " + JSON.stringify(target.origin) + ") return;" +
          " const ls = " + JSON.stringify(originEntry.localStorage || {}) + "; for (const k in ls) try { localStorage.setItem(k, ls[k]); } catch(e){}" +
          " const ss = " + JSON.stringify(originEntry.sessionStorage || {}) + "; for (const k in ss) try { sessionStorage.setItem(k, ss[k]); } catch(e){} } catch(e){} })();";
        const r = await cdpSend(dbg, "Page.addScriptToEvaluateOnNewDocument", { source: seed }, 8000);
        if (r && !r.__timeout && !r.__error) progress("Restored saved localStorage/sessionStorage for " + target.origin, "muted");
      }
    }
  }

  // Navigate.
  trace("navigate target");
  const nav = await loadWithTimeout(win, targetUrl, NAV_TIMEOUT_MS);
  trace("navigated (ok=" + nav.ok + ")");

  // Settle: wait for network to go idle (bounded). Guest pass settles briefly.
  const settleMax = light ? 4000 : SETTLE_MAX_MS;
  const settleStart = Date.now();
  while (Date.now() - settleStart < settleMax) {
    await new Promise((r) => setTimeout(r, 300));
    if (inflight <= 0 && Date.now() - lastActivity > SETTLE_IDLE_MS) break;
  }
  trace("settled");

  // In-page structural analysis (bounded so a wedged renderer can't hang us).
  let dom = null;
  try {
    dom = await Promise.race([
      win.webContents.executeJavaScript(DOMSCAN_SOURCE, true),
      new Promise((r) => setTimeout(() => r({ ok: false, errors: ["domscan timeout"] }), 12000)),
    ]);
  } catch (e) { dom = { ok: false, errors: ["domscan failed: " + e.message] }; }
  if (dom && dom.location && dom.location.href) mainFinalUrl = dom.location.href;
  trace("domscan done (ok=" + (dom && dom.ok) + ")");

  // Drain response-body fetches before detaching (bounded).
  try { await Promise.race([Promise.allSettled(bodyPromises), new Promise((r) => setTimeout(r, 10000))]); } catch (e) {}
  trace("bodies drained (" + bodies.length + ")");

  if (attached) { try { await cdpSend(dbg, "Network.disable", {}, 4000); } catch (e) {} try { dbg.detach(); } catch (e) {} }
  try { win.destroy(); } catch (e) {}
  trace("window closed");

  const reqArray = order.map((id) => requests.get(id)).filter(Boolean);
  return {
    ok: !!(dom && dom.ok) || nav.ok,
    requestedUrl: targetUrl,
    finalUrl: mainFinalUrl,
    status: mainStatus,
    statusText: mainStatusText,
    loadError: nav.ok ? null : nav.error,
    redirectChain,
    dom,
    requests: reqArray,
    bodies: light ? [] : bodies,
    bodiesSkipped,
  };
}

// Fetch & analyze referenced source maps (bounded, first-party only).
async function fetchSourceMaps(bodies, targetHost, ses) {
  const { regDomain } = require("./lib/report");
  const found = [];
  const seen = new Set();
  for (const b of bodies) {
    if (found.length >= MAX_SOURCEMAPS) break;
    if (!/javascript|ecmascript/i.test(b.mimeType || "") && !/\.js(\?|$)/i.test(b.source)) continue;
    const m = b.text.match(/[#@]\s*sourceMappingURL=([^\s'"*]+)/);
    if (!m) continue;
    let smUrl;
    try { smUrl = new URL(m[1], b.source).href; } catch (e) { continue; }
    if (smUrl.startsWith("data:")) continue;
    const h = parseUrlSafe(smUrl); if (!h) continue;
    if (regDomain(h.host) !== regDomain(targetHost)) continue; // first-party only
    if (seen.has(smUrl)) continue; seen.add(smUrl);
    found.push(smUrl);
  }
  const results = [];
  for (const url of found) {
    const entry = { url, fetched: false, status: null, bytes: 0, sourceCount: null, sampleSources: [], secretsFound: 0, sources: [] };
    try {
      const res = await fetchText(url, ses, 10000);
      entry.fetched = true; entry.status = res.status; entry.bytes = res.body.length;
      if (res.status < 400) {
        const map = JSON.parse(res.body);
        entry.sourceCount = Array.isArray(map.sources) ? map.sources.length : 0;
        entry.sampleSources = (map.sources || []).slice(0, 8).map((s) => String(s).split("/").slice(-1)[0]);
        if (Array.isArray(map.sourcesContent)) {
          map.sourcesContent.forEach((src, i) => {
            if (!src) return;
            const hits = secrets.scanText(src, "sourcemap:" + (entry.url.split("/").slice(-1)[0]) + " -> " + ((map.sources && map.sources[i]) || ("source#" + i)));
            entry.secretsFound += hits.length;
            entry.sources.push(...hits);
          });
        }
      }
    } catch (e) { entry.error = e.message; }
    results.push(entry);
  }
  return results;
}

function fetchText(url, ses, timeoutMs) {
  return new Promise((resolve, reject) => {
    let request;
    try { request = net.request({ url, session: ses, useSessionCookies: true }); }
    catch (e) { return reject(e); }
    const to = setTimeout(() => { try { request.abort(); } catch (e) {} reject(new Error("timeout")); }, timeoutMs || 10000);
    request.on("response", (response) => {
      let data = ""; let size = 0;
      response.on("data", (chunk) => { size += chunk.length; if (size <= MAX_BODY_BYTES) data += chunk.toString("utf-8"); });
      response.on("end", () => { clearTimeout(to); resolve({ status: response.statusCode, body: data }); });
      response.on("error", (e) => { clearTimeout(to); reject(e); });
    });
    request.on("error", (e) => { clearTimeout(to); reject(e); });
    request.end();
  });
}

// Infer the authentication mechanism from observed evidence (no guessing of secrets).
function inferAuthContext(authPass, state) {
  const mechanisms = [];
  const reqs = authPass.requests || [];
  const anyAuthHeader = reqs.some((r) => (r.reqHeaderNames || []).some((h) => /^authorization$/i.test(h)));
  const anyCookieHeader = reqs.some((r) => (r.reqHeaderNames || []).some((h) => /^cookie$/i.test(h)));
  const anyCsrf = reqs.some((r) => (r.reqHeaderNames || []).some((h) => /csrf|xsrf/i.test(h)));
  const lsKeys = (authPass.dom && authPass.dom.storage && authPass.dom.storage.localStorageKeys) || [];
  const tokenInLs = lsKeys.some((k) => /token|auth|jwt|session|access/i.test(k));
  if (anyCookieHeader || (state && (state.cookies || []).length)) mechanisms.push("session cookies");
  if (anyAuthHeader) mechanisms.push("Authorization header (Bearer/token)");
  if (tokenInLs) mechanisms.push("token in localStorage");
  if (anyCsrf) mechanisms.push("CSRF/XSRF header");
  return { mechanisms };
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
  const usedSession = !!state;
  const target = parseUrlSafe(targetUrl);
  if (!target) { progress("Invalid target URL.", "error"); return { ok: false, error: "invalid-url" }; }

  try {
    progress("Target: " + targetUrl, "muted");
    progress(usedSession ? ("Using saved Session State (" + (state.cookies || []).length + " cookies)") : "No saved Session State - scanning as a guest.", usedSession ? "info" : "warn");

    // 1) Authenticated pass (full capture).
    progress("Opening target with saved session and capturing network + DOM...", "info");
    const authPass = await capturePass(targetUrl, { useSession: usedSession, light: false, partition: SCAN_PARTITION, state, label: "auth" });
    progress("Authenticated pass: HTTP " + (authPass.status || "?") + " | " + authPass.requests.length + " requests | " + authPass.bodies.length + " bodies captured", authPass.ok ? "ok" : "warn");
    if (authPass.loadError) diagnostics.push("Authenticated navigation error: " + authPass.loadError);

    // 2) Guest comparison pass (lightweight, no session).
    let guestPass = { attempted: false };
    try {
      progress("Running guest comparison pass (no session)...", "info");
      const g = await capturePass(targetUrl, { useSession: false, light: true, partition: GUEST_PARTITION, state: null, label: "guest" });
      guestPass = { attempted: true, ok: !!(g.dom && g.dom.ok), status: g.status, finalUrl: g.finalUrl, redirectChain: g.redirectChain, dom: g.dom, error: g.loadError };
      progress("Guest pass: HTTP " + (g.status || "?"), "ok");
    } catch (e) { guestPass = { attempted: true, ok: false, error: e.message }; diagnostics.push("Guest pass failed: " + e.message); }

    // 3) Source maps (bounded, first-party).
    progress("Checking for source maps...", "info");
    let sourceMaps = [];
    try { sourceMaps = await fetchSourceMaps(authPass.bodies, target.host, session.fromPartition(SCAN_PARTITION)); }
    catch (e) { diagnostics.push("Source map step failed: " + e.message); }
    if (sourceMaps.length) progress("Source maps found: " + sourceMaps.length + " (first-party)", "warn");

    // 4) Secret / credential scanning over all observed evidence.
    progress("Scanning observed resources for exposed credentials/secrets...", "info");
    let allSecrets = [];
    // 4a) captured network bodies (external JS/JSON/HTML/CSS). For HTML we strip
    //     inline <script> blocks first, since those are scanned via the DOM (4b);
    //     this avoids double-reporting the same inline secret.
    for (const b of authPass.bodies) {
      const label = b.source.length > 140 ? b.source.slice(0, 137) + "..." : b.source;
      const text = /html/i.test(b.mimeType || "") ? b.text.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "<script>[inline omitted]</script>") : b.text;
      allSecrets.push(...secrets.scanText(text, label));
    }
    // 4b) inline scripts (from DOM)
    for (const s of (authPass.dom && authPass.dom.inlineScripts) || []) {
      allSecrets.push(...secrets.scanText(s.content, "inline <script> #" + s.index));
    }
    // 4c) storage values (redacted; flag only real secret patterns)
    for (const e of (authPass.dom && authPass.dom.storageValues) || []) {
      allSecrets.push(...secrets.scanText(e.value, e.kind + "[" + e.key + "]"));
    }
    // 4d) URLs (query strings sometimes leak keys/tokens)
    for (const r of authPass.requests) {
      if (/[?&].*(key|token|secret|password|sig|signature|access)=/i.test(r.url)) {
        allSecrets.push(...secrets.scanText(r.url, "request URL: " + ((parseUrlSafe(r.url) || {}).pathname || r.url)));
      }
    }
    // 4e) source-map original sources
    for (const sm of sourceMaps) if (sm.sources && sm.sources.length) allSecrets.push(...sm.sources);

    allSecrets = secrets.sortFindings(secrets.dedupe(allSecrets));
    const confirmedCount = allSecrets.filter((s) => s.confidence === "confirmed" && !s.publicByDesign).length;
    progress("Secret scan complete: " + confirmedCount + " confirmed, " + allSecrets.filter((s) => s.confidence === "suspected").length + " suspected.", confirmedCount ? "warn" : "ok");

    // 5) Assemble the evidence object and build the report.
    const finishedAt = new Date();
    const authContext = inferAuthContext(authPass, state);
    const data = {
      meta: { name: "reverse-scanner", version: APP_VERSION, generatedAt: finishedAt.toISOString() },
      scan: {
        targetUrl,
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        durationMs: finishedAt - startedAt,
        usedSession,
        sessionInfo: usedSession ? { cookieCount: (state.cookies || []).length, origins: (state.origins || []).map((o) => o.origin), savedAt: state.savedAt } : null,
        sessionCookieNames: usedSession ? (state.cookies || []).map((c) => c.name).slice(0, 60) : [],
        authContext,
        notes: [
          "Single authenticated page load of the target URL (no crawling, no endpoint guessing, no fuzzing).",
          "One lightweight guest load for access comparison.",
          "Network, DOM, storage and response bodies captured via Chrome DevTools Protocol.",
          "Secrets scanned from captured bodies, inline scripts, storage values, request URLs and first-party source maps.",
        ],
      },
      auth: authPass,
      guest: guestPass,
      network: authPass.requests,
      bodies: { capturedCount: authPass.bodies.length, skipped: authPass.bodiesSkipped },
      sourceMaps,
      secrets: allSecrets,
      diagnostics,
    };

    progress("Building report...", "info");
    const report = buildReport(data);
    const stamp = finishedAt.toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const reportName = "reverse-scan_" + (target.host || "target").replace(/[^a-z0-9.-]/gi, "_") + "_" + stamp + ".txt";
    const hosts = new Set(authPass.requests.map((r) => (parseUrlSafe(r.url) || {}).host).filter(Boolean));
    const summary = {
      status: authPass.status,
      requests: authPass.requests.length,
      hosts: hosts.size,
      confirmedSecrets: confirmedCount,
      suspectedSecrets: allSecrets.filter((s) => s.confidence === "suspected").length,
      paywallIndicators: (authPass.dom && authPass.dom.paywall && authPass.dom.paywall.totalIndicators) || 0,
    };
    progress("Scan complete. Report ready (" + report.length + " chars).", "ok");
    return { ok: true, report, reportName, summary };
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
async function runSmokeTest() {
  const url = process.env.RS_SMOKE_URL;
  const out = process.env.RS_SMOKE_OUT || path.join(process.cwd(), "smoke-report.txt");
  console.log("[smoke] scanning " + url);
  try {
    // Optional: seed a Session State file to exercise cookie/storage restore.
    if (process.env.RS_SEED_STATE && fs.existsSync(process.env.RS_SEED_STATE)) {
      ensureStateDir();
      fs.copyFileSync(process.env.RS_SEED_STATE, SESSION_STATE_PATH);
      console.log("[smoke] seeded session state -> " + SESSION_STATE_PATH);
    }
    const res = await performScan(url, (p) => console.log("[smoke] " + (p.kind || "info") + ": " + p.text));
    if (res && res.ok) {
      fs.writeFileSync(out, res.report, "utf-8");
      console.log("[smoke] OK -> " + out + " (" + res.report.length + " chars)  summary=" + JSON.stringify(res.summary));
      process.exitCode = 0;
    } else {
      console.error("[smoke] FAILED: " + (res && res.error));
      process.exitCode = 1;
    }
  } catch (e) {
    console.error("[smoke] EXCEPTION: " + (e.stack || e.message));
    process.exitCode = 1;
  } finally {
    setTimeout(() => app.quit(), 200);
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
