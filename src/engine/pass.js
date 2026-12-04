"use strict";

// One capture pass = one partition, one hidden window, one auth state, one
// navigation + settle - captured across EVERY target the page creates:
// the page itself, cross-site (out-of-process) iframes, dedicated / shared /
// service workers (flattened CDP child sessions, auto-attached recursively)
// and popups (adopted into the same partition, with their own children).
//
// Pipeline for every raw CDP event:
//   raw  -> ingest work that needs raw values (secret scans of URLs, post
//           bodies, WebSocket/EventSource payloads, console text, storage)
//        -> redactCdpEvent()            (src/redact/ingest.js)
//        -> journal.append()            (guarded NDJSON on disk)
//        -> collectors.onEvent()        (pure reducers -> evidence)
//        -> pass hooks (body capture, dialog dismissal, child setup)
// Events carry `sid`: "" for the page, the CDP sessionId for children,
// "popupN" / "popupN/<sessionId>" for popups. Requests are keyed
// "<sid>|<requestId>" (bare requestId for the page).
//
// Never: input events, request interception or modification, page JS
// monkey-patching. Paused children are ALWAYS resumed (finally + timeout).

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { app, BrowserWindow, session } = require("electron");
const { CdpMux, withTimeout, cdpStatus } = require("./cdp");
const { settle } = require("./settle");
const backstop = require("./backstop");
const { Journal } = require("../store/journal");
const { createCollectors, finalizeAll } = require("../collectors");
const { redactCdpEvent, redactDomResult } = require("../redact/ingest");
const { redactUrl, redactFreeText } = require("../redact/mask");
const { extractPostKeys } = require("../shared/capture-helpers");
const { DOMSCAN_SOURCE } = require("../collectors/inpage/domscan");
const { GLOBALS_PROBE_SOURCE } = require("../collectors/inpage/globals-probe");
const { OBSERVER_SOURCE, OBSERVER_READ_SOURCE, OBSERVER_WORLD_ID } = require("../collectors/inpage/observer");
const { TEXTBLOCKS_SOURCE } = require("../collectors/inpage/textblocks");
const { vendorDomSource, vendorGlobalsSource } = require("../collectors/inpage/vendor-probe");
const { VENDOR_SELECTORS, VENDOR_GLOBALS } = require("../analyzers/paywall-vendors");
const { hardenPartition } = require("../app/security");
const sessionLib = require("../sessions/apply");
const { scrubSecrets, fingerprint } = require("../analyzers/secrets/patterns");
const astSched = require("../workers/ast-sched");
const VP = require("../protocols/provenance-fp");

const TEXT_MIME = /(javascript|json|html|xml|css|text\/|ecmascript|graphql|x-component)/i;
// Binary API payloads (protobuf / gRPC-web / Connect / MessagePack / CBOR /
// multipart). Captured as bytes for hashing and size now; the protocol
// decoders (v3 M4) consume them in memory. Never stored.
const BIN_API_MIME = /(grpc|protobuf|x-protobuf|\/proto\b|msgpack|cbor|bson|avro|thrift|x-java-serialized|hessian|multipart\/mixed|x-gwt-rpc|connect\+proto)/i;
// Streaming responses read chunk by chunk with Network.streamResourceContent.
const STREAM_MIME = /(text\/event-stream|x-ndjson|application\/jsonl|application\/json-seq|text\/x-component|multipart\/mixed|grpc-web)/i;
// Which raw request URLs go to the worker's secret scan. Parameter NAMES are
// tested on a parsed URL (linear); data:/blob: URLs are reported as a length
// only and never scanned on the main thread (a quadratic regex over a 400 KB
// data: URL froze the main process for 10 s).
const SECRET_PARAM_NAME = /(key|token|secret|password|passwd|sig|signature|access|code|auth|session|jwt|credential)/i;
const MAX_URL_SCAN = 64 * 1024;
function urlNeedsSecretScan(raw) {
  const s = String(raw || "");
  if (!s || /^(data|blob|about|chrome|devtools):/i.test(s)) return false;
  if (s.length > MAX_URL_SCAN) return true; // scanned in the worker (bounded), never here
  let u; try { u = new URL(s); } catch (e) { return false; }
  for (const k of u.searchParams.keys()) if (SECRET_PARAM_NAME.test(k)) return true;
  if (u.hash && u.hash.indexOf("=") > 0) return true;
  return /%[0-9A-Fa-f]{2}/.test(u.pathname + u.search);
}
const SCAN_WORLD_ID = 1001; // isolated world for the structural DOM scan (999 = preload, 0 = page)
const MAX_POPUPS = 3;
const MAX_FRAME_SCANS = 12;
const MAX_WS_FRAMES_SCANNED = 400;
const MAX_CONSOLE = 300;

// Stock Chromium user agent: the app name/version and Electron tokens are
// stripped (anti-bot and paywall vendors would see them otherwise).
function cleanUserAgent() {
  const esc = (x) => String(x).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let ua = app.userAgentFallback || "";
  ua = ua.replace(/\sElectron\/\S+/, "").replace(new RegExp("\\s" + esc(app.getName()) + "\\/\\S+"), "").replace(/\sreverse-scanner\/\S+/, "");
  return ua.replace(/\s{2,}/g, " ").trim();
}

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

// Isolated-world read of both storage areas (raw values, reduced at once).
const STORAGE_READ_SOURCE = `(() => { const out = []; for (const [area, st] of [["localStorage", localStorage], ["sessionStorage", sessionStorage]]) { try { for (let i = 0; i < st.length && out.length < 300; i++) { const k = st.key(i); out.push({ area, key: k, value: String(st.getItem(k)).slice(0, 4096) }); } } catch (e) {} } return out; })()
//# sourceURL=__rs_scanner__/storage-read.js`;

// Storage key of a frame: Storage.getStorageKey (current CDP) with the
// deprecated Storage.getStorageKeyForFrame as a fallback (older Chromium).
async function storageKeyOf(mux, frameId, timeoutMs) {
  const r = await mux.send("Storage.getStorageKey", { frameId }, { timeoutMs });
  if (r && r.storageKey) return r;
  return mux.send("Storage.getStorageKeyForFrame", { frameId }, { timeoutMs });
}

function safeKeyName(k) { return require("../redact/mask").safeKey(String(k == null ? "" : k).slice(0, 200)); }

function reduceValue(base, value) {
  const { valueShape } = require("../redact/mask");
  const { fingerprint } = require("../analyzers/secrets/patterns");
  const v = value == null ? "" : String(value);
  const shape = valueShape(v);
  const out = Object.assign({}, base, { length: v.length, shape, fp: fingerprint("storage|" + v) });
  // Numbers stay readable only when they look like counters (meters across
  // loads): at most 4 digits, or a counter-named key. Longer numbers are IDs
  // or phone numbers.
  const name = String(base.key || base.name || "");
  if (shape === "number" && (v.replace(/^-/, "").length <= 4 || (/(count|counter|views?|visits?|meter|remaining|left|limit|quota|articles?|reads?|clicks?|page|step|level|attempts?)/i.test(name) && v.length <= 9))) out.num = Number(v);
  else if (shape === "boolean") out.bool = /^true$/i.test(v);
  return out;
}

// Security / privacy signals that need RAW request URLs (computed before
// redaction; only enums, booleans, hosts and counts are kept):
//   consent   Google Consent Mode gcs / gcd values
//   oauth     authorize-request shape (response_type, PKCE method, state, nonce, redirect host)
//   redirects off-site absolute values of return / redirect parameters
//   pixelPii  e-mail / sha256-hex values sent to third-party hosts (counts)
//   referer   a token-bearing Referer sent to a third-party host
const REDIRECT_PARAM = /^(success_url|cancel_url|return_url|returnurl|return_to|returnto|redirect|redirect_uri|redirect_url|redirecturl|next|continue|callback|goto|dest|destination|target|back_url)$/i;
function urlSignals(raw, headers, target) {
  let u; try { u = new URL(raw); } catch (e) { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  const { registrableDomain } = require("../shared/psl");
  const treg = target ? registrableDomain(target.hostname) : null;
  const thirdParty = treg && registrableDomain(u.hostname) !== treg;
  const out = {};
  const q = u.searchParams;
  if (/(google-analytics\.com|analytics\.google\.com|googletagmanager\.com|doubleclick\.net|google\.[a-z.]+\/(pagead|ccm))/.test(u.hostname + u.pathname) && (q.has("gcs") || q.has("gcd"))) {
    out.consent = { host: u.hostname, gcs: /^G[0-9]{3}$/.test(q.get("gcs") || "") ? q.get("gcs") : null, gcd: /^[0-9a-z]{1,24}$/i.test(q.get("gcd") || "") ? q.get("gcd") : null };
  }
  if (/(\/authorize|\/oauth2?\/(v\d+\/)?auth|\/connect\/authorize|\/protocol\/openid-connect\/auth|\/o\/oauth2)/i.test(u.pathname) && (q.has("response_type") || q.has("client_id"))) {
    const rt = String(q.get("response_type") || "");
    let rh = null; try { rh = q.get("redirect_uri") ? new URL(q.get("redirect_uri")).host : null; } catch (e) {}
    out.oauth = { host: u.hostname, path: u.pathname.slice(0, 80), responseType: /^[a-z_ ]{1,40}$/.test(rt) ? rt : rt ? "(other)" : null, pkce: q.has("code_challenge"), pkceMethod: /^(S256|plain)$/i.test(q.get("code_challenge_method") || "") ? q.get("code_challenge_method") : q.has("code_challenge") ? "plain (default)" : null, state: q.has("state"), nonce: q.has("nonce"), redirectHost: rh, scopeOpenid: /\bopenid\b/.test(q.get("scope") || "") };
  }
  const redirects = [];
  for (const [k, v] of q) {
    if (!REDIRECT_PARAM.test(k) || !/^(https?:)?\/\//i.test(v)) continue;
    let h = null; try { h = new URL(v, "https://x.invalid").hostname; } catch (e) {}
    if (h && treg && registrableDomain(h) !== treg && registrableDomain(h) !== registrableDomain(u.hostname)) redirects.push({ param: k.slice(0, 40), host: h });
  }
  if (redirects.length) out.redirects = redirects.slice(0, 5);
  if (thirdParty) {
    let email = 0, hex = 0;
    for (const [, v] of q) { let d = v; try { d = decodeURIComponent(v); } catch (e) {} if (/^[^@\s]{1,64}@[^@\s]{1,253}\.[a-z]{2,24}$/i.test(d)) email++; else if (/^[0-9a-f]{64}$/i.test(d)) hex++; }
    if (email || hex) out.pixelPii = { host: u.hostname, email, sha256Hex: hex };
    const ref = headers.Referer || headers.referer;
    if (ref && /[?&#](token|code|session|sid|key|sig|auth|access_token|id_token)=/i.test(ref)) out.refererToken = { host: u.hostname };
  }
  if (q.has("callback") || q.has("jsonp")) out.jsonpParam = true;
  const az = headers.Authorization || headers.authorization;
  if (az) { const sch = /^\s*([A-Za-z-]{2,20})\s/.exec(String(az)); out.authScheme = sch && /^(Bearer|Basic|Token|Digest|Negotiate|NTLM|ApiKey|DPoP|AWS4-HMAC-SHA256|HMAC|MAC)$/i.test(sch[1]) ? sch[1] : "(other)"; }
  let urlEmail = 0; for (const [, v] of q) { let dd = v; try { dd = decodeURIComponent(v); } catch (e) {} if (/^[^@\s]{1,64}@[^@\s]{1,253}\.[a-z]{2,24}$/i.test(dd)) urlEmail++; }
  if (urlEmail) out.urlEmail = urlEmail;
  return Object.keys(out).length ? out : null;
}

// Static-analysis results are journaled with chunk paths redacted (endpoints
// are redacted in the worker already).
function redactStatic(st) {
  if (!st || !st.manifest) return st;
  const { redactRef } = require("../analyzers/js/extractors");
  const m = Object.assign({}, st.manifest, { chunks: (st.manifest.chunks || []).slice(0, 200).map((c) => redactRef(c)), chunkCount: (st.manifest.chunks || []).length, manifests: (st.manifest.manifests || []).map((c) => redactRef(c)) });
  return Object.assign({}, st, { manifest: m });
}

function libraryProbeSource() {
  const probes = require("../analyzers/js/retire").funcProbes();
  return "(() => { const out = []; for (const p of " + JSON.stringify(probes) + ") { try { let v = window; for (const k of p.path.split('.')) { if (v == null) break; v = v[k]; } if (typeof v === 'string' && /^[0-9][0-9a-z._-]{0,30}$/i.test(v)) out.push({ lib: p.lib, path: p.path, version: v }); } catch (e) {} } return out; })()\n//# sourceURL=__rs_scanner__/lib-probe.js";
}

// Key names of a JSON WebSocket / SSE payload (names only, through safeKey).
// Arrays use their first plain-object element (Phoenix v2 frames are
// ["join","ref","topic","event",{...}]); ID-keyed maps collapse to "{map}".
function jsonKeys(s) {
  const { safeKey } = require("../redact/mask");
  const { mapKeyCollapse } = require("../shared/capture-helpers");
  let o; try { o = JSON.parse(s); } catch (e) { return []; }
  if (Array.isArray(o)) o = o.find((x) => x && typeof x === "object" && !Array.isArray(x)) || null;
  if (!o || typeof o !== "object") return [];
  const keys = Object.keys(o);
  const collapsed = mapKeyCollapse(keys);
  if (collapsed) return [collapsed];
  return keys.slice(0, 20).map((k) => safeKey(String(k).slice(0, 60)));
}

async function runPass(ctx, spec) {
  const { label, partition, useSession, state, targetUrl } = spec;
  const live = !!spec.live;
  const caps = Object.assign({}, ctx.caps, spec.capsOverride || {});
  const target = (() => { try { return new URL(targetUrl); } catch (e) { return null; } })();
  const journal = new Journal(path.join(ctx.scanDir.passDir(label), "events.ndjson"), { maxBytes: caps.journalMaxBytes });
  const collectors = createCollectors({});
  const net = collectors.find((c) => c.name === "network");
  const fault = (name) => !!ctx.testMode && String(process.env.RS_FAULT || "").split(",").includes(name);

  // In-memory only (never journaled): raw URLs for body/map fetches and the
  // backstop reconciliation, and the CDP route of every session.
  const rawUrl = new Map();
  const rawMethod = new Map();
  const mapRefs = [];
  // Capture work in flight (body fetches, worker scans, child setup). Every
  // promise is counted when it settles, so abandoned work can be disclosed.
  const pending = [];
  let pendingDone = 0;
  const pushPending = pending.push.bind(pending);
  pending.push = (...ps) => pushPending(...ps.map((pr) => Promise.resolve(pr).then((v) => { pendingDone++; return v; }, (e) => { pendingDone++; throw e; })));
  const bodyState = new Map();
  const routes = new Map(); // sid -> { mux, cdpSid, type }
  const wsFrameScans = new Map();
  // Raw frames per socket for the protocol decoders (memory only; flushed to
  // the worker in batches; decoder state per socket is value-free).
  const frameBatches = new Map(); // key -> { frames: [], bytes, url, wsProtocol, state, decoded }
  const MAX_FRAMES_DECODED = 2000, FRAME_BATCH = 64;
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
    if (fb.frames.length >= FRAME_BATCH || fb.bytes > 256 * 1024) flushFrames(key, sid);
  };
  // Streamed response bodies (SSE, NDJSON, RSC Flight, multipart, grpc-web):
  // chunks held in memory only, bounded per stream and per pass, analyzed
  // like any other body when the stream ends (or at pass end, unfinished).
  const streams = new Map(); // key -> { chunks: Buffer[], bytes, truncated, done }
  let streamBytesTotal = 0;
  const capabilities = {};
  // Paywall text accounting, in memory only: keyed shingles per load (in-page
  // blocks) and per response body (documents, JSON). Dropped with the scan.
  const textMem = { loads: [], bodies: new Map() };
  let totalBodyBytes = 0, bodiesQueued = 0, consoleCount = 0, popupCount = 0, handlerErrors = 0;
  // Body budget: code (script / stylesheet) may use at most 40% of the bytes
  // and of the body count, so late API responses are not starved by bundles.
  const budget = { codeBytes: 0, codeCount: 0 };
  const isCodeBody = (rec) => /^(script|stylesheet)$/.test(rec.resourceType || "") || /(javascript|ecmascript|css)/i.test(rec.mimeType || "");
  const childWindows = [];

  const keyOf = (sid, requestId) => (sid ? sid + "|" + requestId : requestId);
  const emit = (m, p, extra) => {
    const ev = Object.assign({ t: Date.now(), m, p }, extra || {});
    ev.seq = journal.append(ev);
    for (const c of collectors) { try { c.onEvent(ev); } catch (e) {} }
    return ev.seq;
  };
  const sidExtra = (sid) => (sid ? { sid } : null);
  const step = (name, status, detail) => emit("rs.step", { name, status, detail: detail || null });
  // kind: js (inline script: + static analysis) | url | storage | json | text
  const scanForSecrets = (text, sourceLabel, kind) => {
    if (!text) return;
    pending.push(ctx.pool.run({ op: "text", text: String(text), label: sourceLabel, kind: kind || "text" }).then((r) => {
      if (!r) return;
      if (r.hits && r.hits.length) emit("rs.secrets", { source: sourceLabel, hits: r.hits.map((h) => Object.assign(h, { pass: label })), stats: r.stats || null });
      else if (r.stats && (r.stats.suppressed || r.stats.partial)) emit("rs.secretStats", { source: sourceLabel, stats: r.stats });
      if (r.static && !r.static.error) emit("rs.static", { source: sourceLabel, static: redactStatic(r.static) });
    }));
  };
  // Own credentials (fingerprints only): cookies, storage values and
  // Authorization headers this pass's browser holds or sends. A secret finding
  // with the same fingerprint is the operator's own session credential.
  const ownCreds = new Map();
  const addOwn = (value, where) => { const v = String(value || ""); if (v.length >= 8 && ownCreds.size < 2000) { const fp = fingerprint(v); if (!ownCreds.has(fp)) ownCreds.set(fp, where); } };
  const rawChunks = [];
  let rawLinks = null;
  // Cap ledger: every limit that dropped data in this pass (journaled at the end).
  const capLedger = new Map();
  const capHit = (name, limit, n) => { const c = capLedger.get(name) || { name, limit, dropped: 0 }; c.dropped += n == null ? 1 : n; capLedger.set(name, c); };
  // Resources released in `finally`, whatever happens in between.
  let tap = null, guard = null, netlogHandle = null, onCookie = null, win = null, mux = null, attached = false, mainFrameId = null;
  let nav = { ok: false, error: "not started" };
  const navStarted = Date.now();
  let passError = null, tapRes = null, netlogDone = false;

  emit("rs.pass.start", { label, url: redactUrl(targetUrl), useSession: !!useSession, live, role: spec.role || null });
  const ses = session.fromPartition(partition);
  try {
  const ua = spec.userAgent || cleanUserAgent();
  try { ses.setUserAgent(ua); } catch (e) {}
  emit("rs.env", { userAgent: ua, leakChannel: spec.leakChannel || null, scriptsDisabled: !!spec.scriptsDisabled, partitionKind: live ? "live session partition" : partition.startsWith("persist:") ? "persistent" : "in-memory" });
  hardenPartition(ses, {
    permission: (d) => emit("rs.permission", { kind: d.kind, permission: d.permission, origin: d.origin ? redactUrl(d.origin) : null }),
    download: (d) => emit("rs.download", { url: redactUrl(d.url), mime: d.mime, filename: String(d.filename || "").slice(0, 120) }),
  });
  if (live) {
    step("clearPartition", await withTimeout(ses.clearCache().then(() => "ok (HTTP cache only - live session partition)", (e) => "failed: " + e.message), 5000, "timeout"));
    let n = 0; try { n = (await ses.cookies.get({})).length; } catch (e) {}
    emit("rs.restore", { result: { mode: "partition", total: n, applied: n, failed: [], skipped: [] } });
    step("cookieRestore", n ? "ok" : "partial", { mode: "partition", cookiesInPartition: n });
  } else {
    step("clearPartition", await withTimeout(Promise.all([ses.clearStorageData(), ses.clearCache()]).then(() => "ok", (e) => "failed: " + e.message), 5000, "timeout"));
  }
  if (!live && useSession && state) {
    const restore = await sessionLib.restoreCookies(ses, state.cookies || []);
    emit("rs.restore", { result: restore });
    step("cookieRestore", restore.failed.length ? "partial" : "ok", { applied: restore.applied, total: restore.total, failed: restore.failed.length, skipped: restore.skipped.length });
  }

  // Backstops and cookie-change observation for the whole partition.
  tap = backstop.startWebRequestTap(ses);
  // Record Flow charge guard (on by default): cancel payment confirmations at
  // known payment-provider endpoints; every block is journaled.
  guard = spec.record && spec.record.chargeGuard !== false
    ? require("./chargeguard").install(ses, (b) => { emit("rs.chargeGuard", { rule: b.rule, method: b.method, url: redactUrl(b.url), resourceType: b.resourceType }); ctx.progress("Charge guard blocked " + b.method + " " + redactUrl(b.url) + " (" + b.rule + ")", "warn"); })
    : null;
  emit("rs.chargeGuardState", { enabled: !!(guard && guard.ok), requested: !!spec.record, off: !!(spec.record && spec.record.chargeGuard === false), error: guard && !guard.ok ? guard.error : null });
  // The Chromium net log (full URLs) is OFF unless explicitly enabled: the
  // per-request CDP / webRequest ledger covers coverage, and a crash used to
  // leave the raw log on disk.
  netlogHandle = caps.netLog !== true ? null : await backstop.startNetLog(ses, path.join(ctx.scanDir.passDir(label), "netlog.raw.json"), caps.netLogMaxBytes);
  onCookie = (_e, cookie, cause, removed) => emit("rs.cookieChange", { name: String(cookie.name).slice(0, 128), domain: cookie.domain, path: cookie.path, cause, removed: !!removed, httpOnly: !!cookie.httpOnly, secure: !!cookie.secure, sameSite: cookie.sameSite, session: !!cookie.session, valueLength: String(cookie.value || "").length });
  ses.cookies.on("changed", onCookie);

  const recordMode = !!spec.record;
  win = new BrowserWindow({
    show: recordMode, width: 1280, height: caps.viewportHeight || 900, title: recordMode ? "Recording - " + (target ? target.host : "") + " (Stop & analyze in the main window)" : undefined,
    // Offscreen rendering: the page renders and paints (lifecycle paint events,
    // screenshots) without any on-screen window. 30 fps keeps requestAnimationFrame
    // unthrottled for page logic while sparing the CPU of older machines.
    // Offscreen device scale factor pinned to 1 (Electron 42 changed the OSR
    // default): page DPR and screenshot sizes stay stable across platforms.
    webPreferences: { partition, contextIsolation: true, nodeIntegration: false, sandbox: true, backgroundThrottling: false, offscreen: !recordMode && caps.offscreen !== false ? { deviceScaleFactor: 1 } : false },
  });
  win.webContents.setAudioMuted(true);
  if (!recordMode && caps.offscreen !== false) { try { win.webContents.setFrameRate(caps.offscreenFps || 30); } catch (e) {} }

  function addStreamChunk(st, b64) {
    if (st.truncated) return;
    const buf = Buffer.from(String(b64), "base64");
    const room = Math.min((caps.maxStreamBytes || 0) - st.bytes, (caps.maxStreamBytesPerPass || 0) - streamBytesTotal);
    if (room <= 0) { st.truncated = true; capHit("streamed body bytes", caps.maxStreamBytes + " per stream / " + caps.maxStreamBytesPerPass + " per pass"); return; }
    const part = buf.length > room ? buf.subarray(0, room) : buf;
    if (buf.length > room) { st.truncated = true; capHit("streamed body bytes", caps.maxStreamBytes + " per stream / " + caps.maxStreamBytesPerPass + " per pass"); }
    st.chunks.push(Buffer.from(part)); st.bytes += part.length; streamBytesTotal += part.length;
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
    if (!TEXT_MIME.test(rec.mimeType || "") && !BIN_API_MIME.test(rec.mimeType || "")) { mark(); return bodyEvent(rec, "skippedType", "not text (" + (rec.mimeType || "?") + ")"); }
    const code = isCodeBody(rec);
    if (totalBodyBytes >= caps.maxTotalBodyBytesPerPass || bodiesQueued >= caps.maxBodiesPerPass) { mark(); capHit("bodies per pass", caps.maxBodiesPerPass + " bodies / " + caps.maxTotalBodyBytesPerPass + " bytes"); return bodyEvent(rec, "skippedCap", "skipped (pass cap)"); }
    if (code && (budget.codeBytes >= caps.maxTotalBodyBytesPerPass * 0.4 || budget.codeCount >= Math.ceil(caps.maxBodiesPerPass * 0.4))) { mark(); capHit("code bodies (40% share)", "40% of the body budget"); return bodyEvent(rec, "skippedCap", "skipped (code share of the body budget reached; 60% is reserved for API responses)"); }
    mark(); bodiesQueued++; if (code) budget.codeCount++;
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
      if (totalBodyBytes + Math.min(approx, maxB) > caps.maxTotalBodyBytesPerPass) { capHit("bytes per pass", caps.maxTotalBodyBytesPerPass); return bodyEvent(rec, "skippedCap", "skipped (pass cap)", { via }); }
      let truncated = false;
      if (approx > maxB) {
        truncated = true; capHit(maxB === caps.maxBodyBytes ? "body size" : "script body size", maxB);
        if (b64) b64 = b64.slice(0, Math.floor(maxB / 3) * 4); else text = text.slice(0, maxB);
      }
      const took = Math.min(approx, maxB);
      totalBodyBytes += took; if (code) budget.codeBytes += took;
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
        static: r.static && !r.static.error ? redactStatic(r.static) : null, pii: r.pii || null, errors: r.errors || null, jsonp: !!r.jsonp, secretStats: r.secretStats && (r.secretStats.suppressed || r.secretStats.partial || r.secretStats.obfuscator) ? r.secretStats : null,
      });
      if (r.hits && r.hits.length) emit("rs.secrets", { source: "[" + label + "] " + rec.url, requestId: rec.requestId, hits: r.hits.map((h) => Object.assign(h, { pass: label })) });
    })().catch((e) => bodyEvent(rec, "failed", "error: " + e.message, { via })));
  }

  // ---- per-target CDP setup -------------------------------------------------
  const scriptsMode = caps.scriptInventory || "metadata"; // "off" | "metadata" | "source"
  const domainsFor = (type) => {
    const isPage = type === "page" || type === "iframe";
    // enableDurableMessages keeps response bytes in the network service, so
    // bodies survive navigations and teardown (Chromium >= 123; older engines
    // ignore the flag). Buffer sizes come from the profile.
    const d = [["Network.enable", { maxTotalBufferSize: caps.cdpTotalBuffer || 100e6, maxResourceBufferSize: caps.cdpResourceBuffer || 12e6, maxPostDataSize: 65536, enableDurableMessages: caps.durableBodies !== false }]];
    if (isPage) d.push(["Page.enable", {}], ["Page.setLifecycleEventsEnabled", { enabled: true }], ["DOMStorage.enable", {}], ["Audits.enable", {}]);
    d.push(["Log.enable", {}]);
    if (scriptsMode !== "off") d.push(["Debugger.enable", { maxScriptsCacheSize: 16e6 }], ["Debugger.setSkipAllPauses", { skip: true }]);
    if (isPage && caps.cssInventory) d.push(["DOM.enable", {}], ["CSS.enable", {}]);
    return d;
  };
  // The page enables its domains strictly in sequence. Children send all
  // enables at once and `onNetwork` (the resume) right after them.
  const enableAll = async (route, type, onNetwork) => {
    const results = {};
    if (!onNetwork) {
      // The page itself: strictly sequential (lifecycle/paint events depend on
      // Page.enable having completed before the rest).
      for (const [m, p] of domainsFor(type)) results[m] = cdpStatus(await route.mux.send(m, p, { sessionId: route.cdpSid, timeoutMs: 3000 }));
    } else {
      // Children: every enable is sent, then the resume right behind them
      // without waiting for answers. CDP runs one session's commands in order,
      // so the domains are on before the target runs; and a paused service
      // worker (Chromium >= 140) answers nothing until it is resumed.
      // Workers (dedicated / shared / service) are resumed right behind the
      // enables; frames (iframes, popups) once Network.enable has answered.
      const workerType = /worker/.test(String(type || ""));
      const sends = domainsFor(type).map(([m, p]) => route.mux.send(m, p, { sessionId: route.cdpSid, timeoutMs: 3000 }).then((r) => { results[m] = cdpStatus(r); if (m === "Network.enable" && !workerType) onNetwork(); }));
      if (workerType) onNetwork();
      await Promise.all(sends);
    }
    await route.mux.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: caps.autoAttachWait !== false, flatten: true }, { sessionId: route.cdpSid, timeoutMs: 3000 });
    return results;
  };

  function attachMux(mux, prefix) {
    mux.on(({ method, params, sessionId }) => {
      const sid = sessionId ? (prefix ? prefix + "/" + sessionId : sessionId) : (prefix || "");
      try { handleEvent(mux, sid, sessionId || undefined, prefix, method, params); }
      catch (e) { handlerErrors++; if (handlerErrors <= 20) emit("rs.error", { where: method, message: String(e && e.message || e).slice(0, 200) }, sidExtra(sid)); }
    });
    routes.set(prefix || "", { mux, cdpSid: undefined, type: prefix ? "popup" : "page" });
  }

  function handleEvent(mux, sid, cdpSid, prefix, method, params) {
    // Raw-value ingest work, before redaction.
    if (method === "Network.requestWillBeSent" && params.request) {
      const k = keyOf(sid, params.requestId);
      if (!rawUrl.has(k) || params.redirectResponse) rawUrl.set(k, params.request.url);
      rawMethod.set(k, params.request.method || "GET");
      if (urlNeedsSecretScan(params.request.url)) scanForSecrets(String(params.request.url).slice(0, MAX_URL_SCAN), "[" + label + "] request URL: " + redactUrl(params.request.url), "url");
      if (params.request.postData && /json/i.test(JSON.stringify(params.request.headers || {}))) requestShape(k, params.request.postData, sid);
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
          if (r && r.bufferedData) addStreamChunk(st, r.bufferedData);
          else if (r && (r.__error || r.__timeout)) st.error = r.__error || "timeout";
        }));
      }
    } else if (method === "Network.dataReceived" && params.data) {
      const st = streams.get(keyOf(sid, params.requestId));
      if (st) addStreamChunk(st, params.data);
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
    if (method === "Target.attachedToTarget") onAttached(mux, sid, prefix, params);
    emit(method, redactCdpEvent(method, params, { session: !!useSession }), sidExtra(sid));

    if (method === "Network.loadingFinished") {
      const rec = net.requests.get(keyOf(sid, params.requestId));
      if (rec) queueBody(rec, "loadingFinished");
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
      scanForSecrets(text, "[" + label + "] request body: " + (req.method || "POST") + " " + redactUrl(req.url), /json/i.test(String(ct || "")) ? "json" : "url");
    })());
  }

  function onAttached(parentMux, parentSid, prefix, params) {
    const childSid = prefix ? prefix + "/" + params.sessionId : params.sessionId;
    const ti = params.targetInfo || {};
    const route = { mux: parentMux, cdpSid: params.sessionId, type: ti.type };
    routes.set(childSid, route);
    try { emit("rs.target", { sid: childSid, parentSid, type: ti.type, url: redactUrl(ti.url), waiting: !!params.waitingForDebugger }); } catch (e) {}
    let resumed = false;
    const resume = () => {
      // ALWAYS resume a child that waits for the debugger, or it hangs forever.
      if (resumed || !params.waitingForDebugger) return; resumed = true;
      parentMux.send("Runtime.runIfWaitingForDebugger", {}, { sessionId: params.sessionId, timeoutMs: 3000 });
    };
    pending.push((async () => {
      let res = {};
      try { res = await withTimeout(enableAll(route, ti.type, resume), 6000, { __timeout: true }); }
      catch (e) { res = { error: String(e && e.message || e).slice(0, 120) }; }
      finally { resume(); }
      try { emit("rs.target.ready", { sid: childSid, type: ti.type, domains: res }); } catch (e) {}
    })());
  }

  // ---- popups: adopted into the same partition (bounded), fully captured ----
  win.webContents.setWindowOpenHandler((d) => {
    if (popupCount >= MAX_POPUPS) { emit("rs.popup", { url: redactUrl(d.url), disposition: d.disposition, adopted: false, reason: "popup cap reached" }); return { action: "deny" }; }
    popupCount++;
    emit("rs.popup", { url: redactUrl(d.url), disposition: d.disposition, adopted: true, index: popupCount });
    return { action: "allow", overrideBrowserWindowOptions: { show: !!spec.record, webPreferences: { partition, contextIsolation: true, nodeIntegration: false, sandbox: true, backgroundThrottling: false } } };
  });
  win.webContents.on("did-create-window", (child) => {
    childWindows.push(child);
    child.webContents.setAudioMuted(true);
    child.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    const prefix = "popup" + childWindows.length;
    try {
      const pm = new CdpMux(child.webContents);
      pm.attach();
      attachMux(pm, prefix);
      pending.push(withTimeout(enableAll({ mux: pm, cdpSid: undefined }, "page"), 6000, null).then((r) => emit("rs.target", { sid: prefix, parentSid: "", type: "popup", url: null, waiting: false, domains: r })));
    } catch (e) { emit("rs.target", { sid: prefix, parentSid: "", type: "popup", error: e.message }); }
  });

  // Console messages (all worlds): raw text secret-scanned; stored guarded and truncated.
  // Electron >= 35 passes one details object (level as a string); the old
  // positional arguments are deprecated. Both forms are accepted; levels are
  // normalized to the numeric scale the collectors use (0..3).
  const LEVEL_NUM = { verbose: 0, debug: 0, info: 1, log: 1, warning: 2, warn: 2, error: 3 };
  win.webContents.on("console-message", (details, legacyLevel, legacyMessage, legacyLine, legacySource) => {
    const d = details || {};
    const level = typeof d.level === "string" ? (LEVEL_NUM[d.level] != null ? LEVEL_NUM[d.level] : 1) : legacyLevel;
    const message = d.message != null ? d.message : legacyMessage;
    const line = d.lineNumber != null ? d.lineNumber : legacyLine;
    const sourceId = d.sourceId != null ? d.sourceId : legacySource;
    if (++consoleCount > MAX_CONSOLE) return;
    scanForSecrets(message, "[" + label + "] console message");
    // Page-authored text: session passes keep its length only (names cannot be
    // detected by pattern); guest passes keep the redacted text.
    emit("rs.console", { level, text: useSession ? "[text:len=" + String(message || "").length + "]" : redactFreeText(message, 160), textLength: String(message || "").length, source: sourceId ? redactUrl(sourceId) : null, line });
  });

  // Mutation-timeline observer: injected as soon as the main frame commits.
  win.webContents.on("did-navigate", (_e, url) => {
    if (!/^https?:/i.test(url)) return;
    win.webContents.executeJavaScriptInIsolatedWorld(OBSERVER_WORLD_ID, [{ code: OBSERVER_SOURCE }], false).catch(() => {});
    // Chromium reports DOMStorage changes only for storage areas DevTools is
    // tracking: start tracking both areas of the committed origin (the item
    // values returned here are discarded, never journaled).
    if (attached && mainFrameId) {
      (async () => {
        const sk = await storageKeyOf(mux, mainFrameId, 2000);
        if (!sk || !sk.storageKey) return;
        for (const isLocalStorage of [true, false]) await mux.send("DOMStorage.getDOMStorageItems", { storageId: { storageKey: sk.storageKey, isLocalStorage } }, { timeoutMs: 2000 });
      })().catch(() => {});
    }
  });

  // Load about:blank FIRST so a renderer exists before CDP domains are enabled.
  try { await loadWithTimeout(win, "about:blank", 8000); } catch (e) {}
  // Warm up the hidden window's display surface so the first screenshot works.
  if (caps.screenshots !== false) { try { await withTimeout(win.webContents.capturePage(undefined, { stayHidden: true }), 3000, null); } catch (e) {} }

  mux = new CdpMux(win.webContents);
  try { mux.attach(); attached = true; step("debugger", "ok"); }
  catch (e) { step("debugger", "failed: " + e.message); ctx.progress("Debugger attach failed: " + e.message, "warn"); }

  if (attached) {
    attachMux(mux, "");
    const dres = await enableAll(routes.get(""), "page");
    step("network", dres["Network.enable"]);
    step("page", dres["Page.enable"]);
    step("domains", Object.values(dres).every((v) => v === "ok") ? "ok" : "partial", dres);
    if (spec.scriptsDisabled) step("scriptsDisabled", cdpStatus(await mux.send("Emulation.setScriptExecutionDisabled", { value: true }, { timeoutMs: 3000 })));
    // Capability probe: which optional CDP features this engine supports. A
    // missing method answers "'X' wasn't found"; an existing one rejects the
    // dummy argument. Features the engine lacks are NOT DETERMINED, never "none".
    const probe = async (name, method, params) => {
      const r = await mux.send(method, params, { timeoutMs: 2000 });
      const err = r && r.__error ? String(r.__error) : "";
      capabilities[name] = r && r.__timeout ? "timeout" : /wasn't found|not found.*method|Unknown method|is not supported/i.test(err) && err.indexOf(method) !== -1 ? "unsupported" : "ok";
    };
    await probe("streamResourceContent", "Network.streamResourceContent", { requestId: "rs-capability-probe" });
    await probe("deviceBoundSessions", "Network.enableDeviceBoundSessions", { enable: false });
    await probe("preload", "Preload.disable", {});
    await probe("storageKey", "Storage.getStorageKey", { frameId: "rs-capability-probe" });
    capabilities.durableBodies = caps.durableBodies !== false ? "requested" : "off";
    emit("rs.capabilities", { electron: process.versions.electron || null, chromium: process.versions.chrome || null, features: Object.assign({}, capabilities) });
    await mux.send("Network.enableReportingApi", { enable: true }, { timeoutMs: 3000 });
    await mux.send("ServiceWorker.enable", {}, { timeoutMs: 3000 });
    const tree = await mux.send("Page.getFrameTree", {}, { timeoutMs: 5000 });
    if (tree && tree.frameTree && tree.frameTree.frame) mainFrameId = tree.frameTree.frame.id;
    emit("rs.frameTree", { mainFrameId });

    if (!live && useSession && state && target) {
      const originEntry = (state.origins || []).find((o) => o.origin === target.origin);
      if (originEntry && (Object.keys(originEntry.localStorage || {}).length || Object.keys(originEntry.sessionStorage || {}).length)) {
        const seed = "(() => { try { if (location.origin !== " + JSON.stringify(target.origin) + ") return;" +
          " if (sessionStorage.getItem('__rs_seeded')) return; sessionStorage.setItem('__rs_seeded','1');" +
          " const ls = " + JSON.stringify(originEntry.localStorage || {}) + "; for (const k in ls) try { localStorage.setItem(k, ls[k]); } catch(e){}" +
          " const ss = " + JSON.stringify(originEntry.sessionStorage || {}) + "; for (const k in ss) try { sessionStorage.setItem(k, ss[k]); } catch(e){} } catch(e){} })();\n//# sourceURL=__rs_scanner__/storage-seed.js";
        const r = await mux.send("Page.addScriptToEvaluateOnNewDocument", { source: seed });
        step("storageSeed", cdpStatus(r), { origin: target.origin, keys: Object.keys(originEntry.localStorage || {}).length + Object.keys(originEntry.sessionStorage || {}).length });
      } else step("storageSeed", "not applicable", { reason: "no saved storage for " + (target && target.origin) });
    }
  }

  // DOMDebugger.getEventListeners on sensitive inputs, forms, document and
  // window. Elements are found with CDP DOM queries (no page JavaScript is
  // involved, so the page cannot hide or fake them) and resolved into the
  // main world, the only world whose listeners DevTools reports. Handlers are
  // mapped to script URLs.
  const sensitiveListeners = async () => {
    const doc = await mux.send("DOM.getDocument", { depth: 0 }, { timeoutMs: 3000 });
    if (!doc || !doc.root) return { ok: false, error: "DOM.getDocument failed" };
    const sel = 'input[autocomplete^="cc-"], input[type=password], input[type=email], input[name*=card i], input[name*=cvc i], input[name*=cvv i], form';
    const q = await mux.send("DOM.querySelectorAll", { nodeId: doc.root.nodeId, selector: sel }, { timeoutMs: 3000 });
    const objs = [];
    const rd = await mux.send("DOM.resolveNode", { nodeId: doc.root.nodeId, objectGroup: "rs-listeners" }, { timeoutMs: 3000 });
    if (rd && rd.object) objs.push({ label: "document", objectId: rd.object.objectId });
    const wv = await mux.send("Runtime.evaluate", { expression: "window", objectGroup: "rs-listeners", returnByValue: false }, { timeoutMs: 3000 });
    if (wv && wv.result && wv.result.objectId) objs.push({ label: "window", objectId: wv.result.objectId });
    for (const nodeId of ((q && q.nodeIds) || []).slice(0, 24)) {
      const r = await mux.send("DOM.resolveNode", { nodeId, objectGroup: "rs-listeners" }, { timeoutMs: 3000 });
      if (r && r.object) objs.push({ label: String(r.object.description || r.object.className || "element").replace(/#[^.\s]*/, "").slice(0, 60), objectId: r.object.objectId });
    }
    const sc = collectors.find((c) => c.name === "scripts");
    const targets = [];
    for (const o of objs) {
      const ls = await mux.send("DOMDebugger.getEventListeners", { objectId: o.objectId, depth: 1, pierce: false }, { timeoutMs: 3000 });
      const list = ((ls && ls.listeners) || []).slice(0, 60).map((l) => { const url = sc ? sc.urlOf("", l.scriptId) : null; return { type: l.type, capture: !!l.useCapture, script: url ? redactUrl(url) : url === "" ? "(inline / eval)" : "(unknown script)" }; });
      targets.push({ target: o.label, listeners: list });
    }
    await mux.send("Runtime.releaseObjectGroup", { objectGroup: "rs-listeners" }, { timeoutMs: 2000 });
    return { ok: true, targets };
  };

  // Screenshots of logged-in pages can show names, e-mails and account data:
  // off by default in session passes (caps.sessionScreenshots opts in, and
  // then the image is pixelated to 160 px so text cannot be read).
  const sessionShots = !!useSession && caps.sessionScreenshots === true;
  const shoot = async (when) => {
    if (!attached || caps.screenshots === false) return;
    if (useSession && !sessionShots) { emit("rs.screenshot", { when, ok: false, skipped: true, error: "not taken: session pass (screenshots of logged-in pages are off by default)" }); return; }
    // 320 px wide JPEG of the viewport: shows layout, overlays and walls; text
    // is not legible. Electron's capturePage() is used instead of CDP
    // Page.captureScreenshot, whose clip/scale path can abort the Electron 28
    // main process (SIGTRAP) on some pages.
    let img = null, err = null;
    // Offscreen windows: take the next painted frame (invalidate forces a full
    // repaint). capturePage() on an offscreen window intermittently never
    // resolves on Electron 28; it remains the fallback.
    const offscreen = !recordMode && caps.offscreen !== false;
    if (offscreen) {
      img = await new Promise((resolve) => {
        let t = null;
        const onPaint = (_e, _dirty, image) => { cleanup(); resolve(image && !image.isEmpty() ? image : null); };
        function cleanup() { clearTimeout(t); try { win.webContents.removeListener("paint", onPaint); } catch (e) {} }
        t = setTimeout(() => { cleanup(); resolve(null); }, 3000);
        win.webContents.on("paint", onPaint);
        try { win.webContents.invalidate(); } catch (e) { cleanup(); resolve(null); }
      });
    }
    // A hidden window may not have a display surface yet: invalidate and retry.
    for (let k = 0; k < 3 && (!img || img.isEmpty()); k++) {
      if (k) { try { win.webContents.invalidate(); } catch (e) {} await new Promise((r) => setTimeout(r, 250 * k)); }
      try { img = await withTimeout(win.webContents.capturePage(undefined, { stayHidden: true }), 5000, null); err = null; } catch (e) { err = e.message; img = null; }
    }
    if (!img || img.isEmpty()) { emit("rs.screenshot", { when, ok: false, error: err || (img ? "empty image" : "timeout") }); return; }
    const small = sessionShots ? img.resize({ width: 32, quality: "good" }).resize({ width: 160, quality: "good" }) : img.resize({ width: 320, quality: "good" });
    const buf = small.toJPEG(40);
    const size = small.getSize();
    const sha = crypto.createHash("sha256").update(buf).digest("hex");
    try { const dir = path.join(ctx.storeRoot, "shots"); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, sha + ".jpg"), buf); } catch (e) {}
    emit("rs.screenshot", { when, ok: true, sha256: sha, bytes: buf.length, width: size.width, height: size.height });
  };

  // Per-step analysis (each load, and each recorded step): body sweep, DOM
  // scan, globals probe, text blocks, vendor probes, listeners (first step),
  // mutation timeline and a value-free storage snapshot.
  const analyzeStep = async (i, sfx) => {
    // Body sweep: responses whose loadingFinished never arrived.
    net.mergeExtraInfo();
    let unfinished = 0;
    for (const rec of net.requests.values()) {
      const bs = bodyState.get(rec.requestId) || {};
      if (bs.queued || rec.failed || /^(eventsource|websocket)$/.test(rec.resourceType)) continue;
      if (bs.deferred) { queueBody(rec, "sweep"); continue; }
      if (rec.status != null && !rec.finished) { unfinished++; queueBody(rec, "sweep"); }
    }
    emit("rs.sweep", { unfinished, step: i });

    // Structural DOM scan (isolated world) + page-world globals probe.
    ctx.phase && ctx.phase(label, i, "analyze page", "running");
    let dom = null;
    try {
      if (fault("domscan")) dom = { ok: false, errors: ["injected fault"] };
      else dom = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: DOMSCAN_SOURCE }], false), caps.domscanTimeoutMs, { ok: false, errors: ["domscan timeout"], timedOut: true });
    } catch (e) { dom = { ok: false, errors: ["domscan failed: " + e.message] }; }
    if (dom && dom.ok) {
      const g = await withTimeout(win.webContents.executeJavaScript(GLOBALS_PROBE_SOURCE, false).catch(() => null), 4000, null);
      if (g && Array.isArray(g.frameworks)) {
        // Page-world globals are reported by the page itself (spoofable): kept
        // apart from the isolated-world fingerprints, never merged into them.
        dom.pageGlobals = { frameworks: g.frameworks.slice(0, 40), hydration: (g.hydration || []).slice(0, 20), webpack: !!g.webpack, dataLayer: g.dataLayer };
        dom.frameworksPageReported = g.frameworks.slice(0, 40).filter((x) => !(dom.frameworks || []).includes(x));
      }
      step("globalsProbe" + sfx, g ? "ok" : "failed: no result");
    }
    const domStatus = dom && dom.ok ? "ok" : (dom && dom.timedOut ? "timeout" : "failed: " + ((dom && dom.errors && dom.errors[0]) || "unknown"));
    if (dom) {
      if (i === 1) {
        for (const sc of dom.inlineScripts || []) scanForSecrets(sc.content, "[" + label + "] inline <script> #" + sc.index, /json/i.test(sc.type || "") ? "json" : "js");
        for (const e of dom.storageValues || []) { scanForSecrets(e.value, "[" + label + "] " + e.kind + "[" + e.key + "]", "storage"); addOwn(e.value, e.kind + "[" + String(e.key).slice(0, 80) + "]"); }
        for (const ref of dom.inlineSourceMaps || []) {
          if (/^data:/i.test(ref)) continue;
          try { mapRefs.push({ requestId: null, ref: new URL(ref, (dom.location && dom.location.href) || targetUrl).href, via: "inline script", from: redactUrl((dom.location && dom.location.href) || targetUrl) }); } catch (e) {}
        }
      }
      emit("rs.dom", { step: i, result: redactDomResult(dom, { session: !!useSession }) });
    }
    step("domscan" + sfx, domStatus);
    dom = null;

    // Article text blocks with per-block visibility: reduced at once to
    // counts (journaled) + keyed shingles (memory only). Text is dropped.
    if (!fault("domscan")) {
      let tb = null;
      try { tb = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: TEXTBLOCKS_SOURCE }], false), caps.domscanTimeoutMs, null); } catch (e) { tb = { ok: false, errors: [e.message] }; }
      const red = await ctx.pool.run({ op: "blocks", blocks: tb || { ok: false, errors: ["text block scan timeout"] }, contentKey: ctx.contentKey });
      tb = null;
      if (red && red.mem) textMem.loads.push(Object.assign(red.mem, { step: i }));
      const tc = (red && red.content) || { ok: false, errors: [(red && red.error) || "reduction failed"] };
      emit("rs.text", Object.assign({ step: i }, tc));
      step("textBlocks" + sfx, tc.ok ? "ok" : "failed: " + ((tc.errors && tc.errors[0]) || "unknown"));
      const vd = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: vendorDomSource(VENDOR_SELECTORS) }], false).catch(() => null), 4000, null);
      const vg = spec.scriptsDisabled ? null : await withTimeout(win.webContents.executeJavaScript(vendorGlobalsSource(VENDOR_GLOBALS), false).catch(() => null), 4000, null);
      emit("rs.vendor", { step: i, dom: vd, globals: vg, domOk: !!vd, globalsOk: Array.isArray(vg) });
    }

    // Links on the page (opt-in crawl frontier): raw hrefs kept in memory, count journaled.
    if (i === 1 && spec.collectLinks && !fault("domscan")) {
      const l = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: require("./crawl").LINKS_SOURCE }], false).catch(() => null), 4000, null);
      rawLinks = Array.isArray(l) ? l : [];
      emit("rs.links", { count: rawLinks.length });
    }

    // Event listeners on sensitive inputs, forms, document and window (load 1).
    if (i === 1 && attached && mainFrameId && !fault("domscan")) {
      try { emit("rs.listeners", await sensitiveListeners()); } catch (e) { emit("rs.listeners", { ok: false, error: e.message }); }
    }

    // Mutation timeline of this load (the observer is re-injected per document).
    if (attached) {
      const obs = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(OBSERVER_WORLD_ID, [{ code: OBSERVER_READ_SOURCE }], false).catch(() => null), 4000, null);
      emit("rs.mutations", obs ? { step: i, ok: true, t0: obs.t0, events: obs.events, dropped: obs.dropped, locked: obs.locked } : { step: i, ok: false });
      step("mutationTimeline" + sfx, obs ? "ok" : "failed: observer not readable");
    }

    // Value-free storage snapshot (meter observation across loads): shapes,
    // lengths and keyed fingerprints; short numbers are kept so counters stay
    // visible. Raw values never leave this function.
    const snap = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: STORAGE_READ_SOURCE }], false).catch(() => null), 4000, null);
    let jar = []; try { jar = await ses.cookies.get({}); } catch (e) {}
    emit("rs.storageSnapshot", {
      step: i,
      items: snap ? snap.filter((x) => !/^__rs_/.test(String(x.key))).map((x) => { addOwn(x.value, x.area + "[" + String(x.key).slice(0, 80) + "]"); return reduceValue({ area: x.area, key: safeKeyName(x.key) }, x.value); }) : null,
      cookies: jar.slice(0, 300).map((c) => reduceValue({ name: String(c.name).slice(0, 128), domain: c.domain, httpOnly: !!c.httpOnly }, c.value)),
    });
  };

  // ---- loads 1..N in the same partition (meters accumulate) ----------------
  // Every load: navigate, settle, body sweep, DOM scan, mutation timeline and a
  // value-free storage snapshot. Step names carry "#n" from the second load.
  const loads = Math.max(1, spec.loads || 1);
  const passStart = Date.now();
  const overDeadline = () => caps.passDeadlineMs && Date.now() - passStart > caps.passDeadlineMs;
  const stop = () => (ctx.signal && ctx.signal.aborted) || overDeadline();
  let loadsDone = 0;
  const rec0 = spec.record || null;
  for (let i = 1; i <= (rec0 ? 0 : loads); i++) {
    const sfx = i === 1 ? "" : "#" + i;
    if (stop()) { step("load" + sfx, ctx.signal && ctx.signal.aborted ? "cancelled" : "skipped", { reason: ctx.signal && ctx.signal.aborted ? "scan cancelled" : "pass deadline reached" }); break; }
    if (i > 1 && spec.betweenLoadsMs) await new Promise((r) => setTimeout(r, spec.betweenLoadsMs));
    ctx.phase && ctx.phase(label, i, "navigate", "running");
    emit("rs.load.start", { step: i });
    const navI = await loadWithTimeout(win, targetUrl, caps.navTimeoutMs);
    if (i === 1) nav = navI;
    step("navigation" + sfx, navI.timedOut ? "timeout" : navI.ok ? "ok" : "failed: " + navI.error);
    if (i === 1) await shoot("load");
    ctx.phase && ctx.phase(label, i, "settle", "running");
    const s = await settle({
      activity: (now, idle, ll) => net.activity(now, idle, ll), lastActivity: () => net.state.lastActivity,
      maxMs: caps.settleMaxMs, idleMs: caps.settleIdleMs, minDwellMs: caps.minDwellMs, longLivedMs: caps.longLivedMs, signal: ctx.signal,
    });
    step("settle" + sfx, s.status === "idle" ? "ok" : s.status === "cancelled" ? "cancelled" : "timeout", { waitedMs: s.waitedMs, pendingAtEnd: s.pendingAtEnd, longLived: s.longLived });
    if (i === 1 || i === loads) await shoot(i === 1 ? "settled" : "settled#" + i);

    await analyzeStep(i, sfx);
    loadsDone = i;
    ctx.phase && ctx.phase(label, i, "load", "done");
  }
  if (rec0) {
    // ---- Record Flow: the operator drives a visible window; the tool never
    // clicks or types. Every main-frame navigation cuts a step automatically;
    // Mark step / Snapshot now cut a step on demand; Stop & analyze (or the
    // window being closed, or the time cap) ends the recording.
    const actions = [];
    let wake = null;
    const push = (a) => { actions.push(a); if (wake) { const w = wake; wake = null; w(); } };
    const ctl = rec0.controller;
    if (ctl && ctl.on) ctl.on("action", push);
    let started = false;
    const onNav = (_e, url, isInPlace, isMainFrame) => { if (started && isMainFrame && !isInPlace && /^https?:/i.test(url)) push({ type: "navigation", url }); };
    win.webContents.on("did-start-navigation", onNav);
    // SPA route changes (history.pushState) become soft steps: they cut the
    // request attribution but skip the heavy per-step analysis.
    const onSpa = (_e, url, isMainFrame) => { if (started && isMainFrame && /^https?:/i.test(url)) push({ type: "spa", url }); };
    win.webContents.on("did-navigate-in-page", onSpa);
    let lastPath = (() => { try { return new URL(targetUrl).pathname; } catch (e) { return null; } })();
    const onClose = (e) => { if (!stopped) { e.preventDefault(); push({ type: "stop", reason: "recording window closed" }); } };
    let stopped = false;
    win.on("close", onClose);
    const maxMs = rec0.maxMs || 30 * 60 * 1000;
    const t0 = Date.now();
    let i = 1;
    ctx.phase && ctx.phase(label, 1, "navigate", "running");
    emit("rs.load.start", { step: 1 });
    emit("rs.recordStep", { step: 1, via: "start", url: redactUrl(targetUrl) });
    nav = await loadWithTimeout(win, targetUrl, caps.navTimeoutMs);
    step("navigation", nav.timedOut ? "timeout" : nav.ok ? "ok" : "failed: " + nav.error);
    // From here on every main-frame navigation is queued as a step, also
    // while step 1 is still being analyzed.
    started = true;
    const shortSettle = () => settle({ activity: (now, idle, ll) => net.activity(now, idle, ll), lastActivity: () => net.state.lastActivity, maxMs: 8000, idleMs: 1200, minDwellMs: 600, longLivedMs: caps.longLivedMs, signal: ctx.signal });
    await shortSettle();
    await shoot("load");
    await analyzeStep(1, "");
    loadsDone = 1;
    ctx.progress("Recording: navigate, log in, open pricing / checkout / account pages yourself. Use Mark step, Snapshot now, then Stop & analyze.", "info");
    let stopReason = null;
    while (!stopReason) {
      if (ctx.signal && ctx.signal.aborted) { stopReason = "scan cancelled"; break; }
      if (Date.now() - t0 > maxMs) { stopReason = "time cap (" + Math.round(maxMs / 60000) + " min) reached"; break; }
      if (!actions.length) await new Promise((r) => { wake = r; setTimeout(r, Math.min(1000, Math.max(0, maxMs - (Date.now() - t0)))); });
      const a = actions.shift();
      if (!a) continue;
      if (a.type === "stop") { stopReason = a.reason || "stopped by the operator"; break; }
      if (a.type === "navigation") { await new Promise((r) => setTimeout(r, 300)); if (actions.some((x) => x.type === "navigation")) continue; }
      if (a.type === "spa") {
        let p = null; try { p = new URL(a.url).pathname; } catch (e) {}
        // Query / hash-only changes and repeats of the current route are not steps.
        if (!p || p === lastPath || actions.some((x) => x.type === "spa" || x.type === "navigation")) continue;
        lastPath = p;
        i++;
        emit("rs.load.start", { step: i, soft: true });
        emit("rs.recordStep", { step: i, via: "spa", soft: true, url: redactUrl(a.url) });
        loadsDone = i;
        continue;
      }
      try { lastPath = new URL(win.webContents.getURL() || "").pathname; } catch (e) {}
      i++;
      const sfx = "#" + i;
      emit("rs.load.start", { step: i });
      emit("rs.recordStep", { step: i, via: a.type, label: a.label ? String(a.label).slice(0, 80) : null, url: redactUrl(win.webContents.getURL() || "") });
      ctx.phase && ctx.phase(label, i, a.type, "running");
      await shortSettle();
      if (a.type === "snapshot" || a.type === "mark") await shoot("step" + sfx);
      await analyzeStep(i, sfx);
      loadsDone = i;
      ctx.phase && ctx.phase(label, i, "step", "done");
    }
    stopped = true;
    try { win.webContents.removeListener("did-start-navigation", onNav); win.webContents.removeListener("did-navigate-in-page", onSpa); win.removeListener("close", onClose); } catch (e) {}
    if (ctl && ctl.removeListener) ctl.removeListener("action", push);
    step("recording", "ok", { steps: loadsDone, stoppedBy: stopReason, minutes: Math.round((Date.now() - t0) / 6000) / 10 });
    ctx.progress("Recording stopped (" + stopReason + "): " + loadsDone + " step(s). Analyzing...", "info");
  } else step("loads", loadsDone === loads ? "ok" : "partial", { requested: loads, completed: loadsDone });

  // ---- sub-frame DOM scans (same-process and out-of-process frames) ---------
  if (attached && !fault("domscan")) {
    let scanned = 0, failed = 0;
    // Out-of-process frames appear in their parent's tree AND as the root of
    // their own target: keep one job per frame id, preferring the owning route.
    const byFrame = new Map();
    for (const [sid, route] of Array.from(routes.entries())) {
      if (!(route.type === "page" || route.type === "iframe" || route.type === "popup")) continue;
      const tree = await route.mux.send("Page.getFrameTree", {}, { sessionId: route.cdpSid, timeoutMs: 3000 });
      const walk = (node, isRoot) => {
        if (!node) return; const f = node.frame;
        if (f && !(sid === "" && f.id === mainFrameId)) {
          const owned = isRoot && sid !== "";
          const prev = byFrame.get(f.id);
          if (!prev || (owned && !prev.owned)) byFrame.set(f.id, { sid, route, frame: f, owned });
        }
        for (const c of node.childFrames || []) walk(c, false);
      };
      if (tree && tree.frameTree) walk(tree.frameTree, true);
    }
    const httpJobs = Array.from(byFrame.values()).filter((j) => /^https?:/i.test(j.frame.url || ""));
    if (httpJobs.length > MAX_FRAME_SCANS) capHit("sub-frame DOM scans", MAX_FRAME_SCANS, httpJobs.length - MAX_FRAME_SCANS);
    for (const job of httpJobs.slice(0, MAX_FRAME_SCANS)) {
      const w = await job.route.mux.send("Page.createIsolatedWorld", { frameId: job.frame.id, worldName: "rs_scan" }, { sessionId: job.route.cdpSid, timeoutMs: 3000 });
      if (!w || !w.executionContextId) { failed++; continue; }
      const r = await job.route.mux.send("Runtime.evaluate", { contextId: w.executionContextId, expression: DOMSCAN_SOURCE, returnByValue: true }, { sessionId: job.route.cdpSid, timeoutMs: caps.domscanTimeoutMs });
      const fd = r && r.result && r.result.value;
      if (!fd || !fd.ok) { failed++; continue; }
      scanned++;
      for (const sc of fd.inlineScripts || []) scanForSecrets(sc.content, "[" + label + "] frame " + redactUrl(job.frame.url) + " inline <script> #" + sc.index, /json/i.test(sc.type || "") ? "json" : "js");
      for (const e of fd.storageValues || []) scanForSecrets(e.value, "[" + label + "] frame " + redactUrl(job.frame.url) + " " + e.kind + "[" + e.key + "]", "storage");
      emit("rs.frameDom", { sid: job.sid, frameId: job.frame.id, url: redactUrl(job.frame.url), crossProcess: job.sid !== "", result: redactDomResult(fd, { session: !!useSession }) });
    }
    step("frameScans", failed ? "partial" : "ok", { frames: httpJobs.length, scanned, failed, cap: MAX_FRAME_SCANS });
  }

  // ---- mutation timeline, script sources, storage inventory, cookies --------
  if (attached) {
    if (scriptsMode === "source") {
      const sc = collectors.find((c) => c.name === "scripts");
      const list = sc ? sc.pendingSources() : [];
      let fetched = 0, bytes = 0;
      if (list.length > (caps.maxScriptSources || 200)) capHit("script sources fetched", caps.maxScriptSources || 200, list.length - (caps.maxScriptSources || 200));
      for (const item of list.slice(0, caps.maxScriptSources || 200)) {
        const route = routes.get(item.sid || "");
        if (!route || bytes > (caps.maxScriptSourceBytes || 20e6)) break;
        const r = await route.mux.send("Debugger.getScriptSource", { scriptId: item.scriptId }, { sessionId: route.cdpSid, timeoutMs: 5000 });
        if (!r || r.scriptSource == null) continue;
        bytes += r.scriptSource.length; fetched++;
        const res = await ctx.pool.run({ op: "body", text: r.scriptSource, label: "[" + label + "] script #" + item.scriptId + " " + (item.url || "(no url: eval/inline)"), mime: "application/javascript", url: item.url || "", kind: "body", storeRoot: ctx.storeRoot });
        if (res && !res.error) {
          emit("rs.scriptSource", { scriptId: item.scriptId, sid: item.sid, sha256: res.sha256, size: res.size, stored: !!res.stored });
          if (res.static && !res.static.error) emit("rs.static", { source: "[" + label + "] script #" + item.scriptId + " " + redactUrl(item.url || "(eval/inline)"), static: redactStatic(res.static) });
          if (res.hits && res.hits.length) emit("rs.secrets", { source: "[" + label + "] script #" + item.scriptId + " " + (item.url || "(eval/inline)"), hits: res.hits.map((h) => Object.assign(h, { pass: label })) });
        }
      }
      step("scriptSources", "ok", { fetched, bytes });
    }

    // Storage inventory (names only).
    const inv = { indexedDB: [], cacheStorage: [], storageKey: null, errors: [] };
    if (mainFrameId) {
      const sk = await storageKeyOf(mux, mainFrameId, 3000);
      if (sk && sk.storageKey) {
        inv.storageKey = redactUrl(String(sk.storageKey).replace(/\/$/, ""));
        await mux.send("IndexedDB.enable", {}, { timeoutMs: 3000 });
        const idb = await mux.send("IndexedDB.requestDatabaseNames", { storageKey: sk.storageKey }, { timeoutMs: 3000 });
        if (idb && idb.databaseNames) inv.indexedDB = idb.databaseNames.slice(0, 50).map((n) => String(n).slice(0, 100)); else inv.errors.push("indexedDB: " + cdpStatus(idb));
        const cs = await mux.send("CacheStorage.requestCacheNames", { storageKey: sk.storageKey }, { timeoutMs: 3000 });
        if (cs && cs.caches) inv.cacheStorage = cs.caches.slice(0, 50).map((c) => String(c.cacheName).slice(0, 100)); else inv.errors.push("cacheStorage: " + cdpStatus(cs));
      } else inv.errors.push("storage key: " + cdpStatus(sk));
    }
    emit("rs.storageInventory", inv);
    step("storageInventory", inv.errors.length ? "partial" : "ok", { errors: inv.errors.length });

    // Full cookie dump (names + attributes, never values). Electron's cookie
    // store is authoritative for the partition (incl. hostOnly); CDP adds size,
    // partition key and source scheme where it can.
    let jar = null, via = "session.cookies";
    try { jar = await ses.cookies.get({}); } catch (e) { jar = null; }
    // Storage.getCookies (Network.getAllCookies is deprecated; kept as fallback).
    let cdpJar = await mux.send("Storage.getCookies", {}, { timeoutMs: 4000 });
    if (!cdpJar || !Array.isArray(cdpJar.cookies) || !cdpJar.cookies.length) cdpJar = await mux.send("Network.getAllCookies", {}, { timeoutMs: 4000 });
    const extra = new Map(((cdpJar && cdpJar.cookies) || []).map((c) => [c.name + "|" + c.domain + "|" + c.path, c]));
    if (!jar && cdpJar && Array.isArray(cdpJar.cookies)) { jar = cdpJar.cookies; via = "CDP"; }
    for (const c of jar || []) { addOwn(c.value, "cookie " + String(c.name).slice(0, 80) + (c.httpOnly ? " (HttpOnly)" : " (readable by page scripts)")); try { if (/%[0-9A-F]{2}/i.test(c.value)) addOwn(decodeURIComponent(c.value), "cookie " + String(c.name).slice(0, 80)); } catch (e) {} }
    if (jar) {
      emit("rs.cookies", { via: via + (extra.size ? " + CDP attributes" : ""), cookies: jar.slice(0, 500).map((c) => {
        const x = extra.get(c.name + "|" + c.domain + "|" + c.path) || {};
        const pk = x.partitionKey || c.partitionKey;
        return {
          name: String(c.name).slice(0, 128), domain: c.domain, path: c.path, secure: !!c.secure, httpOnly: !!c.httpOnly,
          sameSite: c.sameSite || x.sameSite || null, session: !!c.session, expires: c.expirationDate || c.expires || x.expires || null,
          size: x.size || (String(c.name).length + String(c.value || "").length), priority: x.priority || null, sourceScheme: x.sourceScheme || null,
          partitionKey: pk ? (typeof pk === "string" ? redactUrl(pk) : redactUrl(pk.topLevelSite || "")) : null,
          hostOnly: c.hostOnly != null ? !!c.hostOnly : !String(c.domain || "").startsWith("."), valueLength: String(c.value || "").length,
        };
      }) });
      step("cookieDump", "ok", { via, count: jar.length });
    } else step("cookieDump", "failed: no cookie source");
  }

  // Known-library "func" probes (retire.js): dotted property reads only.
  if (attached && !spec.scriptsDisabled) {
    const lp = await withTimeout(win.webContents.executeJavaScript(libraryProbeSource(), false).catch(() => null), 4000, null);
    if (Array.isArray(lp)) emit("rs.libProbe", { libs: lp.slice(0, 60) });
  }

  // ---- drain, unload hop (beacons), drain again ------------------------------
  for (const [k, fb] of frameBatches) flushFrames(k, k.includes("|") ? k.split("|")[0] : "");
  // Streams that never finished (long-lived SSE, subscriptions): what was
  // received so far is analyzed as an unfinished body.
  for (const [k, st] of streams) {
    if (st.done || !st.bytes) continue;
    const rec = net.requests.get(k);
    if (rec) { const bs = bodyState.get(rec.requestId) || {}; if (!bs.queued) { if (!rec.status) rec.status = 200; queueBody(rec, "stream (unfinished)"); } }
  }
  // Drain until no new work appears (body fetches can start more work) or
  // the deadline passes; whatever is abandoned is counted, never hidden.
  const drainUntil = async (deadlineMs) => {
    const end = Date.now() + deadlineMs;
    let seen = -1;
    while (seen !== pending.length && Date.now() < end) {
      seen = pending.length;
      const r = await withTimeout(Promise.allSettled(pending.slice()), Math.max(1, end - Date.now()), "timeout");
      if (r === "timeout") break;
    }
    return seen === pending.length && Date.now() <= end ? "ok" : "timeout";
  };
  let drained = await drainUntil(caps.bodyDrainMs);
  if (attached && caps.unloadHop !== false) {
    // Navigate away while still attached so pagehide/unload beacons (e.g.
    // "article viewed" meter pings) are captured.
    const hop = await loadWithTimeout(win, "about:blank", 3000);
    await new Promise((r) => setTimeout(r, 400));
    step("unloadHop", hop.timedOut ? "timeout" : hop.ok ? "ok" : "failed: " + hop.error);
    drained = (await drainUntil(4000)) === "ok" && drained === "ok" ? "ok" : "timeout";
  }
  const done = pendingDone;
  if (done < pending.length) capHit("unfinished capture work at pass end (abandoned)", caps.bodyDrainMs + " ms drain", pending.length - done);
  emit("rs.ownCreds", { fps: Array.from(ownCreds.entries()).map(([fp, where]) => ({ fp, where })) });
  const bstats = net.finalize().data.bodyStats;
  step("bodies", drained === "ok" ? (bstats.failed ? "partial" : "ok") : "timeout", Object.assign({}, bstats));

  // ---- backstops -------------------------------------------------------------
  tapRes = tap.stop();
  const rec = backstop.reconcile(tapRes, Array.from(rawUrl.entries()).map(([k, u]) => ({ method: rawMethod.get(k), rawUrl: u })));
  emit("rs.backstop", rec);
  step("backstop", rec.ok ? (rec.missingFromCdp ? "partial" : "ok") : "failed: " + rec.error, rec.ok ? { cdp: rec.cdpTotal, webRequest: rec.webRequestTotal, missingFromCdp: rec.missingFromCdp } : null);
  if (netlogHandle) {
    const nl = await backstop.stopNetLog(ses, netlogHandle);
    netlogDone = true;
    emit("rs.netlog", nl);
    step("netLog", nl.ok ? "ok" : "failed: " + (nl.error || "unknown"), nl.ok ? { requests: nl.requests, hosts: nl.hostCount } : null);
  }
  } catch (e) {
    // The pass failed part-way: everything captured so far is kept and the
    // pass is reported partial with the error (never silently "ok").
    passError = e;
    try { emit("rs.error", { where: "runPass", message: String(e && e.message || e).slice(0, 300) }); } catch (x) {}
  } finally {
    // Teardown, in order: charge guard -> webRequest tap -> net log ->
    // listeners -> windows -> debugger -> journal. Each step is isolated.
    try { if (guard) guard.uninstall(); } catch (e) {}
    try { if (tap && !tapRes) tap.stop(); } catch (e) {}
    try { if (netlogHandle && !netlogDone) await backstop.stopNetLog(ses, netlogHandle); } catch (e) {}
    try { if (onCookie) ses.cookies.removeListener("changed", onCookie); } catch (e) {}
    // A live (persistent) session partition keeps no HTTP cache of what the
    // scan loaded (article pages, API responses) on disk.
    if (live) { try { await withTimeout(ses.clearCache(), 5000, null); } catch (e) {} }
    for (const cw of childWindows) { try { cw.destroy(); } catch (e) {} }
    if (attached && mux) { try { await mux.send("Network.disable", {}, { timeoutMs: 4000 }); } catch (e) {} try { mux.detach(); } catch (e) {} }
    try { if (win) win.destroy(); } catch (e) {}
    try { emit("rs.caps", { caps: Array.from(capLedger.values()) }); } catch (e) {}
    try { emit("rs.pass.end", { label, navMs: Date.now() - navStarted, navOk: !!nav.ok, navTimedOut: !!nav.timedOut, navError: nav.ok ? null : nav.error || null, error: passError ? String(passError.message || passError).slice(0, 300) : null }); } catch (e) {}
  }
  const journalSummary = await journal.close();
  return { label, collectors: finalizeAll(collectors), journal: journalSummary, error: passError ? String(passError.message || passError) : null, raw: { mapRefs, rawUrl, text: textMem, chunks: rawChunks, links: rawLinks } };
}

module.exports = { runPass, loadWithTimeout, cleanUserAgent };
