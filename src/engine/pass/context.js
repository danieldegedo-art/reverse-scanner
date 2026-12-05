"use strict";

// Pass module: the pass context P (v3 M2 pass split). Everything one capture
// pass shares: identity, caps, journal, collectors, in-memory raw maps (never
// journaled), work in flight, budgets and the emit / step / cap helpers.
// Mutable state lives on P (P.win, P.mux, P.totalBodyBytes, ...); the other
// modules read the constant parts by destructuring.

const path = require("path");
const { Journal } = require("../../store/journal");
const { createCollectors } = require("../../collectors");
const { fingerprint } = require("../../analyzers/secrets/patterns");
const { redactStatic } = require("../pass-helpers");
const { redactUrl } = require("../../redact/mask");
const { session } = require("electron");
const { isWasmRec } = require("./shared");

function createPassContext(ctx, spec) {
  const P = { ctx, spec };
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
  // Binary API payloads (protobuf / gRPC-web / Connect / MessagePack / CBOR /
  // multipart). Captured as bytes for hashing and size now; the protocol
  // decoders (v3 M4) consume them in memory. Never stored.
  // Streaming responses read chunk by chunk with Network.streamResourceContent.
  // Which raw request URLs go to the worker's secret scan. Parameter NAMES are
  // tested on a parsed URL (linear); data:/blob: URLs are reported as a length
  // only and never scanned on the main thread (a quadratic regex over a 400 KB
  // data: URL froze the main process for 10 s).
  // Stock Chromium user agent: the app name/version and Electron tokens are
  // stripped (anti-bot and paywall vendors would see them otherwise).
  // Isolated-world read of both storage areas (raw values, reduced at once).
  //# sourceURL=__rs_scanner__/storage-read.js`;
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
  P.pendingDone = 0;
  const pushPending = pending.push.bind(pending);
  pending.push = (...ps) => pushPending(...ps.map((pr) => Promise.resolve(pr).then((v) => { P.pendingDone++; return v; }, (e) => { P.pendingDone++; throw e; })));
  const bodyState = new Map();
  const routes = new Map();
  // sid -> { mux, cdpSid, type }
  const wsFrameScans = new Map();
  // Raw frames per socket for the protocol decoders (memory only; flushed to
  // the worker in batches; decoder state per socket is value-free).
  const frameBatches = new Map();
  // key -> { frames: [], bytes, url, wsProtocol, state, decoded }
  const declaredByHost = new Map();
  // host -> Set of route templates the page declared
  const routeOfReq = new Map();
  // request key -> routes in force when it was sent
  const MAX_FRAMES_DECODED = 2000, FRAME_BATCH = 64;
  // Streamed response bodies (SSE, NDJSON, RSC Flight, multipart, grpc-web):
  // chunks held in memory only, bounded per stream and per pass, analyzed
  // like any other body when the stream ends (or at pass end, unfinished).
  const streams = new Map();
  // key -> { chunks: Buffer[], bytes, truncated, done }
  P.streamBytesTotal = 0;
  const capabilities = {};
  // Paywall text accounting, in memory only: keyed shingles per load (in-page
  // blocks) and per response body (documents, JSON). Dropped with the scan.
  const textMem = { loads: [], bodies: new Map() };
  P.totalBodyBytes = 0;
  // Code files read in this pass (raw URLs, memory only); upgrade-path pages
  // skip the code earlier passes of the scan already read.
  P.codeRead = new Set(spec.skipCodeAlreadyRead && ctx.codeReadScan ? ctx.codeReadScan : []);
  P.bodiesQueued = 0;
  P.consoleCount = 0;
  P.popupCount = 0;
  P.handlerErrors = 0;
  // Body budget: code (script / stylesheet) may use at most 40% of the bytes
  // and of the body count, so late API responses are not starved by bundles.
  const budget = { codeBytes: 0, codeCount: 0 };
  const isCodeBody = (rec) => /^(script|stylesheet)$/.test(rec.resourceType || "") || /(javascript|ecmascript|css)/i.test(rec.mimeType || "") || isWasmRec(rec);
  const childWindows = [];
  const keyOf = (sid, requestId) => (sid ? sid + "|" + requestId : requestId);
  // Live, value-free view of each load (the adaptive load policy reads it).
  P.liveSteps = { dom: {}, text: {}, mut: {}, snap: {} };
  const LIVE = { "rs.dom": "dom", "rs.text": "text", "rs.mutations": "mut", "rs.storageSnapshot": "snap" };
  const emit = (m, p, extra) => {
    const ev = Object.assign({ t: Date.now(), m, p }, extra || {});
    ev.seq = journal.append(ev);
    for (const c of collectors) { try { c.onEvent(ev); } catch (e) {} }
    if (LIVE[m] && p && !(extra && extra.sid)) P.liveSteps[LIVE[m]][p.step || 1] = m === "rs.dom" ? p.result : p;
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
  P.rawLinks = null;
  // Cap ledger: every limit that dropped data in this pass (journaled at the end).
  const capLedger = new Map();
  const capHit = (name, limit, n) => { const c = capLedger.get(name) || { name, limit, dropped: 0 }; c.dropped += n == null ? 1 : n; capLedger.set(name, c); };
  // Resources released in `finally`, whatever happens in between.
  P.tap = null;
  P.guard = null;
  P.netlogHandle = null;
  P.onCookie = null;
  P.win = null;
  P.mux = null;
  P.attached = false;
  P.mainFrameId = null;
  P.nav = { ok: false, error: "not started" };
  const navStarted = Date.now();
  P.passError = null;
  P.tapRes = null;
  P.netlogDone = false;
  emit("rs.pass.start", { label, url: redactUrl(targetUrl), useSession: !!useSession, live, role: spec.role || null });
  const ses = session.fromPartition(partition);
  return Object.assign(P, { label, partition, useSession, state, targetUrl, live, caps, target, journal, collectors, net, fault, rawUrl, rawMethod, mapRefs, pending, pushPending, bodyState, routes, wsFrameScans, frameBatches, declaredByHost, routeOfReq, MAX_FRAMES_DECODED, FRAME_BATCH, streams, capabilities, textMem, budget, isCodeBody, childWindows, keyOf, emit, sidExtra, step, scanForSecrets, ownCreds, addOwn, rawChunks, capLedger, capHit, navStarted, ses });
}

module.exports = { createPassContext };
