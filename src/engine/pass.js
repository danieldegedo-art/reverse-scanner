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
//
// Modules (src/engine/pass/, sharing one pass context P):
//   context    identity, caps, journal, collectors, raw maps, emit / step
//   targets    partition + window set-up, CDP attach of every target, hooks
//   ingest     raw CDP events: raw-value work -> redact -> journal -> collectors
//   bodies     response bodies: queue, fetch, analyze in the worker
//   probes     per-step analysis, screenshots, end-of-pass probes
//   record     loads 1..N, or the operator-driven Record Flow
//   teardown   drain, unload hop, backstops; release in order (finally)

const { finalizeAll } = require("../collectors");
const { createPassContext } = require("./pass/context");
const { createBodies } = require("./pass/bodies");
const { createIngest } = require("./pass/ingest");
const { createTargets, setupSession, installWindowHooks, attachPage } = require("./pass/targets");
const { createProbes, endOfPassProbes } = require("./pass/probes");
const { runSteps } = require("./pass/record");
const { drainAndReconcile, release } = require("./pass/teardown");
const { loadWithTimeout, cleanUserAgent } = require("./pass/shared");

async function runPass(ctx, spec) {
  const P = createPassContext(ctx, spec);
  Object.assign(P, createBodies(P), createIngest(P), createTargets(P), createProbes(P));
  const { collectors, emit, journal, label, mapRefs, rawChunks, rawUrl, textMem } = P;
  try {
    await setupSession(P);
    await installWindowHooks(P);
    await attachPage(P);
    await runSteps(P);
    await endOfPassProbes(P);
    await drainAndReconcile(P);
  } catch (e) {
    P.passError = e;
    try { emit("rs.error", { where: "runPass", message: String(e && e.message || e).slice(0, 300) }); } catch (x) {}
  } finally {
    await release(P);
  }
  // Code files this pass read: later upgrade-path pages do not read them again.
  if (P.codeRead) { ctx.codeReadScan = ctx.codeReadScan || new Set(); for (const k of P.codeRead) ctx.codeReadScan.add(k); }
  const journalSummary = await journal.close();
  return { label, collectors: finalizeAll(collectors), journal: journalSummary, error: P.passError ? String(P.passError.message || P.passError) : null, adaptiveStop: P.adaptiveStop || null, raw: { mapRefs, rawUrl, text: textMem, chunks: rawChunks, links: P.rawLinks, finalUrl: P.rawFinalUrl || null } };
}

module.exports = { runPass, loadWithTimeout, cleanUserAgent };
