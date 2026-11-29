"use strict";

// Collector registry. Collectors are pure reducers over redacted journal
// events: create() -> { name, onEvent(ev), finalize() -> { status, data } }.
// The registry is a static list (no dynamic loading).

const { createNetworkCollector } = require("./network");
const extras = require("./extras");

// Compact per-load DOM summary (for meter / wall changes across loads).
function summarizeDom(step, d) {
  if (!d) return { step, ok: false };
  const pw = d.paywall || {}, c = d.content || {}, au = (d.authUi && d.authUi.counts) || {};
  return { step, ok: !!d.ok, words: c.wordCountApprox || 0, textLength: c.bodyTextLength || 0, paragraphs: c.paragraphCount || 0,
    indicators: pw.totalIndicators || 0, overlays: pw.overlayElements || 0, blurred: pw.blurredElements || 0, clamped: pw.clampedElements || 0,
    logout: au.logout || 0, login: au.login || 0, subscribe: au.subscribe || 0, title: d.title || null };
}

// Pass bookkeeping: capture-step coverage, session restore, denied popups and
// the (redacted) DOM scan result.
function createPassCollector() {
  const steps = {};
  let label = null, url = null, restore = null, dom = null, end = null;
  const popups = [], permissions = [], downloads = [], domSteps = [];
  return {
    name: "pass",
    version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      switch (ev.m) {
        case "rs.pass.start": label = p.label; url = p.url; break;
        case "rs.step": steps[p.name] = Object.assign({ status: p.status }, p.detail || {}); break;
        case "rs.restore": restore = p.result; break;
        case "rs.popup": popups.push({ url: p.url, disposition: p.disposition, adopted: !!p.adopted, reason: p.reason || null }); break;
        case "rs.permission": if (permissions.length < 200) permissions.push({ kind: p.kind, permission: p.permission, origin: p.origin }); break;
        case "rs.download": downloads.push({ url: p.url, mime: p.mime, filename: p.filename }); break;
        case "rs.dom":
          if (!p.step || p.step === 1) dom = p.result;
          domSteps.push(summarizeDom(p.step || 1, p.result));
          break;
        case "rs.pass.end": end = { navOk: !!p.navOk, navTimedOut: !!p.navTimedOut, navError: p.navError || null, navMs: p.navMs }; break;
        default: break;
      }
    },
    finalize() {
      return { status: end ? "ok" : "partial", data: { label, url, coverage: { pass: label, steps }, sessionRestore: restore, popupsBlocked: popups, permissionsDenied: permissions, downloadsCancelled: downloads, dom, domSteps, end } };
    },
  };
}

// Secret hits recorded at ingest (already masked, contexts scrubbed).
function createSecretsCollector() {
  const hits = [];
  return {
    name: "secrets",
    version: 1,
    onEvent(ev) { if (ev.m === "rs.secrets" && Array.isArray(ev.p && ev.p.hits)) for (const h of ev.p.hits) hits.push(Object.assign({ evt: ev.seq }, h)); },
    finalize() { return { status: "ok", data: { hits } }; },
  };
}

const COLLECTORS = [
  { name: "network", create: (o) => createNetworkCollector(o) },
  { name: "pass", create: () => createPassCollector() },
  { name: "secrets", create: () => createSecretsCollector() },
  { name: "targets", create: () => extras.createTargetsCollector() },
  { name: "page", create: () => extras.createPageCollector() },
  { name: "diagnostics", create: () => extras.createDiagnosticsCollector() },
  { name: "storage", create: () => extras.createStorageCollector() },
  { name: "scripts", create: () => extras.createScriptsCollector() },
  { name: "extras", create: () => extras.createExtrasCollector() },
  { name: "content", create: () => extras.createContentCollector() },
];

function createCollectors(opts) {
  return COLLECTORS.map((c) => c.create(opts));
}

// Feed a whole journal through fresh collectors (used by replay and tests).
function reduceEvents(events, opts) {
  const cs = createCollectors(opts);
  for (const ev of events) for (const c of cs) c.onEvent(ev);
  return finalizeAll(cs);
}

function finalizeAll(cs) {
  const out = {};
  for (const c of cs) {
    try { out[c.name] = c.finalize(); }
    catch (e) { out[c.name] = { status: "failed", error: String(e.message), data: null }; }
  }
  return out;
}

module.exports = { COLLECTORS, createCollectors, reduceEvents, finalizeAll };
