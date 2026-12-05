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
  let label = null, url = null, restore = null, dom = null, end = null, role = null, caps = [], capabilities = null;
  const popups = [], permissions = [], downloads = [], domSteps = [], recordSteps = [], guardBlocks = [], adaptive = [];
  let guardState = null;
  return {
    name: "pass",
    version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      switch (ev.m) {
        case "rs.pass.start": label = p.label; url = p.url; role = p.role || null; break;
        case "rs.caps": caps = (p.caps || []).slice(0, 100); break;
        case "rs.capabilities": capabilities = p; break;
        case "rs.step": steps[p.name] = Object.assign({ status: p.status }, p.detail || {}); break;
        case "rs.restore": restore = p.result; break;
        case "rs.popup": popups.push({ url: p.url, disposition: p.disposition, adopted: !!p.adopted, reason: p.reason || null }); break;
        case "rs.permission": if (permissions.length < 200) permissions.push({ kind: p.kind, permission: p.permission, origin: p.origin }); break;
        case "rs.download": downloads.push({ url: p.url, mime: p.mime, filename: p.filename }); break;
        case "rs.dom":
          if (!p.step || p.step === 1) dom = p.result;
          domSteps.push(summarizeDom(p.step || 1, p.result));
          break;
        case "rs.adaptive": if (adaptive.length < 40) adaptive.push({ step: p.step, wall: !!p.wall, stop: !!p.stop, reason: p.reason || null, plain: p.plain || null, nextUrl: p.nextUrl || null, waitMs: p.waitMs || null }); break;
        case "rs.recordStep": recordSteps.push({ step: p.step, via: p.via, label: p.label || null, url: p.url || null, soft: !!p.soft }); break;
        case "rs.chargeGuard": if (guardBlocks.length < 200) guardBlocks.push({ rule: p.rule, method: p.method, url: p.url, resourceType: p.resourceType || null, evt: ev.seq }); break;
        case "rs.chargeGuardState": guardState = p; break;
        case "rs.pass.end": end = { navOk: !!p.navOk, navTimedOut: !!p.navTimedOut, navError: p.navError || null, navMs: p.navMs, error: p.error || null }; break;
        default: break;
      }
    },
    finalize() {
      return { status: end && !end.error ? "ok" : "partial", data: { label, url, role, caps, capabilities, coverage: { pass: label, steps }, sessionRestore: restore, popupsBlocked: popups, permissionsDenied: permissions, downloadsCancelled: downloads, dom, domSteps, end, recordSteps, adaptive, chargeGuard: guardState ? Object.assign({}, guardState, { blocks: guardBlocks }) : null } };
    },
  };
}

// Secret hits recorded at ingest (already masked, contexts scrubbed).
function createSecretsCollector() {
  const hits = [];
  const stats = { suppressed: 0, suppressedBy: {}, partialSources: 0, obfuscatorSources: 0, decodeOps: 0 };
  return {
    name: "secrets",
    version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      if (ev.m === "rs.secrets" && Array.isArray(p.hits)) for (const h of p.hits) hits.push(Object.assign({ evt: ev.seq }, h));
      const st = ev.m === "rs.secrets" || ev.m === "rs.secretStats" ? p.stats : ev.m === "rs.body" ? p.secretStats : null;
      if (st) {
        stats.suppressed += st.suppressed || 0;
        for (const [k, v] of Object.entries(st.suppressedBy || {})) stats.suppressedBy[k] = (stats.suppressedBy[k] || 0) + v;
        if (st.partial) stats.partialSources++;
        if (st.obfuscator) stats.obfuscatorSources++;
        stats.decodeOps += st.decodeOps || 0;
      }
    },
    finalize() { return { status: "ok", data: { hits, stats } }; },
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
  { name: "static", create: () => extras.createStaticCollector() },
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

module.exports = { COLLECTORS, createCollectors, reduceEvents, finalizeAll, summarizeDom };
