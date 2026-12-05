"use strict";

// Evidence assembly (pure).
//
// Live scans and the replay tool both build the bundle the same way:
//   scan journal events  -> reduceScanEvents()
//   pass journal events  -> collectors (src/collectors) -> passEvidence()
//   both                 -> assembleBundle()
// toLegacyData() adapts a bundle (+ analyzer facts) to the data shape the
// text report renders.

const { BUNDLE_SCHEMA } = require("./schema");

// Caps recorded by collectors as `array.dropped` (lost by JSON.stringify):
// surfaced here as ledger entries { name, kept, dropped }.
function collectorCaps(collectorsOut) {
  const out = [];
  const walk = (o, path, depth) => {
    if (!o || typeof o !== "object" || depth > 3) return;
    if (Array.isArray(o)) { if (typeof o.dropped === "number" && o.dropped > 0) out.push({ name: path, limit: o.length, dropped: o.dropped }); return; }
    for (const k of Object.keys(o)) walk(o[k], path ? path + "." + k : k, depth + 1);
  };
  for (const [name, c] of Object.entries(collectorsOut || {})) if (c && c.data) walk(c.data, name, 0);
  return out;
}

function passEvidence(label, collectorsOut, journalSummary) {
  const net = (collectorsOut.network && collectorsOut.network.data) || {};
  const ps = (collectorsOut.pass && collectorsOut.pass.data) || {};
  const sec = (collectorsOut.secrets && collectorsOut.secrets.data) || { hits: [] };
  const end = ps.end || {};
  const dom = ps.dom || null;
  const d = (name) => (collectorsOut[name] && collectorsOut[name].data) || {};
  const tg = d("targets"), pg = d("page"), dg = d("diagnostics"), stg = d("storage"), sc = d("scripts"), ex = d("extras"), ct = d("content"), stc = d("static");
  const reachable = !!(end.navOk && !end.navTimedOut && net.mainStatus != null);
  return {
    label,
    evidence: {
      ok: reachable, reachable, label,
      requestedUrl: ps.url || null,
      finalUrl: (dom && dom.location && dom.location.href) || net.mainFinalUrl || ps.url || null,
      status: net.mainStatus != null ? net.mainStatus : null,
      statusText: net.mainStatusText || null,
      loadError: end.navOk ? null : (end.navError || (ps.end ? null : "pass did not complete")),
      navTimedOut: !!end.navTimedOut,
      redirectChain: net.redirectChain || [],
      dom,
      requests: net.requests || [],
      bodyStats: net.bodyStats || {},
      popupsBlocked: ps.popupsBlocked || [],
      permissionsDenied: ps.permissionsDenied || [],
      downloadsCancelled: ps.downloadsCancelled || [],
      sessionRestore: ps.sessionRestore || null,
      secretHits: sec.hits || [],
      mainFrameId: net.mainFrameId || null,
      channels: net.channels || [],
      targets: tg.targets || [], targetsByType: tg.byType || {}, popups: tg.popups || [],
      frames: pg.frames || [], spaNavigations: pg.spaNavigations || [], clientRedirects: pg.clientRedirects || [], lifecycle: pg.lifecycle || [], dialogs: pg.dialogs || [], windowOpens: pg.windowOpens || [], frameDoms: pg.frameDoms || [],
      diagnostics: { issues: dg.issues || [], logs: dg.logs || { counts: {}, samples: [] }, console: dg.console || { counts: {}, samples: [], total: 0 }, reports: dg.reports || [] },
      storage: { snapshots: stg.snapshots || [], writes: stg.writes || [], keysWritten: stg.keysWritten || [], cookieChanges: stg.cookieChanges || [], cookieChangeCounts: stg.cookieChangeCounts || { set: 0, removed: 0 }, cookies: stg.cookies || null, cookiesVia: stg.cookiesVia || null, inventory: stg.inventory || null, serviceWorkers: stg.serviceWorkers || { registrations: [], versions: [] } },
      scripts: { list: sc.scripts || [], counts: sc.counts || {}, stylesheets: sc.stylesheets || [], stylesheetCounts: sc.stylesheetCounts || {} },
      backstop: ex.backstop || null, netlog: ex.netlog || null, mutations: ex.mutations || null, mutationsByLoad: ex.mutationsByLoad || [], screenshots: ex.screenshots || [], env: ex.env || null,
      text: ct.text || [], vendorProbe: ct.vendor || [], recordSteps: ps.recordSteps || [], chargeGuard: ps.chargeGuard || null,
      inlineStatic: stc.inline || [], ownCreds: stc.ownCreds || [], libProbe: stc.libProbe || [], secretStats: sec.stats || null,
      urlSignals: stc.urlSignals || [], listeners: stc.listeners || null,
      loads: (ps.domSteps || []).map((x) => Object.assign({}, x, { document: (net.documentsByLoad || {})[x.step] || null })),
      role: ps.role || null,
      capabilities: ps.capabilities || null,
      passError: end.error || null,
      capLedger: (ps.caps || []).concat(collectorCaps(collectorsOut)),
    },
    coverage: ps.coverage || { pass: label, steps: {} },
    collectors: Object.fromEntries(Object.entries(collectorsOut).map(([k, v]) => [k, { status: v.status, error: v.error || null }])),
    journal: journalSummary || { events: 0 },
  };
}

function reduceScanEvents(events) {
  const out = { meta: null, end: null, passes: [], sourceMaps: { results: [], overCap: 0, skippedThirdParty: [], error: null, hits: [] }, diagnostics: [], activeRequests: [], textOverlap: null, leakChannels: [], leakAlternates: null, chunks: [], chunkInfo: null, metadata: [], crawl: null };
  for (const ev of events || []) {
    const p = ev.p || {};
    switch (ev.m) {
      case "rs.scan.start": out.meta = p.meta; break;
      case "rs.scan.end": out.end = p; break;
      case "rs.pass.done": out.passes.push({ label: p.label, journal: p.journal }); break;
      case "rs.sourcemap": out.sourceMaps.results.push(p.entry); break;
      case "rs.sourcemap.info": Object.assign(out.sourceMaps, { overCap: p.overCap || 0, skippedThirdParty: p.skippedThirdParty || [], error: p.error || null }); break;
      case "rs.secrets": for (const h of p.hits || []) out.sourceMaps.hits.push(Object.assign({ evt: ev.seq, scanLevel: true }, h)); break;
      case "rs.diag": out.diagnostics.push(p.text); break;
      case "rs.active": out.activeRequests.push(Object.assign({}, p)); break;
      case "rs.activeDone": {
        // Tool requests are listed before they are sent; the outcome is merged in.
        const a = out.activeRequests.find((x) => x.id && x.id === p.id);
        if (a) Object.assign(a, { status: p.status != null ? p.status : null, bytes: p.bytes, error: p.error || null, truncated: !!p.truncated, redirects: (p.redirects || []).slice(0, 5), retryAfterMs: p.retryAfterMs != null ? p.retryAfterMs : null });
        break;
      }
      case "rs.textOverlap": out.textOverlap = p; break;
      case "rs.chunk": out.chunks.push(p); break;
      case "rs.metadata": out.metadata.push(p); break;
      case "rs.crawl": out.crawl = p; break;
      case "rs.chunk.info": out.chunkInfo = p; break;
      case "rs.leak": out.leakChannels.push(p); break;
      case "rs.leak.alternates": out.leakAlternates = p; break;
      default: break;
    }
  }
  return out;
}

function assembleBundle(scan, passes, extra) {
  const meta = scan.meta || {};
  const end = scan.end || {};
  const e = extra || {};
  return {
    schema: BUNDLE_SCHEMA,
    tool: meta.tool || { name: "reverse-scanner", version: "?" },
    scan: {
      id: meta.id, target: meta.target, startedAt: meta.startedAt, finishedAt: end.finishedAt || null,
      durationMs: end.durationMs != null ? end.durationMs : null, profile: meta.profile || "standard",
      sessionPresent: !!meta.sessionPresent, sessionInfo: meta.sessionInfo || null, caps: meta.caps || null, notes: end.notes || meta.notes || [],
      sessionApplied: false, // set below from the primary pass
      authorization: meta.authorization || null,
      fingerprints: meta.fingerprints || null,
      config: meta.config || null,
      sessions: meta.sessions || [],
      cancelled: !!end.cancelled,
      mode: (meta.config && meta.config.mode) || "scan",
    },
    passes,
    sourceMaps: scan.sourceMaps,
    activeRequests: scan.activeRequests,
    content: { overlap: scan.textOverlap || null, leakChannels: scan.leakChannels || [], alternates: scan.leakAlternates || null },
    chunks: { fetched: scan.chunks || [], info: scan.chunkInfo || null },
    metadata: scan.metadata || [],
    crawl: scan.crawl || null,
    diagnostics: scan.diagnostics.concat(e.diagnostics || []),
    facts: {},
    findings: [],
    runs: { collectors: passes.map((p) => ({ pass: p.label, collectors: p.collectors })), analyzers: [] },
    guard: e.guard || { hits: 0, byPattern: {} },
  };
}

function primaryOf(bundle) { return bundle.passes[0] || null; }

// Pass role: { state: "session"|"guest", kind: "primary"|"compare"|"crawl"|
// "rescan"|"leak"|"record", sessionId }. Recorded by the runner since v3;
// older journals fall back to the label convention.
function roleFromLabel(label, primaryState) {
  const l = String(label || "");
  if (/^leak-/.test(l)) return { state: "guest", kind: "leak" };
  if (/^crawl-\d+$/.test(l)) return { state: primaryState || "guest", kind: "crawl" };
  if (/^crawl-\d+-guest$/.test(l)) return { state: "guest", kind: "rescan" };
  if (/^crawl-\d+-session/.test(l)) return { state: "session", kind: "rescan" };
  if (/^guest-primary$/.test(l)) return { state: "guest", kind: "primary" };
  if (/^guest/.test(l)) return { state: "guest", kind: "compare" };
  if (/^session/.test(l)) return { state: "session", kind: "compare" };
  return { state: "guest", kind: "compare" };
}
function passRole(p, bundle) {
  if (p && p.evidence && p.evidence.role && p.evidence.role.state) return p.evidence.role;
  const first = bundle && bundle.passes && bundle.passes[0];
  const primaryState = first && first.evidence && first.evidence.role ? first.evidence.role.state : first ? roleFromLabel(first.label).state : null;
  const r = roleFromLabel(p && p.label, primaryState);
  if (first && p === first && r.kind === "compare") r.kind = "primary";
  return r;
}
// "State" passes: the primary and comparison loads of the target URL (not
// crawl pages, re-scans or leak channels).
const isStatePass = (p, b) => /^(primary|compare|record)$/.test(passRole(p, b).kind);
const isSessionPass = (p, b) => passRole(p, b).state === "session" && isStatePass(p, b);
const isGuestPass = (p, b) => passRole(p, b).state === "guest" && isStatePass(p, b);
const isLeakPass = (p, b) => passRole(p, b).kind === "leak";

function guestOf(bundle) { return bundle.passes.find((p, i) => i > 0 && isGuestPass(p, bundle)) || null; }
function sessionPassesOf(bundle) { return bundle.passes.filter((p) => isSessionPass(p, bundle)); }

// Was a session actually applied to THIS pass?
function sessionAppliedTo(p) {
  const r = p && p.evidence && p.evidence.sessionRestore;
  return !!(r && (r.applied > 0 || (r.mode === "partition" && r.total > 0)));
}
function sessionApplied(bundle) {
  const p = primaryOf(bundle);
  return !!(bundle.scan.sessionPresent && sessionAppliedTo(p));
}

// Logged-in verdict from UI controls visible in a pass (INFERRED).
function loginVerdict(dom) {
  const c = (dom && dom.authUi && dom.authUi.counts) || null;
  if (!dom || !dom.ok) return { verdict: "undetermined", reason: "DOM scan not available" };
  if (!c) return { verdict: "undetermined", reason: "authentication controls were not scanned" };
  if ((c.logout || 0) > 0) return { verdict: "logged-in", reason: "logout control present (" + c.logout + ")" };
  if ((c.account || 0) > 0 && !(c.login || 0)) return { verdict: "logged-in", reason: "account control present, no login control" };
  if ((c.login || 0) > 0) return { verdict: "logged-out", reason: "login control present, no logout control" };
  return { verdict: "undetermined", reason: "no login/logout/account controls found" };
}

function toLegacyData(bundle, facts) {
  const f = facts || bundle.facts || {};
  const primary = primaryOf(bundle);
  const guest = guestOf(bundle);
  const pe = primary ? primary.evidence : { requests: [], bodyStats: {} };
  const si = bundle.scan.sessionInfo;
  const applied = sessionApplied(bundle);
  return {
    meta: { name: bundle.tool.name, version: bundle.tool.version, generatedAt: bundle.scan.finishedAt || bundle.scan.startedAt },
    scan: {
      targetUrl: bundle.scan.target,
      startedAt: bundle.scan.startedAt,
      finishedAt: bundle.scan.finishedAt,
      durationMs: bundle.scan.durationMs,
      usedSession: applied,
      sessionPresent: bundle.scan.sessionPresent,
      sessionRestore: pe.sessionRestore || null,
      sessionInfo: si,
      sessionCookieNames: si ? (si.cookieNames || []) : [],
      authContext: f.authContext || { observed: [], inferred: [], mechanisms: [] },
      caps: bundle.scan.caps,
      notes: bundle.scan.notes,
      authorization: bundle.scan.authorization || null,
      config: bundle.scan.config || null,
      cancelled: !!bundle.scan.cancelled,
      passLabels: bundle.passes.map((p) => p.label),
    },
    engineSupport: (bundle.tool && bundle.tool.engineSupport) || null,
    graphStats: (bundle.graph && bundle.graph.stats) || (f.bkg && f.bkg.stats) || null,
    passes: bundle.passes.map((p) => p.evidence),
    auth: pe,
    guest: guest ? Object.assign({ attempted: true }, guest.evidence) : { attempted: false, skippedReason: bundle.scan.sessionPresent ? "guest pass did not run" : "no saved session - the primary pass already is the guest view" },
    network: pe.requests,
    bodies: { capturedCount: (pe.bodyStats && pe.bodyStats.captured) || 0, stats: pe.bodyStats },
    sourceMaps: bundle.sourceMaps.results,
    sourceMapInfo: { overCap: bundle.sourceMaps.overCap, skippedThirdParty: bundle.sourceMaps.skippedThirdParty, error: bundle.sourceMaps.error },
    secrets: f.secrets || [],
    coverage: bundle.passes.map((p) => p.coverage),
    diagnostics: bundle.diagnostics,
    activeRequests: bundle.activeRequests || [],
    content: bundle.content || { overlap: null, leakChannels: [] },
    paywall: f.paywall || null,
    static: f.static || null,
    api: f.api || null,
    authz: f.authz || null,
    flows: f.flows || null,
    provenance: f.provenance || null,
    experiments: f.experiments || null,
    pricing: f.pricing || null,
    meter: f.meter || null,
    tiers: f.tiers || null,
    validation: f.validation || null,
    wasm: f.wasm || null,
    decoded: f.decoded || null,
    trust: (() => { try { return require("./trust").trustTable(bundle.graph || f.bkg || null, require("../shared/vendor-data").loadJson("calibration/decoder-bench-v1.json")); } catch (e) { return null; } })(),
    datamodel: f.datamodel || null,
    jsintel: f.jsintel || null,
    secretStats: f.secretStats || null,
    chunks: bundle.chunks || null,
    posture: f.posture || null,
    protocols: f.protocols || null,
    crawl: bundle.crawl || null,
    infra: f.infra || null,
  };
}

module.exports = { passEvidence, reduceScanEvents, assembleBundle, toLegacyData, primaryOf, guestOf, sessionPassesOf, sessionApplied, sessionAppliedTo, loginVerdict, passRole, roleFromLabel, isStatePass, isSessionPass, isGuestPass, isLeakPass };
