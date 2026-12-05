"use strict";

// Scan orchestration: preflight -> passes (strictly sequential) -> tool-made
// requests (source maps) -> bundle (analyzers) -> reports written into the
// per-scan directory. Every progress message goes through ctx.progress().

const path = require("path");
const { session } = require("electron");
const { createScanContext } = require("./context");
const { runPass } = require("./pass");
const { processSourceMaps } = require("./sourcemaps");
const { fetchLazyChunks } = require("./lazychunks");
const { fetchMetadata } = require("./metadata");
const { crawl, fetchRobots } = require("./crawl");
const { createPolicy, siblingLinks } = require("./adaptive");
const { walkUpgradePath } = require("./upgrade-walk");
const { detectCodeHosts } = require("../shared/codehosts");
const { passEvidence, reduceScanEvents } = require("../model/evidence");
const { finishBundle, renderReport, reportModel } = require("../model/pipeline");
const { renderHtml } = require("../report/html");
const { renderMarkdown, renderSarif, renderHar } = require("../report/formats");
const { diffBundles, diffLines } = require("../model/diff");
const history = require("../store/history");
const { renderBundleJson } = require("../report/json");
const { readJournal } = require("../store/journal");
const { redactUrl } = require("../redact/mask");
const { guardStats, resetGuardStats } = require("../redact/guard");
const { resolveProfile } = require("./profiles");
const { setFingerprintSalt } = require("../analyzers/secrets/patterns");
const { computeTextOverlap, advertisedAlternates } = require("./content-overlap");
const { registrableDomain: regDomain } = require("../shared/psl");

const slug = (s) => String(s || "session").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32) || "session";

const SCAN_PARTITION = "rs-scan";   // in-memory, cleared each pass
const GUEST_PARTITION = "rs-guest"; // in-memory, no session applied
const LEAK_PARTITION = "rs-leak";   // in-memory, opt-in leak-channel loads

// Opt-in leak channels (off by default; per-domain attestation required).
// Counts and keyed hashes only - never content.
const CRAWLER_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const MAX_ALTERNATES = 3;

function leakChannelPlan(o, target) {
  const lc = o.leakChannels || {};
  const wanted = ["noJs", "crawlerUa", "alternates"].filter((k) => lc[k]);
  if (!wanted.length) return { wanted, authorized: false, reason: "not enabled (opt-in)" };
  const ack = lc.ack || {};
  if (!ack.acknowledged || String(ack.host || "").toLowerCase() !== target.hostname.toLowerCase()) return { wanted, authorized: false, reason: "no leak-channel authorization for " + target.hostname };
  return { wanted, authorized: true, ack: { host: target.hostname, acknowledged: true, at: ack.at || new Date().toISOString(), by: ack.by || "operator" } };
}

function sessionInfoOf(state, rec, mode) {
  if (!state && !rec) return null;
  const st = state || {};
  return {
    name: rec ? rec.name : null, label: rec ? rec.label : null, id: rec ? rec.id : null, mode: mode || "restore",
    storage: rec ? rec.storage || null : null,
    cookieCount: rec && rec.cookieCount != null ? rec.cookieCount : (st.cookies || []).length,
    cookieNames: rec && rec.cookieNames ? rec.cookieNames.slice(0, 60) : (st.cookies || []).map((c) => String(c.name).slice(0, 128)).slice(0, 60),
    origins: (rec && rec.origins ? rec.origins : (st.origins || []).map((o) => o.origin)).map(redactUrl),
    uncapturedOrigins: ((rec && rec.uncapturedOrigins) || st.uncapturedOrigins || []).map(redactUrl),
    savedAt: (rec && rec.savedAt) || st.savedAt || null,
  };
}

// Live partition when the named session's persistent partition holds
// cookies (it was logged into); otherwise the encrypted export is restored
// into a fresh in-memory partition.
async function chooseSessionMode(rec, exportState) {
  if (rec && rec.partition) {
    try { if ((await session.fromPartition(rec.partition).cookies.get({})).length) return "partition"; } catch (e) {}
  }
  return exportState ? "restore" : null;
}

// opts: { rootDir, sessions: [{ record, exportState }] (or legacy `session`),
//         includeGuest (default true), profile, loads, caps, scope,
//         authorization: { host, acknowledged, at, by }, controller (AbortController),
//         appVersion, testMode, salt, saltStable, osSandbox }
async function performScan(targetUrl, emit, opts) {
  const o = opts || {};
  let target;
  try { target = new URL(targetUrl); } catch (e) { target = null; }
  const say = (text, kind) => { try { emit && emit({ text, kind }); } catch (e) {} };
  if (!target || !/^https?:$/.test(target.protocol)) { say("Invalid target URL.", "error"); return { ok: false, error: "invalid-url" }; }
  // Preflight: the operator must have acknowledged authorization for THIS host.
  const auth = o.authorization || {};
  const refused = require("./authorization").checkAuthorization(auth, target.hostname);
  if (refused) { say(refused.message, "error"); return { ok: false, error: refused.error }; }
  const startedAt = new Date();
  resetGuardStats();
  if (o.salt) setFingerprintSalt(o.salt);
  const prof = resolveProfile({ profile: o.profile, loads: o.loads, caps: o.caps });
  // The automatic plan: adaptive loads (src/engine/adaptive.js). The per-site
  // authorization covers the bounded extra checks: they run on their own and
  // every one is listed in the report.
  const auto = !!prof.adaptive;
  const siteChecks = auth.checks === true && !o.record;
  const optIns = Object.assign({}, o.optIns || {}, siteChecks ? { lazyChunks: true, metadataFiles: true } : {});
  const ctx = createScanContext({ rootDir: o.rootDir, host: target.hostname, emit, startedAt, caps: prof.caps, testMode: o.testMode, salt: o.salt, saltStable: o.saltStable, controller: o.controller, optIns });
  // Progress in seven plain stages (done / working / skipped with a reason).
  const STAGES = [["load", "Loading the page"], ["identity", "Checking who you are"], ["requests", "Watching the content requests"], ["decision", "Finding the access decision"], ["compare", "Comparing guest and your account"], ["hidden", "Looking for hidden endpoints"], ["report", "Preparing your report"]];
  const stageState = {};
  const stage = (id, status, reason) => {
    if (stageState[id] && stageState[id].status === status && !reason) return;
    stageState[id] = { status, reason: reason || null };
    const name = (STAGES.find((x) => x[0] === id) || [id, id])[1];
    try { emit && emit({ kind: "stage", stage: id, name, status, reason: reason || null, text: name + ": " + status + (reason ? " (" + reason + ")" : "") }); } catch (e) {}
  };
  // "The backend is materializing": what the passes so far revealed (counts
  // and templates only), sent to the UI after every pass.
  ctx.materialize = (passesSoFar) => {
    try {
      const { templatePath } = require("../model/ids");
      const ops = new Set(), hosts = new Set(), chans = new Set(), states = new Set();
      for (const p of passesSoFar) {
        if (p.evidence.role && p.evidence.role.state) states.add(p.evidence.role.state);
        for (const r of p.evidence.requests || []) {
          let u = null; try { u = new URL(r.url); } catch (e) { continue; }
          hosts.add(u.host);
          if (/^(fetch|xhr|eventsource|websocket)$/.test(r.resourceType || "") || /json|grpc|graphql/.test(String(r.mimeType || ""))) ops.add((r.method || "GET") + " " + u.host + templatePath(u.pathname));
        }
        for (const c of p.evidence.channels || []) chans.add(c.url || c.key);
      }
      emit && emit({ kind: "live", text: "Backend materializing: " + ops.size + " operation(s), " + hosts.size + " host(s), " + chans.size + " channel(s), " + states.size + " state(s)", live: { operations: ops.size, hosts: hosts.size, channels: chans.size, states: Array.from(states), passes: passesSoFar.length, sample: Array.from(ops).slice(0, 8) } });
    } catch (e) { /* progress only */ }
  };
  ctx.phase = (pass, stepNo, phase, status) => {
    try { emit && emit({ kind: "phase", pass, step: stepNo, phase, status, text: pass + " load " + stepNo + ": " + phase + " (" + status + ")" }); } catch (e) {}
    if (phase === "load" && status === "done" && !(stageState.load && stageState.load.status === "done")) { stage("load", "done"); stage("requests", "working"); }
  };
  const emitScan = (m, p) => ctx.scanJournal.append({ t: Date.now(), m, p });

  // State matrix: every selected named session, then the guest view.
  const selected = (o.sessions || (o.session ? [o.session] : [])).filter((x) => x && (x.record || x.exportState));
  const states = [];
  for (const sx of selected) {
    const mode = await chooseSessionMode(sx.record, sx.exportState);
    states.push({ kind: "session", record: sx.record || null, exportState: sx.exportState || null, mode });
  }
  const recordMode = !!o.record;
  // Record Flow records one session; multi-session Record Flow records the
  // same flow once per selected session (up to 3), then aligns them.
  const multiRecord = recordMode && !!o.record.multi;
  const usable = states.filter((x) => x.mode).slice(0, recordMode ? (multiRecord ? 3 : 1) : 10);
  usable.forEach((x, i) => { x.label = usable.length === 1 ? "session" : "session-" + (i + 1) + "-" + slug(x.record && x.record.name); });
  const includeGuest = recordMode ? (!usable.length || (multiRecord && o.includeGuest === true)) : (o.includeGuest !== false || !usable.length);
  const first = usable[0] || null;
  const rec = first ? first.record : (states[0] && states[0].record) || null;
  const exportState = first ? first.exportState : null;
  const mode = first ? first.mode : null;
  const state = mode ? (exportState || { cookies: [], origins: [] }) : null;
  const leakPlan = recordMode ? { wanted: [], authorized: false, reason: "not available in Record Flow" }
    : siteChecks ? { wanted: ["noJs", "crawlerUa", "alternates"], authorized: true, ack: { host: target.hostname, acknowledged: true, at: auth.at || startedAt.toISOString(), by: "per-site authorization (" + (auth.by || "operator") + ")" } }
    : leakChannelPlan(o, target);
  const crawlOn = !!(o.optIns && o.optIns.crawl) && !recordMode;
  const recordSpec = recordMode ? { controller: o.record.controller, chargeGuard: o.record.chargeGuard !== false, maxMs: o.record.maxMs || 30 * 60 * 1000, driverJs: o.testMode && typeof o.record.driverJs === "string" ? o.record.driverJs : null } : null;
  emitScan("rs.scan.start", { meta: {
    id: ctx.id,
    tool: { name: "reverse-scanner", version: o.appVersion || "?", electron: process.versions.electron || null, chromium: process.versions.chrome || null, node: process.versions.node, platform: process.platform + "-" + process.arch, sandbox: o.osSandbox === false ? "disabled (--no-sandbox)" : "os sandbox", engineSupport: require("./engine-support").engineSupport(process.versions.electron, startedAt) },
    target: redactUrl(targetUrl), startedAt: startedAt.toISOString(), profile: prof.profile,
    sessionPresent: !!state, sessionInfo: state ? sessionInfoOf(exportState, rec, mode) : null, caps: ctx.caps,
    config: { mode: recordMode ? "record" : "scan", record: recordMode ? { chargeGuard: recordSpec.chargeGuard, maxMinutes: Math.round(recordSpec.maxMs / 60000), multiSession: multiRecord } : null, profile: prof.profile, loads: prof.loads, betweenLoadsMs: prof.betweenLoadsMs, includeGuest,
      states: usable.map((x) => ({ label: x.label, name: x.record ? x.record.name : null, kind: x.record ? x.record.label : null, mode: x.mode })).concat(includeGuest ? [{ label: usable.length ? "guest" : "guest-primary", kind: "guest" }] : []),
      scope: o.scope || null,
      optIns: { lazyChunks: !!optIns.lazyChunks, metadataFiles: !!optIns.metadataFiles, crawl: !!optIns.crawl && !recordMode, sourceMapsWithSession: !!optIns.sourceMapsWithSession },
      plan: auto ? "auto" : prof.profile, siteChecks, adaptive: auto ? { guestMaxLoads: prof.loads, sessionMaxLoads: prof.sessionLoads, meterProbe: siteChecks ? "up to 8 other articles of the site (robots.txt honoured)" : "off (no per-site authorization)" } : null,
      leakChannels: { requested: leakPlan.wanted, authorized: leakPlan.authorized, reason: leakPlan.reason || null, authorization: leakPlan.ack || null } },
    sessions: states.map((x) => ({ label: x.label || null, name: x.record ? x.record.name : null, kind: x.record ? x.record.label : null, mode: x.mode, usable: !!x.mode })),
    authorization: { host: target.hostname, acknowledged: true, at: auth.at || startedAt.toISOString(), by: auth.by || "operator", basis: auth.basis || null, programUrl: auth.programUrl ? redactUrl(auth.programUrl) : null, expires: auth.expires || null, scope: { registrableDomain: regDomain(target.hostname), hosts: [target.hostname].concat((o.scope && o.scope.extraFirstPartyHosts) || []) } },
    fingerprints: { salt: ctx.saltStable ? "per-install (stable across scans)" : "per-run (not comparable across scans)", rotated: !!o.saltRotated, note: o.saltRotated ? "the per-install salt could not be decrypted and was replaced: every fingerprint (and secret-finding ID) differs from earlier scans, so the diff shows them as new/resolved" : null },
  } });

  try {
    ctx.progress("Target: " + redactUrl(targetUrl), "muted");
    stage("load", "working");
    if (!usable.length && !recordMode) stage("identity", "skipped", "no saved login for this site");
    else if (!recordMode) stage("identity", "working");
    ctx.progress(auto ? "Automatic plan: loads adapt to what the page shows (up to " + prof.loads + " as a guest, " + prof.sessionLoads + " per saved login). States: " + usable.map((x) => x.label).concat(includeGuest ? [usable.length ? "guest" : "guest-primary"] : []).join(", ") + "." : "Profile: " + prof.label + " (" + prof.loads + " load(s) per state, about " + prof.etaMinutes + " min). States: " + usable.map((x) => x.label).concat(includeGuest ? [usable.length ? "guest" : "guest-primary"] : []).join(", ") + ".", "muted");
    for (const x of states.filter((y) => !y.mode)) ctx.progress("Session \"" + (x.record ? x.record.name : "?") + "\" has no login data yet - skipped.", "warn");
    if (!usable.length) ctx.progress("No usable session selected - scanning as a guest only.", "warn");

    // robots.txt first: the meter probe and the upgrade-path walk only visit
    // pages it allows.
    let robots = null;
    if (auto && siteChecks && !recordMode && !ctx.signal.aborted) {
      robots = await fetchRobots(ctx, targetUrl, emitScan, "robots.txt (meter probe and upgrade-path pages)", (o.scope && o.scope.extraFirstPartyHosts) || []);
      emitScan("rs.robots", robots.info);
    }
    let stopAll = null;
    const expiredSessions = [];
    const loggedIn = [];

    // 1) Session passes (each named session, in selection order), then guest.
    const passes = [];
    const raws = [];
    for (const st of usable) {
      if (ctx.signal.aborted || stopAll) break;
      const live = st.mode === "partition";
      const sstate = st.exportState || { cookies: [], origins: [] };
      ctx.progress("Session pass \"" + (st.record ? st.record.name : st.label) + "\" (" + (live ? "live session partition" : "cookie restore from encrypted export") + ")...", "info");
      if (multiRecord && usable.length > 1) ctx.progress("Multi-session Record Flow: session " + (usable.indexOf(st) + 1) + " of " + usable.length + (usable.indexOf(st) ? " - repeat the SAME flow as before (same pages, same order), then Stop." : " - record the flow, then Stop; you will repeat it in the next session."), "info");
      const pr = await runPass(ctx, { label: st.label, role: { state: "session", kind: recordMode ? "record" : st === usable[0] ? "primary" : "compare", sessionId: st.record ? st.record.id || null : null }, partition: live ? st.record.partition : SCAN_PARTITION, live, useSession: true, state: sstate, targetUrl, loads: auto ? prof.sessionLoads : prof.loads, betweenLoadsMs: prof.betweenLoadsMs, record: recordSpec, collectLinks: (crawlOn && st === usable[0]) || (auto && !recordMode), chargeGuard: auto && !recordMode,
        adaptive: auto && !recordMode ? createPolicy({ kind: "session", maxLoads: prof.sessionLoads }) : null });
      const why = pr.adaptiveStop;
      if (why && why.reason === "expired") { expiredSessions.push({ id: st.record ? st.record.id : null, name: st.record ? st.record.name : st.label }); ctx.progress("Your saved login \"" + (st.record ? st.record.name : st.label) + "\" looks logged out; it may have expired. Log in again to include it.", "warn"); }
      else if (!recordMode) loggedIn.push(st.label);
      if (why && why.reason === "bot-challenge") stopAll = why;
      if (pr.error) ctx.progress(st.label + " pass ended early (partial): " + pr.error, "warn");
      emitScan("rs.pass.done", { label: pr.label, journal: pr.journal });
      const evp = passEvidence(pr.label, pr.collectors, pr.journal);
      passes.push(evp); raws.push(pr); ctx.materialize(passes);
      const rs0 = evp.evidence.sessionRestore;
      if (rs0 && rs0.mode === "partition") ctx.progress("Live session partition: " + rs0.total + " cookie(s) present.", rs0.total ? "ok" : "warn");
      else if (rs0) ctx.progress("Session cookies applied: " + rs0.applied + " of " + rs0.total + (rs0.failed.length ? " (" + rs0.failed.length + " failed: " + rs0.failed.map((f) => f.name).slice(0, 6).join(", ") + ")" : "") + (rs0.skipped.length ? " (" + rs0.skipped.length + " skipped)" : ""), rs0.failed.length || !rs0.applied ? "warn" : "ok");
      ctx.progress(st.label + " pass: HTTP " + (evp.evidence.status || "?") + " | " + evp.evidence.requests.length + " requests | " + (evp.evidence.bodyStats.captured || 0) + " bodies captured", evp.evidence.reachable ? "ok" : "warn");
    }
    if (!recordMode && usable.length) stage("identity", "done", expiredSessions.length ? expiredSessions.length + " saved login(s) looked logged out" : null);
    if (includeGuest && !ctx.signal.aborted && !stopAll) {
      const gl = usable.length ? "guest" : "guest-primary";
      ctx.progress((usable.length ? "Guest comparison pass" : "Primary pass (guest, no session)") + " - same capture and timing...", "info");
      if (multiRecord && usable.length) ctx.progress("Multi-session Record Flow: now as a guest - repeat the same flow as far as a guest can, then Stop.", "info");
      try {
        const pg = await runPass(ctx, { label: gl, role: { state: "guest", kind: recordMode ? "record" : usable.length ? "compare" : "primary" }, partition: usable.length ? GUEST_PARTITION : SCAN_PARTITION, useSession: false, state: null, targetUrl, loads: prof.loads, betweenLoadsMs: prof.betweenLoadsMs, record: recordSpec,
          collectLinks: (crawlOn && !usable.length) || (auto && !recordMode), chargeGuard: auto && !recordMode,
          adaptive: auto && !recordMode ? createPolicy({ kind: "guest", maxLoads: prof.loads, allowProbe: !!(robots && robots.policy && robots.policy.mode !== "disallow-all") }) : null,
          siblingsFor: auto && robots ? (links) => siblingLinks(targetUrl, links, robots.allows, 8) : null });
        if (pg.adaptiveStop && pg.adaptiveStop.reason === "bot-challenge") stopAll = pg.adaptiveStop;
        emitScan("rs.pass.done", { label: pg.label, journal: pg.journal });
        const evg = passEvidence(pg.label, pg.collectors, pg.journal);
        passes.push(evg); raws.push(pg); ctx.materialize(passes);
        ctx.progress(gl + " pass: HTTP " + (evg.evidence.status || "?") + " | " + evg.evidence.requests.length + " requests", evg.evidence.reachable ? "ok" : "warn");
      } catch (e) { emitScan("rs.diag", { text: "Guest pass failed: " + e.message }); }
    }
    if (!passes.length) throw new Error(ctx.signal.aborted ? "scan cancelled before any pass completed" : "no pass completed");
    // The site's own code hosts (code served from a separate asset domain):
    // read like the site's own code from here on (code files only).
    const codeHosts = detectCodeHosts(passes.flatMap((p) => p.evidence.requests || []), target.hostname);
    emitScan("rs.codeHosts", { hosts: codeHosts });
    const ownHosts = Array.from(new Set(((o.scope && o.scope.extraFirstPartyHosts) || []).concat(codeHosts.map((x) => x.host))));
    if (codeHosts.length) ctx.progress("The site's own code also comes from " + codeHosts.map((x) => x.host).join(", ") + ": read as the site's code.", "info");
    if (stopAll) {
      ctx.progress("The site's bot protection showed a challenge. We stopped here: the tool never solves or gets around these checks.", "warn");
      emitScan("rs.diag", { text: "Scan stopped after a bot challenge (" + (stopAll.plain || stopAll.reason) + "); remaining page loads and extra checks were not run." });
    }

    // 1b) The upgrade path: the upgrade, plan, pricing, billing and checkout
    //     pages the pages link to, visited as the guest and with each saved
    //     login (src/engine/upgrade-walk.js: page visits only, robots.txt,
    //     never a buy / confirm / logout link, the charge guard on).
    if (auto && siteChecks && !recordMode && robots && !ctx.signal.aborted && !stopAll) {
      const PATH_CAPS = { settleMaxMs: 12000, minDwellMs: 2500, screenshots: false, passDeadlineMs: 120000, netLog: false, maxSourceMaps: 0 };
      const walkStates = [];
      for (const st of usable) {
        if (!loggedIn.includes(st.label)) continue;
        const i = raws.findIndex((r) => r.label === st.label);
        if (i < 0) continue;
        walkStates.push({ state: "session", label: st.label, st, targetUrl, finalUrl: raws[i].raw && raws[i].raw.finalUrl, status: passes[i].evidence.status, links: (raws[i].raw && raws[i].raw.links) || [] });
      }
      const gi = raws.findIndex((r) => /^guest/.test(r.label));
      if (gi >= 0) walkStates.push({ state: "guest", label: raws[gi].label, st: null, targetUrl, finalUrl: raws[gi].raw && raws[gi].raw.finalUrl, status: passes[gi].evidence.status, links: (raws[gi].raw && raws[gi].raw.links) || [] });
      if (walkStates.length) {
        ctx.progress("Following the upgrade path: the plan, pricing, billing and checkout pages the pages link to (" + walkStates.map((w) => w.label).join(", ") + "; page visits only, the charge guard is on).", "info");
        const reg = regDomain(target.hostname);
        try {
          const info = await walkUpgradePath(ctx, {
            states: walkStates, allows: robots.allows, robotsMode: robots.policy && robots.policy.mode, ownHosts,
            sameSite: (h) => regDomain(h) === reg, delayMs: Math.max(2000, (robots.crawlDelay || 0) * 1000),
            runPage: async (S, url, label) => {
              const st = S.st;
              const where = st ? { partition: st.mode === "partition" ? st.record.partition : SCAN_PARTITION, live: st.mode === "partition", useSession: true, state: st.exportState || { cookies: [], origins: [] } }
                : { partition: usable.length ? GUEST_PARTITION : SCAN_PARTITION, live: false, useSession: false, state: null };
              const pr = await runPass(ctx, Object.assign({ label, role: { state: S.state, kind: "path", sessionId: st && st.record ? st.record.id || null : null }, targetUrl: url, loads: 2, betweenLoadsMs: 0, capsOverride: PATH_CAPS, collectLinks: true, chargeGuard: true, skipCodeAlreadyRead: true, adaptive: createPolicy({ kind: "path", maxLoads: 2 }) }, where));
              emitScan("rs.pass.done", { label: pr.label, journal: pr.journal });
              const ev = passEvidence(pr.label, pr.collectors, pr.journal);
              passes.push(ev); raws.push(pr); ctx.materialize(passes);
              return { pass: ev, raw: pr.raw, stop: pr.adaptiveStop, error: pr.error };
            },
          }, emitScan);
          emitScan("rs.paywallPath", info);
          if (info.stopped && info.stopped.reason === "bot-challenge") stopAll = { reason: "bot-challenge", plain: info.stopped.plain };
          ctx.progress("Upgrade path: " + info.visited + " page(s) visited" + info.states.map((x) => " | " + x.label + ": " + x.visited + " of " + x.linked + " linked").join("") + (info.states.some((x) => x.offsite.length) ? " | continues at " + Array.from(new Set(info.states.flatMap((x) => x.offsite.map((y) => y.host)))).join(", ") : "") + ".", "ok");
        } catch (e) { emitScan("rs.paywallPath", { error: String(e && e.message || e).slice(0, 200), states: [], visited: 0 }); }
      }
    }

    // 2) Opt-in leak channels: a no-JS load, a load declaring a crawler user
    //    agent, and the page's own advertised alternates (first party only).
    if (leakPlan.wanted.length && !leakPlan.authorized) ctx.progress("Leak-channel checks requested but skipped: " + leakPlan.reason + ".", "warn");
    if (leakPlan.authorized && !ctx.signal.aborted && !stopAll) {
      const runLeak = async (label, channel, url, extra) => {
        if (ctx.signal.aborted) return;
        ctx.progress("Leak channel \"" + channel + "\" (opt-in): " + redactUrl(url), "info");
        emitScan("rs.active", { url: redactUrl(url), purpose: "leak channel: " + channel + " (opt-in, authorized for " + target.hostname + ")", status: null });
        try {
          const pr = await runPass(ctx, Object.assign({ label, role: { state: "guest", kind: "leak" }, partition: LEAK_PARTITION, useSession: false, state: null, targetUrl: url, loads: 1, betweenLoadsMs: 0, leakChannel: channel, chargeGuard: auto }, extra || {}));
          emitScan("rs.pass.done", { label: pr.label, journal: pr.journal });
          const evl = passEvidence(pr.label, pr.collectors, pr.journal);
          passes.push(evl); raws.push(pr);
          emitScan("rs.leak", { label, channel, url: redactUrl(url), status: evl.evidence.status, ok: !!evl.evidence.reachable });
        } catch (e) { emitScan("rs.leak", { label, channel, url: redactUrl(url), ok: false, error: e.message }); }
      };
      if (leakPlan.wanted.includes("noJs")) await runLeak("leak-nojs", "no-js", targetUrl, { scriptsDisabled: true });
      if (leakPlan.wanted.includes("crawlerUa")) await runLeak("leak-crawler-ua", "crawler-ua", targetUrl, { userAgent: CRAWLER_UA });
      if (leakPlan.wanted.includes("alternates")) {
        const gi = passes.findIndex((x) => /^guest/.test(x.label));
        const src = gi >= 0 ? gi : 0;
        const alts = advertisedAlternates(passes[src], raws[src]);
        const reg = regDomain(target.hostname);
        const firstParty = alts.filter((a) => { try { const u = new URL(a.url); return /^https?:$/.test(u.protocol) && regDomain(u.hostname) === reg; } catch (e) { return false; } });
        const seen = new Set();
        const pick = firstParty.filter((a) => { if (seen.has(a.url) || a.url === targetUrl) return false; seen.add(a.url); return true; }).slice(0, MAX_ALTERNATES);
        emitScan("rs.leak.alternates", { advertised: alts.length, firstParty: firstParty.length, loaded: pick.length, cap: MAX_ALTERNATES, kinds: alts.map((a) => a.kind) });
        for (let k = 0; k < pick.length; k++) await runLeak("leak-alt-" + (k + 1) + "-" + pick[k].kind, "alternate:" + pick[k].kind, pick[k].url);
      }
    }

    // 2b) Opt-in bounded crawl in the primary state; the most interesting
    //     pages are re-scanned in the other states.
    if (crawlOn && !ctx.signal.aborted && !stopAll) {
      const CRAWL_CAPS = { settleMaxMs: 8000, minDwellMs: 1000, screenshots: false, passDeadlineMs: 60000, netLog: false, maxSourceMaps: 0 };
      const stateSpec = (st) => st ? { partition: st.mode === "partition" ? st.record.partition : SCAN_PARTITION, live: st.mode === "partition", useSession: true, state: st.exportState || { cookies: [], origins: [] } }
        : { partition: usable.length ? GUEST_PARTITION : SCAN_PARTITION, live: false, useSession: false, state: null };
      const primarySt = usable[0] || null;
      const runIn = async (st, url, label, collectLinks, kind) => {
        const pr = await runPass(ctx, Object.assign({ label, role: { state: st ? "session" : "guest", kind: kind || "crawl", sessionId: st && st.record ? st.record.id || null : null }, targetUrl: url, loads: 1, betweenLoadsMs: 0, capsOverride: CRAWL_CAPS, collectLinks }, stateSpec(st)));
        emitScan("rs.pass.done", { label: pr.label, journal: pr.journal });
        const ev = passEvidence(pr.label, pr.collectors, pr.journal);
        passes.push(ev); raws.push(pr);
        return { pass: ev, raw: pr.raw };
      };
      try {
        const startLinks = (raws[0] && raws[0].raw && raws[0].raw.links) || [];
        const info = await crawl(ctx, { targetUrl, startLinks, maxPages: o.crawlMaxPages || 25, maxDepth: 2, delayMs: o.crawlDelayMs || 2000, extraHosts: (o.scope && o.scope.extraFirstPartyHosts) || [],
          runPage: (url, label) => runIn(primarySt, url, label, true) }, emitScan);
        // Re-scan the top pages in the other states.
        const otherStates = primarySt ? usable.slice(1).map((st) => ({ st, tag: st.label })).concat(includeGuest ? [{ st: null, tag: "guest" }] : []) : [];
        info.rescans = [];
        const top = info.pages.filter((p) => !p.error && p.status && p.status < 400).sort((a, b) => b.interest - a.interest).slice(0, o.crawlRescanTop || 3);
        for (const p of top) for (const os of otherStates) {
          if (ctx.signal.aborted) break;
          await new Promise((r) => setTimeout(r, 2000));
          const rawUrlOf = raws.find((r) => r.label === p.label);
          const url = rawUrlOf && rawUrlOf.raw && Array.from(rawUrlOf.raw.rawUrl.values())[0];
          if (!url) continue;
          const lab = p.label + "-" + os.tag;
          emitScan("rs.active", { url: redactUrl(url), purpose: "opt-in crawl: re-scan of " + p.label + " in state " + os.tag, status: null });
          const r = await runIn(os.st, url, lab, false, "rescan");
          info.rescans.push({ of: p.label, state: os.tag, label: lab, status: r.pass.evidence.status });
        }
        emitScan("rs.crawl", info);
        ctx.progress("Crawl: " + info.pages.length + " page(s), " + info.rescans.length + " re-scan(s) in other states.", "ok");
      } catch (e) { emitScan("rs.crawl", { error: e.message, pages: [] }); }
    }

    // Cross-state text overlap (counts only; shingles stay in memory).
    try { emitScan("rs.textOverlap", computeTextOverlap(passes, raws)); }
    catch (e) { emitScan("rs.textOverlap", { error: e.message, reference: null, passes: [] }); }
    const ev1 = passes[0], p1 = raws[0];
    const sessionApplied = !!(state && ev1.evidence.sessionRestore && ev1.evidence.sessionRestore.applied > 0);
    if (ev1.evidence.loadError) emitScan("rs.diag", { text: "Primary navigation error: " + ev1.evidence.loadError });
    if (ev1.evidence.navTimedOut) emitScan("rs.diag", { text: "Primary navigation hit the " + ctx.caps.navTimeoutMs / 1000 + "s timeout." });

    // 3) Tool-made requests: first-party source maps (bounded, listed).
    stage("requests", "done");
    if (stopAll) stage("hidden", "skipped", "stopped after a bot challenge");
    else stage("hidden", "working");
    // Lazy chunks / build manifests the page's bundles reference, from the
    // site and its code hosts (before source maps: their maps are read too).
    let chunkMapRefs = [];
    if (optIns.lazyChunks && !ctx.signal.aborted && !stopAll) {
      ctx.progress("Fetching referenced lazy chunks (opt-in, cookie-less, bounded)...", "info");
      try {
        const entries = raws.filter((r) => !/^leak-/.test(r.label)).flatMap((r) => (r.raw && r.raw.chunks) || []);
        const loadedUrls = raws.flatMap((r) => Array.from(((r.raw && r.raw.rawUrl) || new Map()).values()));
        const ci = await fetchLazyChunks(ctx, { targetUrl, entries, extraHosts: ownHosts, loadedUrls }, emitScan);
        chunkMapRefs = ci.mapRefs || [];
        ctx.progress("Lazy chunks: " + ci.fetched + " fetched, " + ci.failed + " failed, " + ci.candidates + " referenced" + (ci.aborted ? " (stopped: " + ci.aborted + ")" : "") + ".", ci.failed ? "warn" : "ok");
      } catch (e) { emitScan("rs.chunk.info", { error: e.message }); }
    }

    ctx.progress("Checking for source maps...", "info");
    // Every pass's map references plus those in the lazily loaded code.
    const allMapRefs = raws.flatMap((r) => (r.raw && r.raw.mapRefs) || []).concat(chunkMapRefs);
    try { if (!ctx.signal.aborted && !stopAll) await processSourceMaps(ctx, { targetUrl, evidence: ev1.evidence, raw: { mapRefs: allMapRefs }, extraHosts: ownHosts }, emitScan, session.fromPartition(first && first.mode === "partition" ? first.record.partition : SCAN_PARTITION)); }
    catch (e) { emitScan("rs.sourcemap.info", { overCap: 0, skippedThirdParty: [], error: e.message }); }

    // Opt-in: public metadata files of the target origin.
    if (optIns.metadataFiles && !ctx.signal.aborted && !stopAll) {
      ctx.progress("Fetching public metadata files (opt-in, cookie-less)...", "info");
      try { const md = await fetchMetadata(ctx, targetUrl, emitScan); ctx.progress("Metadata files: " + md.filter((m) => m.present).length + " of " + md.length + " present.", "ok"); }
      catch (e) { emitScan("rs.metadata", { kind: "error", error: e.message }); }
    }

    if (!stopAll) stage("hidden", "done");
    const finishedAt = new Date();
    emitScan("rs.scan.end", {
      stopped: stopAll ? { reason: stopAll.reason, plain: stopAll.plain || null } : null, expiredSessions: expiredSessions.map((x) => ({ name: x.name })),
      finishedAt: finishedAt.toISOString(), durationMs: finishedAt - startedAt, cancelled: !!ctx.signal.aborted,
      notes: [
        (recordMode ? "Record Flow: an operator-driven recording (" + passes.map((x) => x.label).join(", ") + ")" : "Profile \"" + prof.label + "\": " + prof.loads + " load(s) of the target URL per state (" + passes.filter((x) => !/^(crawl|leak)-/.test(x.label)).map((x) => x.label).join(", ") + ")") + "; " + (crawlOn ? "plus an opt-in bounded crawl (" + passes.filter((x) => /^crawl-/.test(x.label)).length + " page load(s), same host, robots.txt honoured)" : "no crawling") + ", no endpoint guessing, no fuzzing.",
        usable.length && includeGuest ? "A guest state with identical capture and timing for access comparison." : usable.length ? "No guest comparison (deselected)." : "No guest comparison: without a saved session the primary load already is the guest view.",
        "Network, DOM, storage and response bodies (any status, text types) captured via Chrome DevTools Protocol.",
        "Paywall text accounting uses counts and per-run keyed hashes of 8-word shingles held in memory only; no article text is written to disk.",
        "Secrets scanned from captured bodies (HTML incl. inline scripts), DOM inline scripts, storage values, request URLs/bodies and first-party source maps.",
      ],
    });
    const scanJournal = await ctx.scanJournal.close();

    // 4) Bundle from exactly what was journaled (what replay will see).
    ctx.progress("Analyzing evidence and building report...", "info");
    stage("decision", "working");
    if (loggedIn.length && passes.some((p) => /^guest/.test(p.label))) stage("compare", "working");
    else stage("compare", "skipped", !usable.length ? "no saved login for this site" : stopAll ? "stopped after a bot challenge" : !loggedIn.length ? "the saved login looked logged out" : "no guest view");
    const bundle = finishBundle(reduceScanEvents(readJournal(scanJournal.file)), passes, { guard: guardStats() });
    stage("decision", "done");
    if (stageState.compare && stageState.compare.status === "working") stage("compare", "done");
    stage("report", "working");
    // History: diff against the pinned baseline (else the previous scan of
    // this target), written next to the bundle and rendered as an appendix.
    // The scan journal is closed here: later diagnostics go into the bundle
    // directly (an append after close would be lost).
    let diff = null;
    try {
      const base = history.findBaseline(o.rootDir, target.hostname, ctx.scanDir.id);
      if (base) { let hist = null; try { hist = history.summaries(o.rootDir, target.hostname, ctx.scanDir.id); } catch (e) {}
        diff = diffBundles(base.bundle, bundle, { history: hist }); diff.baseline.pinned = base.pinned; if (o.saltRotated) diff.saltRotated = true; ctx.scanDir.writeJson("diff.json", diff); }
    } catch (e) { bundle.diagnostics.push("Baseline diff failed: " + e.message); }
    const lateEvents = (scanJournal.lateDropped || 0) + passes.reduce((a, p) => a + ((p.journal && p.journal.lateDropped) || 0), 0);
    if (lateEvents) bundle.diagnostics.push(lateEvents + " event(s) arrived after their journal was closed and are not in the evidence.");
    for (const p of passes) if (p.journal && p.journal.failed) bundle.diagnostics.push("Journal of pass " + p.label + " failed (" + p.journal.failed + "): its evidence is incomplete.");
    const report = renderReport(bundle, { diff });
    const reportPath = ctx.scanDir.writeText("report.txt", report);
    ctx.scanDir.writeText("bundle.json", renderBundleJson(bundle));
    ctx.scanDir.writeJson("summary.json", require("../model/scan-summary").scanSummary(bundle, diff));
    // Other outputs (all through the leak guard).
    const outputs = { txt: "report.txt", json: "bundle.json" };
    try {
      const model = reportModel(bundle, { diff });
      ctx.scanDir.writeText("report.html", renderHtml(model, bundle, { diff, diffText: diff ? diffLines(diff).join("\n") : null })); outputs.html = "report.html";
      // The all-in-one results file (answer, flow, every endpoint, coverage,
      // the full report and the data): what "Download results" saves.
      try { ctx.scanDir.writeText("results.html", require("../report/results").renderResults(bundle, { reportText: report })); outputs.results = "results.html"; } catch (e) { bundle.diagnostics.push("Results file failed: " + e.message); }
      try { ctx.scanDir.writeText("atlas.html", require("../report/atlas").renderAtlas(bundle, { diff })); outputs.atlas = "atlas.html"; } catch (e) { bundle.diagnostics.push("Backend Atlas failed: " + e.message); }
      ctx.scanDir.writeText("report.md", renderMarkdown(bundle, { diffSummary: diff ? diffLines(diff).slice(0, 12) : null })); outputs.md = "report.md";
      ctx.scanDir.writeJson("findings.sarif", renderSarif(bundle, o.appVersion)); outputs.sarif = "findings.sarif";
      // Decoded API contract (value-free; reconstructed, not official).
      if (bundle.facts.api) {
        const OA = require("../api/openapi");
        const ops = bundle.facts.api.operations || [];
        ctx.scanDir.writeJson("openapi.json", OA.buildOpenApi(ops, { host: target.hostname, scanId: ctx.scanDir.id, tool: "reverse-scanner " + (o.appVersion || "?"), scope: bundle.scan.authorization || { host: target.hostname }, generatedAt: new Date().toISOString(), links: (bundle.facts.provenance && bundle.facts.provenance.links) || [] })); outputs.openapi = "openapi.json";
        ctx.scanDir.writeText("api.d.ts", OA.toTypeScript(ops.filter((x) => !x.codeOnly))); outputs.dts = "api.d.ts";
      }
      // Exports hub: Postman, AsyncAPI, CycloneDX (SBOM + SaaS BOM), knowledge graph.
      const ex = require("../exports").buildExports(bundle);
      for (const [name, doc] of Object.entries(ex.files)) { if (typeof doc === "string") ctx.scanDir.writeText(name, doc); else ctx.scanDir.writeJson(name, doc); (outputs.exports = outputs.exports || []).push(name); }
      for (const er of ex.errors) bundle.diagnostics.push("Export " + er.file + " failed: " + er.error);
      // Decoded data model (value-free; a reconstruction, not the real schema).
      if (bundle.facts.datamodel) {
        const ER = require("../datamodel/er");
        ctx.scanDir.writeText("erd.mmd", ER.toMermaid(bundle.facts.datamodel)); outputs.erd = "erd.mmd";
        ctx.scanDir.writeText("schema.dbml", ER.toDbml(bundle.facts.datamodel)); outputs.dbml = "schema.dbml";
      }
      for (const p of bundle.passes) { const n = "har/" + p.label + ".har"; require("fs").mkdirSync(require("path").join(ctx.scanDir.dir, "har"), { recursive: true }); ctx.scanDir.writeJson(n, renderHar(p, bundle)); (outputs.har = outputs.har || []).push(n); }
    } catch (e) { ctx.progress("Some report formats failed: " + e.message, "warn"); }
    // Retention: last 10 scans per target, 2 GB total (pinned baselines kept).
    try { const rt = history.applyRetention(o.rootDir, { protect: [ctx.scanDir.id], perTarget: o.retainPerTarget || 10, maxBytes: o.retainMaxBytes || 2 * 1024 * 1024 * 1024 }); if (rt.deleted.length) ctx.progress("Retention: removed " + rt.deleted.length + " old scan(s).", "muted"); } catch (e) {}

    const secretsFacts = bundle.facts.secrets || [];
    const confirmedCount = secretsFacts.filter((s) => s.confidence === "confirmed" && !s.publicByDesign).length;
    ctx.progress("Secret scan: " + confirmedCount + " confirmed, " + secretsFacts.filter((s) => s.confidence === "suspected").length + " suspected.", confirmedCount ? "warn" : "ok");
    const hosts = new Set(ev1.evidence.requests.map((r) => { try { return new URL(r.url).host; } catch (e) { return null; } }).filter(Boolean));
    const summary = {
      status: ev1.evidence.status,
      requests: ev1.evidence.requests.length,
      hosts: hosts.size,
      confirmedSecrets: confirmedCount,
      suspectedSecrets: secretsFacts.filter((s) => s.confidence === "suspected").length,
      paywallIndicators: (ev1.evidence.dom && ev1.evidence.dom.paywall && ev1.evidence.dom.paywall.totalIndicators) || 0,
      sessionApplied,
      findings: bundle.findings.length,
    };
    const stamp = finishedAt.toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const reportName = "reverse-scan_" + (target.hostname || "target").replace(/[^a-z0-9.-]/gi, "_") + "_" + stamp + ".txt";
    stage("report", "done");
    ctx.progress("Scan complete. Report ready (" + report.length + " chars).", "ok");
    return { ok: true, report, reportName, reportPath, summary, scanDir: ctx.scanDir.dir, bundle, guard: guardStats(), outputs, diff, expiredSessions, stopped: stopAll ? { reason: stopAll.reason, plain: stopAll.plain || null } : null, stages: stageState };
  } catch (err) {
    ctx.progress("Scan failed: " + err.message, "error");
    try { await ctx.scanJournal.close(); } catch (e) {}
    return { ok: false, error: err.message, scanDir: ctx.scanDir.dir };
  } finally {
    await ctx.pool.close();
  }
}

module.exports = { performScan, SCAN_PARTITION, GUEST_PARTITION, sessionInfoOf };
