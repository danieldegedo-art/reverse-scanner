"use strict";

// Scan orchestration: preflight -> passes (strictly sequential) -> tool-made
// requests (source maps) -> bundle (analyzers) -> reports written into the
// per-scan directory. Every progress message goes through ctx.progress().

const path = require("path");
const { session } = require("electron");
const { createScanContext } = require("./context");
const { runPass } = require("./pass");
const { processSourceMaps } = require("./sourcemaps");
const { passEvidence, reduceScanEvents } = require("../model/evidence");
const { finishBundle, renderReport } = require("../model/pipeline");
const { renderBundleJson } = require("../report/json");
const { readJournal } = require("../store/journal");
const { redactUrl } = require("../redact/mask");
const { guardStats, resetGuardStats } = require("../redact/guard");

const SCAN_PARTITION = "rs-scan";   // in-memory, cleared each pass
const GUEST_PARTITION = "rs-guest"; // in-memory, no session applied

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

// opts: { rootDir, session: { record, exportState } | null, authorization:
//         { host, acknowledged, at, by }, appVersion, caps, testMode, salt, saltStable }
async function performScan(targetUrl, emit, opts) {
  const o = opts || {};
  let target;
  try { target = new URL(targetUrl); } catch (e) { target = null; }
  const say = (text, kind) => { try { emit && emit({ text, kind }); } catch (e) {} };
  if (!target || !/^https?:$/.test(target.protocol)) { say("Invalid target URL.", "error"); return { ok: false, error: "invalid-url" }; }
  // Preflight: the operator must have acknowledged authorization for THIS host.
  const auth = o.authorization || {};
  if (!auth.acknowledged || String(auth.host || "").toLowerCase() !== target.hostname.toLowerCase()) {
    say("Scan refused: confirm that you are authorized to test " + target.hostname + ".", "error");
    return { ok: false, error: "authorization-required" };
  }
  const startedAt = new Date();
  resetGuardStats();
  const ctx = createScanContext({ rootDir: o.rootDir, host: target.hostname, emit, startedAt, caps: o.caps, testMode: o.testMode, salt: o.salt, saltStable: o.saltStable });
  const emitScan = (m, p) => ctx.scanJournal.append({ t: Date.now(), m, p });
  const rec = o.session && o.session.record || null;
  const exportState = o.session && o.session.exportState || null;
  const mode = await chooseSessionMode(rec, exportState);
  const state = mode ? (exportState || { cookies: [], origins: [] }) : null;
  emitScan("rs.scan.start", { meta: {
    id: ctx.id,
    tool: { name: "reverse-scanner", version: o.appVersion || "?", electron: process.versions.electron || null, chromium: process.versions.chrome || null, node: process.versions.node, platform: process.platform + "-" + process.arch, sandbox: o.osSandbox === false ? "disabled (--no-sandbox)" : "os sandbox" },
    target: redactUrl(targetUrl), startedAt: startedAt.toISOString(), profile: "standard",
    sessionPresent: !!state, sessionInfo: state ? sessionInfoOf(exportState, rec, mode) : null, caps: ctx.caps,
    authorization: { host: target.hostname, acknowledged: true, at: auth.at || startedAt.toISOString(), by: auth.by || "operator" },
    fingerprints: { salt: ctx.saltStable ? "per-install (stable across scans)" : "per-run (not comparable across scans)" },
  } });

  try {
    ctx.progress("Target: " + redactUrl(targetUrl), "muted");
    if (rec && !mode) ctx.progress("Session \"" + rec.name + "\" has no login data yet - scanning as a guest only.", "warn");
    else ctx.progress(state ? ("Session \"" + (rec ? rec.name : "saved") + "\"" + (rec ? " [" + rec.label + "]" : "") + " - " + (mode === "partition" ? "live session partition" : "cookie restore from encrypted export") + ".") : "No session selected - scanning as a guest only.", state ? "info" : "warn");

    // 1) Primary pass (with the saved session if there is one).
    const primaryLabel = state ? "session" : "guest-primary";
    ctx.progress(state ? "Session pass: restoring saved session, capturing network + DOM..." : "Primary pass (guest, no session): capturing network + DOM...", "info");
    const live = mode === "partition";
    const p1 = await runPass(ctx, { label: primaryLabel, partition: live ? rec.partition : SCAN_PARTITION, live, useSession: !!state, state, targetUrl });
    emitScan("rs.pass.done", { label: p1.label, journal: p1.journal });
    const ev1 = passEvidence(p1.label, p1.collectors, p1.journal);
    const restore = ev1.evidence.sessionRestore;
    const sessionApplied = !!(state && restore && restore.applied > 0);
    if (state && restore && restore.mode === "partition") {
      ctx.progress("Live session partition: " + restore.total + " cookie(s) present.", restore.total ? "ok" : "warn");
    } else if (state) {
      ctx.progress("Session cookies applied: " + restore.applied + " of " + restore.total +
        (restore.failed.length ? " (" + restore.failed.length + " failed: " + restore.failed.map((f) => f.name).slice(0, 6).join(", ") + ")" : "") +
        (restore.skipped.length ? " (" + restore.skipped.length + " skipped)" : ""), restore.failed.length || !restore.applied ? "warn" : "ok");
    }
    ctx.progress((sessionApplied ? "Session" : "Primary") + " pass: HTTP " + (ev1.evidence.status || "?") + " | " + ev1.evidence.requests.length + " requests | " + (ev1.evidence.bodyStats.captured || 0) + " bodies captured", ev1.evidence.reachable ? "ok" : "warn");
    if (ev1.evidence.loadError) emitScan("rs.diag", { text: "Primary navigation error: " + ev1.evidence.loadError });
    if (ev1.evidence.navTimedOut) emitScan("rs.diag", { text: "Primary navigation hit the " + ctx.caps.navTimeoutMs / 1000 + "s timeout." });
    const passes = [ev1];

    // 2) Guest comparison pass: same capture and timing, fresh partition.
    if (state && !ctx.signal.aborted) {
      ctx.progress("Guest comparison pass (no session, same capture and timing)...", "info");
      try {
        const p2 = await runPass(ctx, { label: "guest", partition: GUEST_PARTITION, useSession: false, state: null, targetUrl });
        emitScan("rs.pass.done", { label: p2.label, journal: p2.journal });
        const ev2 = passEvidence(p2.label, p2.collectors, p2.journal);
        passes.push(ev2);
        ctx.progress("Guest pass: HTTP " + (ev2.evidence.status || "?") + " | " + ev2.evidence.requests.length + " requests", ev2.evidence.reachable ? "ok" : "warn");
      } catch (e) { emitScan("rs.diag", { text: "Guest pass failed: " + e.message }); }
    }

    // 3) Tool-made requests: first-party source maps (bounded, listed).
    ctx.progress("Checking for source maps...", "info");
    try { await processSourceMaps(ctx, { targetUrl, evidence: ev1.evidence, raw: p1.raw }, emitScan, session.fromPartition(SCAN_PARTITION)); }
    catch (e) { emitScan("rs.sourcemap.info", { overCap: 0, skippedThirdParty: [], error: e.message }); }

    const finishedAt = new Date();
    emitScan("rs.scan.end", {
      finishedAt: finishedAt.toISOString(), durationMs: finishedAt - startedAt,
      notes: [
        "One page load of the target URL " + (sessionApplied ? "with the saved session" : "without a session") + " (no crawling, no endpoint guessing, no fuzzing).",
        state ? "One guest load with identical capture and timing for access comparison." : "No guest comparison: without a saved session the primary load already is the guest view.",
        "Network, DOM, storage and response bodies (any status, text types) captured via Chrome DevTools Protocol.",
        "Secrets scanned from captured bodies (HTML incl. inline scripts), DOM inline scripts, storage values, request URLs/bodies and first-party source maps.",
      ],
    });
    const scanJournal = await ctx.scanJournal.close();

    // 4) Bundle from exactly what was journaled (what replay will see).
    ctx.progress("Analyzing evidence and building report...", "info");
    const bundle = finishBundle(reduceScanEvents(readJournal(scanJournal.file)), passes, { guard: guardStats() });
    const report = renderReport(bundle);
    const reportPath = ctx.scanDir.writeText("report.txt", report);
    ctx.scanDir.writeText("bundle.json", renderBundleJson(bundle));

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
    ctx.progress("Scan complete. Report ready (" + report.length + " chars).", "ok");
    return { ok: true, report, reportName, reportPath, summary, scanDir: ctx.scanDir.dir, bundle, guard: guardStats() };
  } catch (err) {
    ctx.progress("Scan failed: " + err.message, "error");
    try { await ctx.scanJournal.close(); } catch (e) {}
    return { ok: false, error: err.message, scanDir: ctx.scanDir.dir };
  } finally {
    await ctx.pool.close();
  }
}

module.exports = { performScan, SCAN_PARTITION, GUEST_PARTITION, sessionInfoOf };
