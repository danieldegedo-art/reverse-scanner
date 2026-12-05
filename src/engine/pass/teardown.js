"use strict";

// Pass module: drain and teardown (v3 M2 pass split). Drain capture work,
// unload hop for beacons, backstop reconciliation, net log; then release
// everything in order whatever happened. Shares the pass context P.

const backstop = require("../backstop");
const { withTimeout } = require("../cdp");
const { loadWithTimeout } = require("./shared");

async function drainAndReconcile(P) {
  const { bodyState, capHit, caps, emit, frameBatches, net, ownCreds, pending, rawMethod, rawUrl, ses, step, streams } = P;
  // ---- drain, unload hop (beacons), drain again ------------------------------
  for (const [k, fb] of frameBatches) P.flushFrames(k, k.includes("|") ? k.split("|")[0] : "");
  // Streams that never finished (long-lived SSE, subscriptions): what was
  // received so far is analyzed as an unfinished body.
  for (const [k, st] of streams) {
    if (st.done || !st.bytes) continue;
    const rec = net.requests.get(k);
    if (rec) { const bs = bodyState.get(rec.requestId) || {}; if (!bs.queued) { if (!rec.status) rec.status = 200; P.queueBody(rec, "stream (unfinished)"); } }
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
  P.drained = await drainUntil(caps.bodyDrainMs);
  if (P.attached && caps.unloadHop !== false) {
    // Navigate away while still attached so pagehide/unload beacons (e.g.
    // "article viewed" meter pings) are captured.
    const hop = await loadWithTimeout(P.win, "about:blank", 3000);
    await new Promise((r) => setTimeout(r, 400));
    step("unloadHop", hop.timedOut ? "timeout" : hop.ok ? "ok" : "failed: " + hop.error);
    P.drained = (await drainUntil(4000)) === "ok" && P.drained === "ok" ? "ok" : "timeout";
  }
  const done = P.pendingDone;
  if (done < pending.length) capHit("unfinished capture work at pass end (abandoned)", caps.bodyDrainMs + " ms drain", pending.length - done);
  emit("rs.ownCreds", { fps: Array.from(ownCreds.entries()).map(([fp, where]) => ({ fp, where })) });
  const bstats = net.finalize().data.bodyStats;
  step("bodies", P.drained === "ok" ? (bstats.failed ? "partial" : "ok") : "timeout", Object.assign({}, bstats));
  // ---- backstops -------------------------------------------------------------
  P.tapRes = P.tap.stop();
  const rec = backstop.reconcile(P.tapRes, Array.from(rawUrl.entries()).map(([k, u]) => ({ method: rawMethod.get(k), rawUrl: u })));
  emit("rs.backstop", rec);
  step("backstop", rec.ok ? (rec.missingFromCdp ? "partial" : "ok") : "failed: " + rec.error, rec.ok ? { cdp: rec.cdpTotal, webRequest: rec.webRequestTotal, missingFromCdp: rec.missingFromCdp } : null);
  if (P.netlogHandle) {
    const nl = await backstop.stopNetLog(ses, P.netlogHandle);
    P.netlogDone = true;
    emit("rs.netlog", nl);
    step("netLog", nl.ok ? "ok" : "failed: " + (nl.error || "unknown"), nl.ok ? { requests: nl.requests, hosts: nl.hostCount } : null);
  }
}

async function release(P) {
  const { capLedger, childWindows, emit, label, live, navStarted, ses } = P;
  try { if (P.guard) P.guard.uninstall(); } catch (e) {}
  try { if (P.tap && !P.tapRes) P.tap.stop(); } catch (e) {}
  try { if (P.netlogHandle && !P.netlogDone) await backstop.stopNetLog(ses, P.netlogHandle); } catch (e) {}
  try { if (P.onCookie) ses.cookies.removeListener("changed", P.onCookie); } catch (e) {}
  if (live) { try { await withTimeout(ses.clearCache(), 5000, null); } catch (e) {} }
  for (const cw of childWindows) { try { cw.destroy(); } catch (e) {} }
  if (P.attached && P.mux) { try { await P.mux.send("Network.disable", {}, { timeoutMs: 4000 }); } catch (e) {} try { P.mux.detach(); } catch (e) {} }
  try { if (P.win) P.win.destroy(); } catch (e) {}
  try { emit("rs.caps", { caps: Array.from(capLedger.values()) }); } catch (e) {}
  try { emit("rs.pass.end", { label, navMs: Date.now() - navStarted, navOk: !!P.nav.ok, navTimedOut: !!P.nav.timedOut, navError: P.nav.ok ? null : P.nav.error || null, error: P.passError ? String(P.passError.message || P.passError).slice(0, 300) : null }); } catch (e) {}
}

module.exports = { drainAndReconcile, release };
