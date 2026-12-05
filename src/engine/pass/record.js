"use strict";

// Pass module: loads and Record Flow (v3 M2 pass split). Loads 1..N in the
// same partition, or the operator-driven recording (steps on navigations,
// SPA route changes, Mark / Snapshot; the tool never clicks). Shares the
// pass context P.

const { redactUrl } = require("../../redact/mask");
const { settle } = require("../settle");
const { loadWithTimeout } = require("./shared");

// Value-free summary of load i for the adaptive policy: the same wall
// detector the paywall analyzer uses, the document's status (and wait time),
// a bot challenge, the login verdict, view counters in storage / cookies.
const COUNTERISH = /(meter|view|count|article|read|visit|pv|quota|remaining|left|limit|credit)/i;
function liveSummary(P, i) {
  const { wallAt } = require("../../analyzers/paywall");
  const { summarizeDom } = require("../../collectors");
  const { loginVerdict } = require("../../model/evidence");
  const dom = P.liveSteps.dom[i] || null;
  const pe = { loads: [summarizeDom(i, dom)], text: P.liveSteps.text[i] ? [P.liveSteps.text[i]] : [], mutationsByLoad: P.liveSteps.mut[i] ? [P.liveSteps.mut[i]] : [] };
  let wall = false;
  try { wall = !!wallAt(pe, i).shown; } catch (e) {}
  const doc = (P.net.state && P.net.state.docSteps && P.net.state.docSteps[i]) || null;
  let rec = null;
  if (doc) for (const r of P.net.requests.values()) if (r.requestId === doc.requestId) { rec = r; break; }
  const h = (rec && rec.respHeaders) || {};
  const ra = parseInt(h["retry-after"], 10);
  const title = String((dom && dom.title) || "").trim();
  const { CHALLENGE_TITLE } = require("../../analyzers/botwall");
  const challenged = /challenge/i.test(String(h["cf-mitigated"] || "")) || /captcha|challenge|block/i.test(String(h["x-amzn-waf-action"] || "")) || (CHALLENGE_TITLE.test(title) && (!doc || [200, 403, 429, 503].includes(doc.status)));
  const counters = {};
  const snap = P.liveSteps.snap[i];
  if (snap) {
    for (const x of snap.items || []) if (x.num != null && COUNTERISH.test(x.key)) counters["s:" + x.key] = x.num;
    for (const c of snap.cookies || []) if (c.num != null && COUNTERISH.test(c.name)) counters["c:" + c.name] = c.num;
  }
  const words = dom && dom.content ? dom.content.wordCountApprox || 0 : 0;
  const ld = (dom && dom.jsonld) || [];
  return { wall, docStatus: doc ? doc.status : null, retryAfterSec: Number.isFinite(ra) ? ra : null, challenged, loginVerdict: loginVerdict(dom).verdict, counters,
    articleLike: words >= 150 || ld.some((x) => /Article|Posting|Story/i.test(String(x.type || ""))) || ((dom && dom.paywall && dom.paywall.totalIndicators) || 0) > 0 };
}

async function runSteps(P) {
  const { caps, ctx, emit, label, net, spec, step, targetUrl } = P;
  // ---- loads 1..N in the same partition (meters accumulate) ----------------
  // Every load: navigate, settle, body sweep, DOM scan, mutation timeline and a
  // value-free storage snapshot. Step names carry "#n" from the second load.
  const loads = Math.max(1, spec.loads || 1);
  const passStart = Date.now();
  const overDeadline = () => caps.passDeadlineMs && Date.now() - passStart > caps.passDeadlineMs;
  const stop = () => (ctx.signal && ctx.signal.aborted) || overDeadline();
  P.loadsDone = 0;
  const rec0 = spec.record || null;
  for (let i = 1; i <= (rec0 ? 0 : loads); i++) {
    const sfx = i === 1 ? "" : "#" + i;
    if (stop()) { step("load" + sfx, ctx.signal && ctx.signal.aborted ? "cancelled" : "skipped", { reason: ctx.signal && ctx.signal.aborted ? "scan cancelled" : "pass deadline reached" }); break; }
    if (i > 1 && spec.betweenLoadsMs) await new Promise((r) => setTimeout(r, spec.betweenLoadsMs));
    ctx.phase && ctx.phase(label, i, "navigate", "running");
    emit("rs.load.start", { step: i });
    const navI = await loadWithTimeout(P.win, (i > 1 && P.nextUrl) || targetUrl, caps.navTimeoutMs);
    if (i === 1) P.nav = navI;
    step("navigation" + sfx, navI.timedOut ? "timeout" : navI.ok ? "ok" : "failed: " + navI.error);
    if (i === 1) await P.shoot("load");
    ctx.phase && ctx.phase(label, i, "settle", "running");
    const s = await settle({
      activity: (now, idle, ll) => net.activity(now, idle, ll), lastActivity: () => net.state.lastActivity,
      maxMs: caps.settleMaxMs, idleMs: caps.settleIdleMs, minDwellMs: caps.minDwellMs, longLivedMs: caps.longLivedMs, signal: ctx.signal,
    });
    step("settle" + sfx, s.status === "idle" ? "ok" : s.status === "cancelled" ? "cancelled" : "timeout", { waitedMs: s.waitedMs, pendingAtEnd: s.pendingAtEnd, longLived: s.longLived });
    if (i === 1 || i === loads) await P.shoot(i === 1 ? "settled" : "settled#" + i);

    await P.analyzeStep(i, sfx);
    P.loadsDone = i;
    ctx.phase && ctx.phase(label, i, "load", "done");
    // Adaptive plan: the policy decides from a value-free summary of this load.
    if (spec.adaptive) {
      if (i === 1 && spec.siblingsFor && Array.isArray(P.rawLinks)) { try { spec.adaptive.setSiblings(spec.siblingsFor(P.rawLinks)); } catch (e) {} }
      const sum = liveSummary(P, i);
      const d = spec.adaptive.after(i, sum) || {};
      emit("rs.adaptive", { step: i, wall: !!sum.wall, stop: !!d.stop, reason: d.reason || null, plain: d.plain || null, nextUrl: d.nextUrl ? redactUrl(d.nextUrl) : null, waitMs: d.waitMs || null });
      if (d.stop) { P.adaptiveStop = d; break; }
      if (d.waitMs) await new Promise((r) => setTimeout(r, Math.min(d.waitMs, 30000)));
      if (d.nextUrl) P.nextUrl = d.nextUrl;
      else if (d.reason !== "backoff") P.nextUrl = P.nextUrl || null;
    }
  }
  if (rec0) {
    // ---- Record Flow: the operator drives a visible window; the tool never
    // clicks or types. Every main-frame navigation cuts a step automatically;
    // Mark step / Snapshot now cut a step on demand; Stop & analyze (or the
    // window being closed, or the time cap) ends the recording.
    const actions = [];
    let wake = null;
    const push = (a) => { actions.push(Object.assign({ t: Date.now() }, a)); if (wake) { const w = wake; wake = null; w(); } };
    const ctl = rec0.controller;
    if (ctl && ctl.on) ctl.on("action", push);
    let started = false;
    const onNav = (_e, url, isInPlace, isMainFrame) => { if (started && isMainFrame && !isInPlace && /^https?:/i.test(url)) push({ type: "navigation", url }); };
    P.win.webContents.on("did-start-navigation", onNav);
    // SPA route changes (history.pushState) become soft steps: they cut the
    // request attribution but skip the heavy per-step analysis.
    const onSpa = (_e, url, isMainFrame) => { if (started && isMainFrame && /^https?:/i.test(url)) push({ type: "spa", url }); };
    P.win.webContents.on("did-navigate-in-page", onSpa);
    let lastPath = (() => { try { return new URL(targetUrl).pathname; } catch (e) { return null; } })();
    const onClose = (e) => { if (!stopped) { e.preventDefault(); push({ type: "stop", reason: "recording window closed" }); } };
    let stopped = false;
    P.win.on("close", onClose);
    const maxMs = rec0.maxMs || 30 * 60 * 1000;
    const t0 = Date.now();
    let i = 1;
    ctx.phase && ctx.phase(label, 1, "navigate", "running");
    emit("rs.load.start", { step: 1 });
    emit("rs.recordStep", { step: 1, via: "start", url: redactUrl(targetUrl) });
    P.nav = await loadWithTimeout(P.win, targetUrl, caps.navTimeoutMs);
    step("navigation", P.nav.timedOut ? "timeout" : P.nav.ok ? "ok" : "failed: " + P.nav.error);
    // From here on every main-frame navigation is queued as a step, also
    // while step 1 is still being analyzed.
    started = true;
    const shortSettle = () => settle({ activity: (now, idle, ll) => net.activity(now, idle, ll), lastActivity: () => net.state.lastActivity, maxMs: 8000, idleMs: 1200, minDwellMs: 600, longLivedMs: caps.longLivedMs, signal: ctx.signal });
    await shortSettle();
    await P.shoot("load");
    await P.analyzeStep(1, "");
    P.loadsDone = 1;
    ctx.progress("Recording: navigate, log in, open pricing / checkout / account pages yourself. Use Mark step, Snapshot now, then Stop & analyze.", "info");
    // Test mode only (src/app/lifecycle.js sets it from RS_TEST_DRIVER_JS):
    // the operator's clicks, scripted, in the page's own world.
    // Re-run on every page the recording lands on (a script dies with its
    // page; the driver keeps its own progress in sessionStorage).
    const runDriver = () => { if (ctx.testMode && rec0.driverJs) P.win.webContents.executeJavaScript(rec0.driverJs, true).catch((e) => ctx.progress("Test driver error: " + String(e && e.message || e).slice(0, 160), "warn")); };
    runDriver();
    let stopReason = null;
    while (!stopReason) {
      if (ctx.signal && ctx.signal.aborted) { stopReason = "scan cancelled"; break; }
      if (Date.now() - t0 > maxMs) { stopReason = "time cap (" + Math.round(maxMs / 60000) + " min) reached"; break; }
      if (!actions.length) await new Promise((r) => { wake = r; setTimeout(r, Math.min(1000, Math.max(0, maxMs - (Date.now() - t0)))); });
      const a = actions.shift();
      if (!a) continue;
      if (a.type === "stop") { stopReason = a.reason || "stopped by the operator"; break; }
      // A redirect chain (navigations < 500 ms apart) is one step; navigations
      // that only queued up while an earlier step was analyzed are all steps.
      const nextNav = () => actions.find((x) => x.type === "navigation");
      if (a.type === "navigation") { await new Promise((r) => setTimeout(r, 300)); const nn = nextNav(); if (nn && nn.t - a.t < 500) continue; }
      if (a.type === "spa") {
        let p = null; try { p = new URL(a.url).pathname; } catch (e) {}
        // Query / hash-only changes, repeats of the current route and
        // replaceState bursts (< 250 ms) are not steps.
        const nx = actions.find((x) => x.type === "spa" || x.type === "navigation");
        if (!p || p === lastPath || (nx && nx.t - a.t < 250)) continue;
        lastPath = p;
        i++;
        emit("rs.load.start", { step: i, soft: true, at: a.t });
        emit("rs.recordStep", { step: i, via: "spa", soft: true, url: redactUrl(a.url), at: a.t });
        P.loadsDone = i;
        continue;
      }
      const stepUrl = a.type === "navigation" && a.url ? a.url : P.win.webContents.getURL() || "";
      try { lastPath = new URL(stepUrl).pathname; } catch (e) {}
      i++;
      const sfx = "#" + i;
      // The page already moved on (later actions queued while an earlier
      // step was analyzed): the step is cut at its own time, but its DOM is
      // gone - no per-step analysis of a page that is no longer shown.
      const stale = actions.some((x) => x.type === "navigation" || x.type === "spa");
      emit("rs.load.start", { step: i, at: a.t });
      emit("rs.recordStep", { step: i, via: a.type, label: a.label ? String(a.label).slice(0, 80) : null, url: redactUrl(stepUrl), at: a.t, stale: stale || undefined });
      ctx.phase && ctx.phase(label, i, a.type, "running");
      if (stale) { P.loadsDone = i; ctx.phase && ctx.phase(label, i, "step", "done"); continue; }
      await shortSettle();
      if (a.type === "snapshot" || a.type === "mark") await P.shoot("step" + sfx);
      await P.analyzeStep(i, sfx);
      if (a.type === "navigation") runDriver();
      P.loadsDone = i;
      ctx.phase && ctx.phase(label, i, "step", "done");
    }
    stopped = true;
    try { P.win.webContents.removeListener("did-start-navigation", onNav); P.win.webContents.removeListener("did-navigate-in-page", onSpa); P.win.removeListener("close", onClose); } catch (e) {}
    if (ctl && ctl.removeListener) ctl.removeListener("action", push);
    step("recording", "ok", { steps: P.loadsDone, stoppedBy: stopReason, minutes: Math.round((Date.now() - t0) / 6000) / 10 });
    ctx.progress("Recording stopped (" + stopReason + "): " + P.loadsDone + " step(s). Analyzing...", "info");
  } else step("loads", P.loadsDone === loads ? "ok" : "partial", { requested: loads, completed: P.loadsDone });
}

module.exports = { runSteps, liveSummary };
