"use strict";

// Pass module: targets (v3 M2 pass split). Partition and window set-up, CDP
// attach of the page and every child target (enables first, paused children
// resumed right behind them), popups, console and navigation hooks.
// Shares the pass context P.

const backstop = require("../backstop");
const path = require("path");
const sessionLib = require("../../sessions/apply");
const { BrowserWindow } = require("electron");
const { CdpMux, cdpStatus, withTimeout } = require("../cdp");
const { OBSERVER_SOURCE, OBSERVER_WORLD_ID } = require("../../collectors/inpage/observer");
const { hardenPartition } = require("../../app/security");
const { redactFreeText, redactUrl } = require("../../redact/mask");
const { storageKeyOf } = require("../pass-helpers");
const { MAX_CONSOLE, MAX_POPUPS, cleanUserAgent, loadWithTimeout } = require("./shared");

function createTargets(P) {
  const { caps, emit, pending, routes, sidExtra } = P;
  // ---- per-target CDP setup -------------------------------------------------
  const scriptsMode = caps.scriptInventory || "metadata";
  // "off" | "metadata" | "source"
  const domainsFor = (type) => {
    const isPage = type === "page" || type === "iframe";
    // enableDurableMessages keeps response bytes in the network service, so
    // bodies survive navigations and teardown (Chromium >= 123; older engines
    // ignore the flag). Buffer sizes come from the profile.
    const d = [["Network.enable", { maxTotalBufferSize: caps.cdpTotalBuffer || 100e6, maxResourceBufferSize: caps.cdpResourceBuffer || 12e6, maxPostDataSize: 65536, enableDurableMessages: caps.durableBodies !== false }]];
    if (isPage) d.push(["Page.enable", {}], ["Page.setLifecycleEventsEnabled", { enabled: true }], ["DOMStorage.enable", {}], ["Audits.enable", {}]);
    d.push(["Log.enable", {}]);
    if (P.scriptsMode !== "off") d.push(["Debugger.enable", { maxScriptsCacheSize: 16e6 }], ["Debugger.setSkipAllPauses", { skip: true }]);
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
      try { P.handleEvent(mux, sid, sessionId || undefined, prefix, method, params); }
      catch (e) { P.handlerErrors++; if (P.handlerErrors <= 20) emit("rs.error", { where: method, message: String(e && e.message || e).slice(0, 200) }, sidExtra(sid)); }
    });
    routes.set(prefix || "", { mux, cdpSid: undefined, type: prefix ? "popup" : "page" });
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
      try { res = await withTimeout(P.enableAll(route, ti.type, resume), 6000, { __timeout: true }); }
      catch (e) { res = { error: String(e && e.message || e).slice(0, 120) }; }
      finally { resume(); }
      try { emit("rs.target.ready", { sid: childSid, type: ti.type, domains: res }); } catch (e) {}
    })());
  }
  return { scriptsMode, enableAll, attachMux, onAttached };
}

async function setupSession(P) {
  const { caps, ctx, emit, label, live, partition, ses, spec, state, step, target, useSession } = P;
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
  P.tap = backstop.startWebRequestTap(ses);
  // Record Flow charge guard (on by default): cancel payment confirmations at
  // known payment-provider endpoints; every block is journaled.
  // The charge guard: always on in Record Flow (unless a test turns it off)
  // and on every page the automatic plan loads (spec.chargeGuard).
  P.guard = (spec.record && spec.record.chargeGuard !== false) || (!spec.record && spec.chargeGuard === true)
    ? require("../chargeguard").install(ses, (b) => { emit("rs.chargeGuard", { rule: b.rule, method: b.method, url: redactUrl(b.url), resourceType: b.resourceType }); ctx.progress("Charge guard blocked " + b.method + " " + redactUrl(b.url) + " (" + b.rule + ")", "warn"); })
    : null;
  emit("rs.chargeGuardState", { enabled: !!(P.guard && P.guard.ok), requested: !!spec.record || spec.chargeGuard === true, off: !!(spec.record && spec.record.chargeGuard === false), error: P.guard && !P.guard.ok ? P.guard.error : null });
  // The Chromium net log (full URLs) is OFF unless explicitly enabled: the
  // per-request CDP / webRequest ledger covers coverage, and a crash used to
  // leave the raw log on disk.
  P.netlogHandle = caps.netLog !== true ? null : await backstop.startNetLog(ses, path.join(ctx.scanDir.passDir(label), "netlog.raw.json"), caps.netLogMaxBytes);
  P.onCookie = (_e, cookie, cause, removed) => emit("rs.cookieChange", { name: String(cookie.name).slice(0, 128), domain: cookie.domain, path: cookie.path, cause, removed: !!removed, httpOnly: !!cookie.httpOnly, secure: !!cookie.secure, sameSite: cookie.sameSite, session: !!cookie.session, valueLength: String(cookie.value || "").length });
  ses.cookies.on("changed", P.onCookie);
  P.recordMode = !!spec.record;
  P.win = new BrowserWindow({
    show: P.recordMode, width: 1280, height: caps.viewportHeight || 900, title: P.recordMode ? "Recording - " + (target ? target.host : "") + " (Stop & analyze in the main window)" : undefined,
    // Offscreen rendering: the page renders and paints (lifecycle paint events,
    // screenshots) without any on-screen window. 30 fps keeps requestAnimationFrame
    // unthrottled for page logic while sparing the CPU of older machines.
    // Offscreen device scale factor pinned to 1 (Electron 42 changed the OSR
    // default): page DPR and screenshot sizes stay stable across platforms.
    webPreferences: { partition, contextIsolation: true, nodeIntegration: false, sandbox: true, backgroundThrottling: false, offscreen: !P.recordMode && caps.offscreen !== false ? { deviceScaleFactor: 1 } : false },
  });
  P.win.webContents.setAudioMuted(true);
  if (!P.recordMode && caps.offscreen !== false) { try { P.win.webContents.setFrameRate(caps.offscreenFps || 30); } catch (e) {} }
}

async function installWindowHooks(P) {
  const { childWindows, emit, label, partition, pending, scanForSecrets, spec, useSession } = P;
  // ---- popups: adopted into the same partition (bounded), fully captured ----
  P.win.webContents.setWindowOpenHandler((d) => {
    if (P.popupCount >= MAX_POPUPS) { emit("rs.popup", { url: redactUrl(d.url), disposition: d.disposition, adopted: false, reason: "popup cap reached" }); return { action: "deny" }; }
    P.popupCount++;
    emit("rs.popup", { url: redactUrl(d.url), disposition: d.disposition, adopted: true, index: P.popupCount });
    return { action: "allow", overrideBrowserWindowOptions: { show: !!spec.record, webPreferences: { partition, contextIsolation: true, nodeIntegration: false, sandbox: true, backgroundThrottling: false } } };
  });
  P.win.webContents.on("did-create-window", (child) => {
    childWindows.push(child);
    child.webContents.setAudioMuted(true);
    child.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    const prefix = "popup" + childWindows.length;
    try {
      const pm = new CdpMux(child.webContents);
      pm.attach();
      P.attachMux(pm, prefix);
      pending.push(withTimeout(P.enableAll({ mux: pm, cdpSid: undefined }, "page"), 6000, null).then((r) => emit("rs.target", { sid: prefix, parentSid: "", type: "popup", url: null, waiting: false, domains: r })));
    } catch (e) { emit("rs.target", { sid: prefix, parentSid: "", type: "popup", error: e.message }); }
  });
  // Console messages (all worlds): raw text secret-scanned; stored guarded and truncated.
  // Electron >= 35 passes one details object (level as a string); the old
  // positional arguments are deprecated. Both forms are accepted; levels are
  // normalized to the numeric scale the collectors use (0..3).
  const LEVEL_NUM = { verbose: 0, debug: 0, info: 1, log: 1, warning: 2, warn: 2, error: 3 };
  P.win.webContents.on("console-message", (details, legacyLevel, legacyMessage, legacyLine, legacySource) => {
    const d = details || {};
    const level = typeof d.level === "string" ? (LEVEL_NUM[d.level] != null ? LEVEL_NUM[d.level] : 1) : legacyLevel;
    const message = d.message != null ? d.message : legacyMessage;
    const line = d.lineNumber != null ? d.lineNumber : legacyLine;
    const sourceId = d.sourceId != null ? d.sourceId : legacySource;
    if (++P.consoleCount > MAX_CONSOLE) return;
    scanForSecrets(message, "[" + label + "] console message");
    // Page-authored text: session passes keep its length only (names cannot be
    // detected by pattern); guest passes keep the redacted text.
    emit("rs.console", { level, text: useSession ? "[text:len=" + String(message || "").length + "]" : redactFreeText(message, 160), textLength: String(message || "").length, source: sourceId ? redactUrl(sourceId) : null, line });
  });
  // Mutation-timeline observer: injected as soon as the main frame commits.
  P.win.webContents.on("did-navigate", (_e, url) => {
    if (!/^https?:/i.test(url)) return;
    P.win.webContents.executeJavaScriptInIsolatedWorld(OBSERVER_WORLD_ID, [{ code: OBSERVER_SOURCE }], false).catch(() => {});
    // Chromium reports DOMStorage changes only for storage areas DevTools is
    // tracking: start tracking both areas of the committed origin (the item
    // values returned here are discarded, never journaled).
    if (P.attached && P.mainFrameId) {
      (async () => {
        const sk = await storageKeyOf(P.mux, P.mainFrameId, 2000);
        if (!sk || !sk.storageKey) return;
        for (const isLocalStorage of [true, false]) await P.mux.send("DOMStorage.getDOMStorageItems", { storageId: { storageKey: sk.storageKey, isLocalStorage } }, { timeoutMs: 2000 });
      })().catch(() => {});
    }
  });
}

async function attachPage(P) {
  const { capabilities, caps, ctx, emit, live, routes, spec, state, step, target, useSession } = P;
  // Load about:blank FIRST so a renderer exists before CDP domains are enabled.
  try { await loadWithTimeout(P.win, "about:blank", 8000); } catch (e) {}
  // Warm up the hidden window's display surface so the first screenshot works.
  if (caps.screenshots !== false) { try { await withTimeout(P.win.webContents.capturePage(undefined, { stayHidden: true }), 3000, null); } catch (e) {} }
  P.mux = new CdpMux(P.win.webContents);
  try { P.mux.attach(); P.attached = true; step("debugger", "ok"); }
  catch (e) { step("debugger", "failed: " + e.message); ctx.progress("Debugger attach failed: " + e.message, "warn"); }
  if (P.attached) {
    P.attachMux(P.mux, "");
    const dres = await P.enableAll(routes.get(""), "page");
    step("network", dres["Network.enable"]);
    step("page", dres["Page.enable"]);
    step("domains", Object.values(dres).every((v) => v === "ok") ? "ok" : "partial", dres);
    if (spec.scriptsDisabled) step("scriptsDisabled", cdpStatus(await P.mux.send("Emulation.setScriptExecutionDisabled", { value: true }, { timeoutMs: 3000 })));
    // Capability probe: which optional CDP features this engine supports. A
    // missing method answers "'X' wasn't found"; an existing one rejects the
    // dummy argument. Features the engine lacks are NOT DETERMINED, never "none".
    const probe = async (name, method, params) => {
      const r = await P.mux.send(method, params, { timeoutMs: 2000 });
      const err = r && r.__error ? String(r.__error) : "";
      capabilities[name] = r && r.__timeout ? "timeout" : /wasn't found|not found.*method|Unknown method|is not supported/i.test(err) && err.indexOf(method) !== -1 ? "unsupported" : "ok";
    };
    await probe("streamResourceContent", "Network.streamResourceContent", { requestId: "rs-capability-probe" });
    await probe("deviceBoundSessions", "Network.enableDeviceBoundSessions", { enable: false });
    await probe("preload", "Preload.disable", {});
    await probe("storageKey", "Storage.getStorageKey", { frameId: "rs-capability-probe" });
    capabilities.durableBodies = caps.durableBodies !== false ? "requested" : "off";
    emit("rs.capabilities", { electron: process.versions.electron || null, chromium: process.versions.chrome || null, features: Object.assign({}, capabilities) });
    await P.mux.send("Network.enableReportingApi", { enable: true }, { timeoutMs: 3000 });
    await P.mux.send("ServiceWorker.enable", {}, { timeoutMs: 3000 });
    const tree = await P.mux.send("Page.getFrameTree", {}, { timeoutMs: 5000 });
    if (tree && tree.frameTree && tree.frameTree.frame) P.mainFrameId = tree.frameTree.frame.id;
    emit("rs.frameTree", { mainFrameId: P.mainFrameId });

    if (!live && useSession && state && target) {
      const originEntry = (state.origins || []).find((o) => o.origin === target.origin);
      if (originEntry && (Object.keys(originEntry.localStorage || {}).length || Object.keys(originEntry.sessionStorage || {}).length)) {
        const seed = "(() => { try { if (location.origin !== " + JSON.stringify(target.origin) + ") return;" +
          " if (sessionStorage.getItem('__rs_seeded')) return; sessionStorage.setItem('__rs_seeded','1');" +
          " const ls = " + JSON.stringify(originEntry.localStorage || {}) + "; for (const k in ls) try { localStorage.setItem(k, ls[k]); } catch(e){}" +
          " const ss = " + JSON.stringify(originEntry.sessionStorage || {}) + "; for (const k in ss) try { sessionStorage.setItem(k, ss[k]); } catch(e){} } catch(e){} })();\n//# sourceURL=__rs_scanner__/storage-seed.js";
        const r = await P.mux.send("Page.addScriptToEvaluateOnNewDocument", { source: seed });
        step("storageSeed", cdpStatus(r), { origin: target.origin, keys: Object.keys(originEntry.localStorage || {}).length + Object.keys(originEntry.sessionStorage || {}).length });
      } else step("storageSeed", "not applicable", { reason: "no saved storage for " + (target && target.origin) });
    }
  }
}

module.exports = { createTargets, setupSession, installWindowHooks, attachPage };
