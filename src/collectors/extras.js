"use strict";

// Pure reducers for the capture-engine evidence beyond the network:
// targets & popups, frames & navigations, diagnostics (Audits issues, browser
// log, console, Reporting API), storage (writes, cookie changes, cookie dump,
// IndexedDB / Cache Storage / service workers), scripts & stylesheets, and
// backstops & visuals (webRequest reconciliation, net log summary,
// screenshots, mutation timeline, environment).

const cap = (arr, n, item) => { if (arr.length < n) arr.push(item); else arr.dropped = (arr.dropped || 0) + 1; };

function createTargetsCollector() {
  const targets = new Map(); const popups = [];
  return {
    name: "targets", version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      if (ev.m === "rs.target") targets.set(p.sid, Object.assign(targets.get(p.sid) || {}, { sid: p.sid, parentSid: p.parentSid, type: p.type, url: p.url, waiting: !!p.waiting, error: p.error || null }));
      else if (ev.m === "rs.target.ready") { const t = targets.get(p.sid) || { sid: p.sid, type: p.type }; t.ready = true; t.domainsOk = p.domains && !p.domains.__timeout ? Object.values(p.domains).every((v) => v === "ok") : false; targets.set(p.sid, t); }
      else if (ev.m === "rs.target.detached") { const t = targets.get(p.sid); if (t) t.detached = true; }
      else if (ev.m === "rs.popup") popups.push({ url: p.url, disposition: p.disposition, adopted: !!p.adopted, reason: p.reason || null });
    },
    finalize() {
      const list = Array.from(targets.values());
      const byType = {};
      list.forEach((t) => { byType[t.type || "?"] = (byType[t.type || "?"] || 0) + 1; });
      return { status: "ok", data: { targets: list, byType, popups } };
    },
  };
}

function createPageCollector() {
  const frames = new Map(); const spa = []; const lifecycle = []; const dialogs = []; const frameDoms = []; const windowOpens = []; const clientRedirects = [];
  let step = 1;
  let mainFrameId = null, t0 = null;
  return {
    name: "page", version: 1,
    onEvent(ev) {
      const p = ev.p || {}, sid = ev.sid || "";
      switch (ev.m) {
        case "rs.frameTree": mainFrameId = p.mainFrameId; break;
        case "rs.pass.start": t0 = ev.t; break;
        case "Page.frameAttached": if (!frames.has(p.frameId)) frames.set(p.frameId, { frameId: p.frameId, parentFrameId: p.parentFrameId || null, sid, url: null }); break;
        case "Page.frameNavigated": {
          const f = p.frame || {};
          frames.set(f.id, Object.assign(frames.get(f.id) || {}, { frameId: f.id, parentFrameId: f.parentId || null, sid, url: f.url, origin: f.securityOrigin || null, mimeType: f.mimeType || null, adFrame: f.adFrameStatus ? f.adFrameStatus.adFrameType : null, crossOriginIsolated: f.crossOriginIsolatedContextType || null, secureContext: f.secureContextType || null }));
          break;
        }
        case "Page.navigatedWithinDocument": if (!sid && (!mainFrameId || p.frameId === mainFrameId)) cap(spa, 50, { url: p.url, t: t0 ? ev.t - t0 : null }); break;
        case "Page.lifecycleEvent": if (!sid && (!mainFrameId || p.frameId === mainFrameId) && /^(DOMContentLoaded|load|networkIdle|networkAlmostIdle|firstContentfulPaint|firstMeaningfulPaint)$/.test(p.name)) cap(lifecycle, 60, { name: p.name, t: t0 ? ev.t - t0 : null }); break;
        case "rs.dialog": dialogs.push({ type: p.type, dismissed: !!p.dismissed, sid }); break;
        case "Page.windowOpen": cap(windowOpens, 20, { url: p.url, userGesture: !!p.userGesture }); break;
        case "rs.load.start": step = p.step || 1; break;
        // Client-side redirects of the main frame: meta refresh, JavaScript
        // (location / form), HTTP Refresh header - reported with their reason.
        case "Page.frameRequestedNavigation":
          if (!sid && (!mainFrameId || p.frameId === mainFrameId) && /^(metaTagRefresh|scriptInitiated|httpHeaderRefresh|formSubmissionGet|formSubmissionPost|pageBlockInterstitial|initialFrameNavigation)$/.test(p.reason || "") && !/^(about:|data:)/.test(p.url || "")) cap(clientRedirects, 30, { step, reason: p.reason, url: p.url, disposition: p.disposition || null, t: t0 ? ev.t - t0 : null });
          break;
        case "rs.frameDom": cap(frameDoms, 20, { sid: p.sid, frameId: p.frameId, url: p.url, crossProcess: !!p.crossProcess, dom: p.result }); break;
        default: break;
      }
    },
    finalize() {
      const fl = Array.from(frames.values()).filter((f) => f.frameId !== mainFrameId).slice(0, 100);
      return { status: "ok", data: { frames: fl, spaNavigations: spa, lifecycle, dialogs, windowOpens, frameDoms, clientRedirects: clientRedirects.filter((x) => x.reason !== "initialFrameNavigation") } };
    },
  };
}

function createDiagnosticsCollector() {
  const issues = new Map(); const logs = { counts: {}, samples: [] }; const consoleMsgs = { counts: {}, samples: [], total: 0 }; const reports = [];
  return {
    name: "diagnostics", version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      switch (ev.m) {
        case "Audits.issueAdded": {
          const code = (p.issue && p.issue.code) || "Unknown";
          const e = issues.get(code) || { code, count: 0, samples: [] };
          e.count++; if (e.samples.length < 5) e.samples.push(p.issue.details || null);
          issues.set(code, e);
          break;
        }
        case "Log.entryAdded": {
          const e = p.entry || {}; const k = (e.source || "?") + ":" + (e.level || "?");
          logs.counts[k] = (logs.counts[k] || 0) + 1; cap(logs.samples, 30, { source: e.source, level: e.level, text: e.text, url: e.url });
          break;
        }
        case "rs.console": {
          const lv = ["verbose", "info", "warning", "error"][p.level] || String(p.level);
          consoleMsgs.total++; consoleMsgs.counts[lv] = (consoleMsgs.counts[lv] || 0) + 1; cap(consoleMsgs.samples, 30, { level: lv, text: p.text, source: p.source });
          break;
        }
        case "Network.reportingApiReportAdded": cap(reports, 50, p.report); break;
        default: break;
      }
    },
    finalize() { return { status: "ok", data: { issues: Array.from(issues.values()), logs, console: consoleMsgs, reports } }; },
  };
}

function createStorageCollector() {
  const writes = []; const keys = new Map(); const cookieChanges = []; const changeCounts = { set: 0, removed: 0 };
  let cookies = null, cookiesVia = null, inventory = null;
  const snapshots = [];
  const registrations = new Map(); const versions = new Map();
  return {
    name: "storage", version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      switch (ev.m) {
        case "DOMStorage.domStorageItemAdded": case "DOMStorage.domStorageItemUpdated": case "DOMStorage.domStorageItemRemoved": case "DOMStorage.domStorageItemsCleared": {
          const op = ev.m.replace("DOMStorage.domStorageItem", "").replace("sCleared", "Cleared").toLowerCase();
          const area = p.storageId && p.storageId.isLocalStorage ? "localStorage" : "sessionStorage";
          const origin = (p.storageId && (p.storageId.securityOrigin || p.storageId.storageKey)) || null;
          cap(writes, 500, { op, area, origin, key: p.key || null, length: p.newValueLength != null ? p.newValueLength : null, shape: p.newValueShape || null });
          if (p.key) { const k = area + "|" + origin + "|" + p.key; const e = keys.get(k) || { area, origin, key: p.key, ops: 0, lastShape: null }; e.ops++; e.lastShape = p.newValueShape || e.lastShape; keys.set(k, e); }
          break;
        }
        case "rs.cookieChange": cap(cookieChanges, 500, p); if (p.removed) changeCounts.removed++; else changeCounts.set++; break;
        case "rs.cookies": cookies = p.cookies; cookiesVia = p.via; break;
        case "rs.storageInventory": inventory = p; break;
        case "rs.storageSnapshot": snapshots.push({ step: p.step, items: p.items, cookies: p.cookies }); break;
        case "ServiceWorker.workerRegistrationUpdated": for (const r of p.registrations || []) registrations.set(r.registrationId, r); break;
        case "ServiceWorker.workerVersionUpdated": for (const v of p.versions || []) versions.set(v.versionId, v); break;
        default: break;
      }
    },
    finalize() {
      return { status: "ok", data: {
        writes, keysWritten: Array.from(keys.values()).slice(0, 200), cookieChanges, cookieChangeCounts: changeCounts,
        cookies, cookiesVia, inventory, snapshots, serviceWorkers: { registrations: Array.from(registrations.values()), versions: Array.from(versions.values()) },
      } };
    },
  };
}

function createScriptsCollector() {
  const scripts = new Map(); const sheets = []; const sources = new Map(); let own = 0;
  return {
    name: "scripts", version: 1,
    onEvent(ev) {
      const p = ev.p || {}, sid = ev.sid || "";
      if (ev.m === "Debugger.scriptParsed" || ev.m === "Debugger.scriptFailedToParse") {
        // The scanner's own injected code is not page evidence.
        // Electron-internal bundles and constant engine stubs are not page code either.
        if (/^__rs_scanner__\//.test(p.url || "") || /^node:\/\/electron\//.test(p.url || "") || p.isolated || (!p.url && (p.length || 0) <= 8)) { own++; return; }
        if (scripts.size >= 3000) return;
        scripts.set(sid + "|" + p.scriptId, { sid, scriptId: p.scriptId, url: p.url || "", length: p.length, hash: p.hash, isModule: !!p.isModule, sourceMapURL: p.sourceMapURL || null, hasSourceURL: !!p.hasSourceURL, embedder: p.embedderName || null, failed: !!p.failed, language: p.scriptLanguage || null });
      } else if (ev.m === "CSS.styleSheetAdded") cap(sheets, 500, p.header);
      else if (ev.m === "rs.scriptSource") sources.set((p.sid || "") + "|" + p.scriptId, p);
    },
    urlOf(sid, scriptId) { const x = scripts.get((sid || "") + "|" + scriptId); return x ? x.url || "" : null; },
    // Scripts the network layer cannot see: eval/new Function/inline code
    // without a URL, or with a //# sourceURL.
    pendingSources() { return Array.from(scripts.values()).filter((s) => (!s.url || s.hasSourceURL) && !s.failed && (s.length || 0) > 0); },
    finalize() {
      const list = Array.from(scripts.values());
      const counts = { total: list.length, withUrl: list.filter((s) => /^https?:/.test(s.url)).length, noUrl: list.filter((s) => !s.url).length, modules: list.filter((s) => s.isModule).length, withSourceMap: list.filter((s) => s.sourceMapURL).length, failedToParse: list.filter((s) => s.failed).length, wasm: list.filter((s) => s.language === "WebAssembly").length, fromWorkers: list.filter((s) => s.sid).length, scannerOwnExcluded: own };
      for (const s of list) { const src = sources.get(s.sid + "|" + s.scriptId); if (src) { s.sha256 = src.sha256; s.sourceSize = src.size; } }
      return { status: "ok", data: { scripts: list.slice(0, 1000), counts, stylesheets: sheets.slice(0, 200), stylesheetCounts: { total: sheets.length, inline: sheets.filter((h) => h && h.isInline).length, constructed: sheets.filter((h) => h && h.isConstructed).length } } };
    },
  };
}

function createExtrasCollector() {
  let backstop = null, netlog = null, mutations = null, env = null;
  const screenshots = [], mutationsByLoad = [];
  return {
    name: "extras", version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      if (ev.m === "rs.backstop") backstop = p;
      else if (ev.m === "rs.netlog") netlog = p;
      else if (ev.m === "rs.mutations") { if (!p.step || p.step === 1) mutations = p; mutationsByLoad.push(p); }
      else if (ev.m === "rs.screenshot") screenshots.push(p);
      else if (ev.m === "rs.env") env = p;
    },
    finalize() { return { status: "ok", data: { backstop, netlog, mutations, mutationsByLoad, screenshots, env } }; },
  };
}

// Paywall content accounting per load (counts only; shingles never journaled)
// and vendor probes (catalog selectors / globals present).
function createContentCollector() {
  const text = [], vendor = [];
  return {
    name: "content", version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      if (ev.m === "rs.text") text.push(p);
      else if (ev.m === "rs.vendor") vendor.push(p);
    },
    finalize() { return { status: "ok", data: { text, vendor } }; },
  };
}

// JS static analysis of inline scripts, own-credential fingerprints and
// library version probes.
function createStaticCollector() {
  const inline = [], libProbe = [], urlSignals = [];
  let own = [], listeners = null;
  return {
    name: "static", version: 1,
    onEvent(ev) {
      const p = ev.p || {};
      if (ev.m === "rs.static") { if (inline.length < 200) inline.push({ source: p.source, static: p.static, evt: ev.seq }); }
      else if (ev.m === "rs.ownCreds") own = p.fps || [];
      else if (ev.m === "rs.libProbe") libProbe.push(...(p.libs || []));
      else if (ev.m === "rs.urlSignals") { if (urlSignals.length < 400) urlSignals.push(Object.assign({ sid: ev.sid || "" }, p)); }
      else if (ev.m === "rs.listeners") listeners = p;
    },
    finalize() { return { status: "ok", data: { inline, ownCreds: own, libProbe, urlSignals, listeners } }; },
  };
}

module.exports = { createStaticCollector, createContentCollector, createTargetsCollector, createPageCollector, createDiagnosticsCollector, createStorageCollector, createScriptsCollector, createExtrasCollector };
