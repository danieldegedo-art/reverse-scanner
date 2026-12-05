"use strict";

// Pass module: probes (v3 M2 pass split). Per-step analysis (body sweep,
// DOM scan, globals, text blocks, vendor probes, listeners, mutation
// timeline, storage snapshot), screenshots, and the end-of-pass probes
// (sub-frame DOM scans, script sources, storage inventory, cookie dump,
// library probes). Shares the pass context P.

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { DOMSCAN_SOURCE } = require("../../collectors/inpage/domscan");
const { GLOBALS_PROBE_SOURCE } = require("../../collectors/inpage/globals-probe");
const { OBSERVER_READ_SOURCE, OBSERVER_WORLD_ID } = require("../../collectors/inpage/observer");
const { TEXTBLOCKS_SOURCE } = require("../../collectors/inpage/textblocks");
const { VENDOR_GLOBALS, VENDOR_SELECTORS } = require("../../analyzers/paywall-vendors");
const { cdpStatus, withTimeout } = require("../cdp");
const { libraryProbeSource, redactStatic, reduceValue, safeKeyName, storageKeyOf } = require("../pass-helpers");
const { redactDomResult } = require("../../redact/ingest");
const { redactUrl } = require("../../redact/mask");
const { vendorDomSource, vendorGlobalsSource } = require("../../collectors/inpage/vendor-probe");
const { MAX_FRAME_SCANS, SCAN_WORLD_ID, STORAGE_READ_SOURCE } = require("./shared");

function createProbes(P) {
  const { addOwn, bodyState, caps, collectors, ctx, emit, fault, label, mapRefs, net, scanForSecrets, ses, spec, step, targetUrl, textMem, useSession } = P;
  // DOMDebugger.getEventListeners on sensitive inputs, forms, document and
  // window. Elements are found with CDP DOM queries (no page JavaScript is
  // involved, so the page cannot hide or fake them) and resolved into the
  // main world, the only world whose listeners DevTools reports. Handlers are
  // mapped to script URLs.
  const sensitiveListeners = async () => {
    const doc = await P.mux.send("DOM.getDocument", { depth: 0 }, { timeoutMs: 3000 });
    if (!doc || !doc.root) return { ok: false, error: "DOM.getDocument failed" };
    const sel = 'input[autocomplete^="cc-"], input[type=password], input[type=email], input[name*=card i], input[name*=cvc i], input[name*=cvv i], form';
    const q = await P.mux.send("DOM.querySelectorAll", { nodeId: doc.root.nodeId, selector: sel }, { timeoutMs: 3000 });
    const objs = [];
    const rd = await P.mux.send("DOM.resolveNode", { nodeId: doc.root.nodeId, objectGroup: "rs-listeners" }, { timeoutMs: 3000 });
    if (rd && rd.object) objs.push({ label: "document", objectId: rd.object.objectId });
    const wv = await P.mux.send("Runtime.evaluate", { expression: "window", objectGroup: "rs-listeners", returnByValue: false }, { timeoutMs: 3000 });
    if (wv && wv.result && wv.result.objectId) objs.push({ label: "window", objectId: wv.result.objectId });
    for (const nodeId of ((q && q.nodeIds) || []).slice(0, 24)) {
      const r = await P.mux.send("DOM.resolveNode", { nodeId, objectGroup: "rs-listeners" }, { timeoutMs: 3000 });
      if (r && r.object) objs.push({ label: String(r.object.description || r.object.className || "element").replace(/#[^.\s]*/, "").slice(0, 60), objectId: r.object.objectId });
    }
    const sc = collectors.find((c) => c.name === "scripts");
    const targets = [];
    for (const o of objs) {
      const ls = await P.mux.send("DOMDebugger.getEventListeners", { objectId: o.objectId, depth: 1, pierce: false }, { timeoutMs: 3000 });
      const list = ((ls && ls.listeners) || []).slice(0, 60).map((l) => { const url = sc ? sc.urlOf("", l.scriptId) : null; return { type: l.type, capture: !!l.useCapture, script: url ? redactUrl(url) : url === "" ? "(inline / eval)" : "(unknown script)" }; });
      targets.push({ target: o.label, listeners: list });
    }
    await P.mux.send("Runtime.releaseObjectGroup", { objectGroup: "rs-listeners" }, { timeoutMs: 2000 });
    return { ok: true, targets };
  };
  // Screenshots of logged-in pages can show names, e-mails and account data:
  // off by default in session passes (caps.sessionScreenshots opts in, and
  // then the image is pixelated to 160 px so text cannot be read).
  const sessionShots = !!useSession && caps.sessionScreenshots === true;
  const shoot = async (when) => {
    if (!P.attached || caps.screenshots === false) return;
    if (useSession && !sessionShots) { emit("rs.screenshot", { when, ok: false, skipped: true, error: "not taken: session pass (screenshots of logged-in pages are off by default)" }); return; }
    // 320 px wide JPEG of the viewport: shows layout, overlays and walls; text
    // is not legible. Electron's capturePage() is used instead of CDP
    // Page.captureScreenshot, whose clip/scale path can abort the Electron 28
    // main process (SIGTRAP) on some pages.
    let img = null, err = null;
    // Offscreen windows: take the next painted frame (invalidate forces a full
    // repaint). capturePage() on an offscreen window intermittently never
    // resolves on Electron 28; it remains the fallback.
    const offscreen = !P.recordMode && caps.offscreen !== false;
    if (offscreen) {
      img = await new Promise((resolve) => {
        let t = null;
        const onPaint = (_e, _dirty, image) => { cleanup(); resolve(image && !image.isEmpty() ? image : null); };
        function cleanup() { clearTimeout(t); try { P.win.webContents.removeListener("paint", onPaint); } catch (e) {} }
        t = setTimeout(() => { cleanup(); resolve(null); }, 3000);
        P.win.webContents.on("paint", onPaint);
        try { P.win.webContents.invalidate(); } catch (e) { cleanup(); resolve(null); }
      });
    }
    // A hidden window may not have a display surface yet: invalidate and retry.
    for (let k = 0; k < 3 && (!img || img.isEmpty()); k++) {
      if (k) { try { P.win.webContents.invalidate(); } catch (e) {} await new Promise((r) => setTimeout(r, 250 * k)); }
      try { img = await withTimeout(P.win.webContents.capturePage(undefined, { stayHidden: true }), 5000, null); err = null; } catch (e) { err = e.message; img = null; }
    }
    if (!img || img.isEmpty()) { emit("rs.screenshot", { when, ok: false, error: err || (img ? "empty image" : "timeout") }); return; }
    const small = sessionShots ? img.resize({ width: 32, quality: "good" }).resize({ width: 160, quality: "good" }) : img.resize({ width: 320, quality: "good" });
    const buf = small.toJPEG(40);
    const size = small.getSize();
    const sha = crypto.createHash("sha256").update(buf).digest("hex");
    try { const dir = path.join(ctx.storeRoot, "shots"); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, sha + ".jpg"), buf); } catch (e) {}
    emit("rs.screenshot", { when, ok: true, sha256: sha, bytes: buf.length, width: size.width, height: size.height });
  };
  // Per-step analysis (each load, and each recorded step): body sweep, DOM
  // scan, globals probe, text blocks, vendor probes, listeners (first step),
  // mutation timeline and a value-free storage snapshot.
  const analyzeStep = async (i, sfx) => {
    // Body sweep: responses whose loadingFinished never arrived.
    net.mergeExtraInfo();
    let unfinished = 0;
    for (const rec of net.requests.values()) {
      const bs = bodyState.get(rec.requestId) || {};
      if (bs.queued || rec.failed || /^(eventsource|websocket)$/.test(rec.resourceType)) continue;
      if (bs.deferred) { P.queueBody(rec, "sweep"); continue; }
      if (rec.status != null && !rec.finished) { unfinished++; P.queueBody(rec, "sweep"); }
    }
    emit("rs.sweep", { unfinished, step: i });

    // Structural DOM scan (isolated world) + page-world globals probe.
    ctx.phase && ctx.phase(label, i, "analyze page", "running");
    let dom = null;
    try {
      if (fault("domscan")) dom = { ok: false, errors: ["injected fault"] };
      else dom = await withTimeout(P.win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: DOMSCAN_SOURCE }], false), caps.domscanTimeoutMs, { ok: false, errors: ["domscan timeout"], timedOut: true });
    } catch (e) { dom = { ok: false, errors: ["domscan failed: " + e.message] }; }
    if (dom && dom.ok) {
      const g = await withTimeout(P.win.webContents.executeJavaScript(GLOBALS_PROBE_SOURCE, false).catch(() => null), 4000, null);
      if (g && Array.isArray(g.frameworks)) {
        // Page-world globals are reported by the page itself (spoofable): kept
        // apart from the isolated-world fingerprints, never merged into them.
        dom.pageGlobals = { frameworks: g.frameworks.slice(0, 40), hydration: (g.hydration || []).slice(0, 20), webpack: !!g.webpack, dataLayer: g.dataLayer };
        dom.frameworksPageReported = g.frameworks.slice(0, 40).filter((x) => !(dom.frameworks || []).includes(x));
      }
      step("globalsProbe" + sfx, g ? "ok" : "failed: no result");
    }
    const domStatus = dom && dom.ok ? "ok" : (dom && dom.timedOut ? "timeout" : "failed: " + ((dom && dom.errors && dom.errors[0]) || "unknown"));
    if (dom) {
      if (i === 1) {
        for (const sc of dom.inlineScripts || []) scanForSecrets(sc.content, "[" + label + "] inline <script> #" + sc.index, /json/i.test(sc.type || "") ? "json" : "js");
        for (const e of dom.storageValues || []) { scanForSecrets(e.value, "[" + label + "] " + e.kind + "[" + e.key + "]", "storage"); addOwn(e.value, e.kind + "[" + String(e.key).slice(0, 80) + "]"); }
        for (const ref of dom.inlineSourceMaps || []) {
          if (/^data:/i.test(ref)) continue;
          try { mapRefs.push({ requestId: null, ref: new URL(ref, (dom.location && dom.location.href) || targetUrl).href, via: "inline script", from: redactUrl((dom.location && dom.location.href) || targetUrl) }); } catch (e) {}
        }
      }
      emit("rs.dom", { step: i, result: redactDomResult(dom, { session: !!useSession }) });
    }
    step("domscan" + sfx, domStatus);
    dom = null;

    // Article text blocks with per-block visibility: reduced at once to
    // counts (journaled) + keyed shingles (memory only). Text is dropped.
    if (!fault("domscan")) {
      let tb = null;
      try { tb = await withTimeout(P.win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: TEXTBLOCKS_SOURCE }], false), caps.domscanTimeoutMs, null); } catch (e) { tb = { ok: false, errors: [e.message] }; }
      const red = await ctx.pool.run({ op: "blocks", blocks: tb || { ok: false, errors: ["text block scan timeout"] }, contentKey: ctx.contentKey });
      tb = null;
      if (red && red.mem) textMem.loads.push(Object.assign(red.mem, { step: i }));
      const tc = (red && red.content) || { ok: false, errors: [(red && red.error) || "reduction failed"] };
      emit("rs.text", Object.assign({ step: i }, tc));
      step("textBlocks" + sfx, tc.ok ? "ok" : "failed: " + ((tc.errors && tc.errors[0]) || "unknown"));
      const vd = await withTimeout(P.win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: vendorDomSource(VENDOR_SELECTORS) }], false).catch(() => null), 4000, null);
      const vg = spec.scriptsDisabled ? null : await withTimeout(P.win.webContents.executeJavaScript(vendorGlobalsSource(VENDOR_GLOBALS), false).catch(() => null), 4000, null);
      emit("rs.vendor", { step: i, dom: vd, globals: vg, domOk: !!vd, globalsOk: Array.isArray(vg) });
    }

    // Where load 1 ended up (after redirects and in-page route changes):
    // raw, memory only (the upgrade-path walk continues from it).
    if (i === 1) { try { P.rawFinalUrl = P.win.webContents.getURL() || null; } catch (e) { P.rawFinalUrl = null; } }
    // Links on the page (opt-in crawl frontier): raw hrefs kept in memory, count journaled.
    if (i === 1 && spec.collectLinks && !fault("domscan")) {
      const l = await withTimeout(P.win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: require("../crawl").LINKS_SOURCE }], false).catch(() => null), 4000, null);
      P.rawLinks = Array.isArray(l) ? l : [];
      emit("rs.links", { count: P.rawLinks.length });
    }

    // Event listeners on sensitive inputs, forms, document and window (load 1).
    if (i === 1 && P.attached && P.mainFrameId && !fault("domscan")) {
      try { emit("rs.listeners", await sensitiveListeners()); } catch (e) { emit("rs.listeners", { ok: false, error: e.message }); }
    }

    // Mutation timeline of this load (the observer is re-injected per document).
    if (P.attached) {
      const obs = await withTimeout(P.win.webContents.executeJavaScriptInIsolatedWorld(OBSERVER_WORLD_ID, [{ code: OBSERVER_READ_SOURCE }], false).catch(() => null), 4000, null);
      emit("rs.mutations", obs ? { step: i, ok: true, t0: obs.t0, events: obs.events, dropped: obs.dropped, locked: obs.locked } : { step: i, ok: false });
      step("mutationTimeline" + sfx, obs ? "ok" : "failed: observer not readable");
    }

    // Value-free storage snapshot (meter observation across loads): shapes,
    // lengths and keyed fingerprints; short numbers are kept so counters stay
    // visible. Raw values never leave this function.
    const snap = await withTimeout(P.win.webContents.executeJavaScriptInIsolatedWorld(SCAN_WORLD_ID, [{ code: STORAGE_READ_SOURCE }], false).catch(() => null), 4000, null);
    let jar = []; try { jar = await ses.cookies.get({}); } catch (e) {}
    emit("rs.storageSnapshot", {
      step: i,
      items: snap ? snap.filter((x) => !/^__rs_/.test(String(x.key))).map((x) => { addOwn(x.value, x.area + "[" + String(x.key).slice(0, 80) + "]"); return reduceValue({ area: x.area, key: safeKeyName(x.key) }, x.value); }) : null,
      cookies: jar.slice(0, 300).map((c) => reduceValue({ name: String(c.name).slice(0, 128), domain: c.domain, httpOnly: !!c.httpOnly }, c.value)),
    });
  };
  return { shoot, analyzeStep };
}

async function endOfPassProbes(P) {
  const { addOwn, capHit, caps, collectors, ctx, emit, fault, label, routes, scanForSecrets, ses, spec, step, useSession } = P;
  // ---- sub-frame DOM scans (same-process and out-of-process frames) ---------
  if (P.attached && !fault("domscan")) {
    let scanned = 0, failed = 0;
    // Out-of-process frames appear in their parent's tree AND as the root of
    // their own target: keep one job per frame id, preferring the owning route.
    const byFrame = new Map();
    for (const [sid, route] of Array.from(routes.entries())) {
      if (!(route.type === "page" || route.type === "iframe" || route.type === "popup")) continue;
      const tree = await route.mux.send("Page.getFrameTree", {}, { sessionId: route.cdpSid, timeoutMs: 3000 });
      const walk = (node, isRoot) => {
        if (!node) return; const f = node.frame;
        if (f && !(sid === "" && f.id === P.mainFrameId)) {
          const owned = isRoot && sid !== "";
          const prev = byFrame.get(f.id);
          if (!prev || (owned && !prev.owned)) byFrame.set(f.id, { sid, route, frame: f, owned });
        }
        for (const c of node.childFrames || []) walk(c, false);
      };
      if (tree && tree.frameTree) walk(tree.frameTree, true);
    }
    const httpJobs = Array.from(byFrame.values()).filter((j) => /^https?:/i.test(j.frame.url || ""));
    if (httpJobs.length > MAX_FRAME_SCANS) capHit("sub-frame DOM scans", MAX_FRAME_SCANS, httpJobs.length - MAX_FRAME_SCANS);
    for (const job of httpJobs.slice(0, MAX_FRAME_SCANS)) {
      const w = await job.route.mux.send("Page.createIsolatedWorld", { frameId: job.frame.id, worldName: "rs_scan" }, { sessionId: job.route.cdpSid, timeoutMs: 3000 });
      if (!w || !w.executionContextId) { failed++; continue; }
      const r = await job.route.mux.send("Runtime.evaluate", { contextId: w.executionContextId, expression: DOMSCAN_SOURCE, returnByValue: true }, { sessionId: job.route.cdpSid, timeoutMs: caps.domscanTimeoutMs });
      const fd = r && r.result && r.result.value;
      if (!fd || !fd.ok) { failed++; continue; }
      scanned++;
      for (const sc of fd.inlineScripts || []) scanForSecrets(sc.content, "[" + label + "] frame " + redactUrl(job.frame.url) + " inline <script> #" + sc.index, /json/i.test(sc.type || "") ? "json" : "js");
      for (const e of fd.storageValues || []) scanForSecrets(e.value, "[" + label + "] frame " + redactUrl(job.frame.url) + " " + e.kind + "[" + e.key + "]", "storage");
      emit("rs.frameDom", { sid: job.sid, frameId: job.frame.id, url: redactUrl(job.frame.url), crossProcess: job.sid !== "", result: redactDomResult(fd, { session: !!useSession }) });
    }
    step("frameScans", failed ? "partial" : "ok", { frames: httpJobs.length, scanned, failed, cap: MAX_FRAME_SCANS });
  }
  // ---- mutation timeline, script sources, storage inventory, cookies --------
  if (P.attached) {
    if (P.scriptsMode === "source") {
      const sc = collectors.find((c) => c.name === "scripts");
      // Scripts whose file was already read as a network body are not read again.
      const all = sc ? sc.pendingSources() : [];
      const list = all.filter((x) => !(x.url && P.codeRead && P.codeRead.has(x.url)));
      let fetched = 0, bytes = 0;
      if (list.length > (caps.maxScriptSources || 200)) capHit("script sources fetched", caps.maxScriptSources || 200, list.length - (caps.maxScriptSources || 200));
      for (const item of list.slice(0, caps.maxScriptSources || 200)) {
        const route = routes.get(item.sid || "");
        if (!route || bytes > (caps.maxScriptSourceBytes || 20e6)) break;
        const r = await route.mux.send("Debugger.getScriptSource", { scriptId: item.scriptId }, { sessionId: route.cdpSid, timeoutMs: 5000 });
        if (!r || r.scriptSource == null) continue;
        bytes += r.scriptSource.length; fetched++;
        const res = await ctx.pool.run({ op: "body", text: r.scriptSource, label: "[" + label + "] script #" + item.scriptId + " " + (item.url || "(no url: eval/inline)"), mime: "application/javascript", url: item.url || "", kind: "body", storeRoot: ctx.storeRoot });
        if (res && !res.error) {
          emit("rs.scriptSource", { scriptId: item.scriptId, sid: item.sid, sha256: res.sha256, size: res.size, stored: !!res.stored });
          if (res.static && !res.static.error) emit("rs.static", { source: "[" + label + "] script #" + item.scriptId + " " + redactUrl(item.url || "(eval/inline)"), static: redactStatic(res.static) });
          if (res.hits && res.hits.length) emit("rs.secrets", { source: "[" + label + "] script #" + item.scriptId + " " + (item.url || "(eval/inline)"), hits: res.hits.map((h) => Object.assign(h, { pass: label })) });
        }
      }
      step("scriptSources", "ok", { fetched, bytes, alreadyRead: all.length - list.length });
    }

    // Storage inventory (names only).
    const inv = { indexedDB: [], cacheStorage: [], storageKey: null, errors: [] };
    if (P.mainFrameId) {
      const sk = await storageKeyOf(P.mux, P.mainFrameId, 3000);
      if (sk && sk.storageKey) {
        inv.storageKey = redactUrl(String(sk.storageKey).replace(/\/$/, ""));
        await P.mux.send("IndexedDB.enable", {}, { timeoutMs: 3000 });
        const idb = await P.mux.send("IndexedDB.requestDatabaseNames", { storageKey: sk.storageKey }, { timeoutMs: 3000 });
        if (idb && idb.databaseNames) inv.indexedDB = idb.databaseNames.slice(0, 50).map((n) => String(n).slice(0, 100)); else inv.errors.push("indexedDB: " + cdpStatus(idb));
        const cs = await P.mux.send("CacheStorage.requestCacheNames", { storageKey: sk.storageKey }, { timeoutMs: 3000 });
        if (cs && cs.caches) inv.cacheStorage = cs.caches.slice(0, 50).map((c) => String(c.cacheName).slice(0, 100)); else inv.errors.push("cacheStorage: " + cdpStatus(cs));
      } else inv.errors.push("storage key: " + cdpStatus(sk));
    }
    emit("rs.storageInventory", inv);
    step("storageInventory", inv.errors.length ? "partial" : "ok", { errors: inv.errors.length });

    // Full cookie dump (names + attributes, never values). Electron's cookie
    // store is authoritative for the partition (incl. hostOnly); CDP adds size,
    // partition key and source scheme where it can.
    let jar = null, via = "session.cookies";
    try { jar = await ses.cookies.get({}); } catch (e) { jar = null; }
    // Storage.getCookies (Network.getAllCookies is deprecated; kept as fallback).
    let cdpJar = await P.mux.send("Storage.getCookies", {}, { timeoutMs: 4000 });
    if (!cdpJar || !Array.isArray(cdpJar.cookies) || !cdpJar.cookies.length) cdpJar = await P.mux.send("Network.getAllCookies", {}, { timeoutMs: 4000 });
    const extra = new Map(((cdpJar && cdpJar.cookies) || []).map((c) => [c.name + "|" + c.domain + "|" + c.path, c]));
    if (!jar && cdpJar && Array.isArray(cdpJar.cookies)) { jar = cdpJar.cookies; via = "CDP"; }
    for (const c of jar || []) { addOwn(c.value, "cookie " + String(c.name).slice(0, 80) + (c.httpOnly ? " (HttpOnly)" : " (readable by page scripts)")); try { if (/%[0-9A-F]{2}/i.test(c.value)) addOwn(decodeURIComponent(c.value), "cookie " + String(c.name).slice(0, 80)); } catch (e) {} }
    if (jar) {
      emit("rs.cookies", { via: via + (extra.size ? " + CDP attributes" : ""), cookies: jar.slice(0, 500).map((c) => {
        const x = extra.get(c.name + "|" + c.domain + "|" + c.path) || {};
        const pk = x.partitionKey || c.partitionKey;
        return {
          name: String(c.name).slice(0, 128), domain: c.domain, path: c.path, secure: !!c.secure, httpOnly: !!c.httpOnly,
          sameSite: c.sameSite || x.sameSite || null, session: !!c.session, expires: c.expirationDate || c.expires || x.expires || null,
          size: x.size || (String(c.name).length + String(c.value || "").length), priority: x.priority || null, sourceScheme: x.sourceScheme || null,
          partitionKey: pk ? (typeof pk === "string" ? redactUrl(pk) : redactUrl(pk.topLevelSite || "")) : null,
          hostOnly: c.hostOnly != null ? !!c.hostOnly : !String(c.domain || "").startsWith("."), valueLength: String(c.value || "").length,
        };
      }) });
      step("cookieDump", "ok", { via, count: jar.length });
    } else step("cookieDump", "failed: no cookie source");
  }
  // Known-library "func" probes (retire.js): dotted property reads only.
  if (P.attached && !spec.scriptsDisabled) {
    const lp = await withTimeout(P.win.webContents.executeJavaScript(libraryProbeSource(), false).catch(() => null), 4000, null);
    if (Array.isArray(lp)) emit("rs.libProbe", { libs: lp.slice(0, 60) });
  }
}

module.exports = { createProbes, endOfPassProbes };
