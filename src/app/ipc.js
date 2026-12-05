"use strict";

// IPC between the UI renderer (app://ui) and the main process. Every handler
// checks that the sender is the app UI and validates its arguments.

const fs = require("fs");
const path = require("path");
const { ipcMain, dialog, session, shell } = require("electron");
const { openLoginBrowser, loginWindowOpen } = require("./login");
const { performScan } = require("../engine/runner");
const { senderIsUi, V } = require("./security");
const SITES = require("../sessions/sites");

// Scan history: newest first, summaries only (from bundle.json).
const history = require("../store/history");

function listHistory(stateDir) {
  const pinned = new Set(Object.values(history.baselines(stateDir)));
  const dir = path.join(stateDir, "scans");
  let names = [];
  try { names = fs.readdirSync(dir).sort().reverse().slice(0, 50); } catch (e) { return []; }
  return names.map((id) => {
    // summary.json (v3) first: a few KB instead of a full bundle per scan.
    try {
      const s = JSON.parse(fs.readFileSync(path.join(dir, id, "summary.json"), "utf-8"));
      if (s && s.schema === "rs.summary/1") return { id, target: s.target, startedAt: s.startedAt, profile: s.profile, cancelled: s.cancelled, passes: s.passes, severities: s.severities, unknown: s.unknown, pinned: pinned.has(id), grade: s.grade, risk: s.risk, diff: s.diff, graph: s.graph };
    } catch (e) { /* older scan: fall back to bundle.json */ }
    try {
      const b = JSON.parse(fs.readFileSync(path.join(dir, id, "bundle.json"), "utf-8"));
      const sev = {}; for (const f of b.findings || []) if (f.confidence !== "unknown") sev[f.severity] = (sev[f.severity] || 0) + 1;
      let diff = null; try { const d = JSON.parse(fs.readFileSync(path.join(dir, id, "diff.json"), "utf-8")); diff = { newFindings: d.findings.new.length, resolved: d.findings.resolved.length, scriptsChanged: d.scripts.added.length + d.scripts.changed.length, pci1161: d.pci1161.length }; } catch (e) {}
      const P = b.facts && b.facts.posture;
      return { id, target: b.scan.target, startedAt: b.scan.startedAt, profile: b.scan.profile, cancelled: !!b.scan.cancelled, passes: (b.passes || []).map((p) => p.label), severities: sev, unknown: (b.findings || []).filter((f) => f.confidence === "unknown").length, pinned: pinned.has(id), grade: P ? P.grade.grade : null, risk: P ? P.risk.rating : null, diff };
    } catch (e) { return { id, error: "no readable bundle" }; }
  });
}

// What the UI shows about the decode right after a scan (value-free facts).
function decodedSummary(bundle) {
  const f = (bundle && bundle.facts) || {};
  const d = f.decoded || {};
  return {
    sentences: (d.sentences || []).slice(0, 10).map((s) => ({ status: s.status, text: s.text, evidence: (s.evidence || []).slice(0, 4).map((r) => r && ({ t: r.t, pass: r.pass || null, id: String(r.id) })).filter(Boolean) })),
    plan: ((d.plan && d.plan.suggestions) || []).slice(0, 5).map((s) => ({ priority: s.priority, action: s.action, why: s.why })),
    suggestedHosts: ((f.api && f.api.suggestedFirstParty) || []).slice(0, 5).map((s) => ({ host: s.host, strength: s.strength, signals: s.signals })),
    gates: (f.authz && f.authz.gates) || null,
  };
}

function summarizeFindings(bundle) {
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let unknown = 0;
  for (const f of bundle.findings || []) { if (f.confidence === "unknown") unknown++; else sev[f.severity] = (sev[f.severity] || 0) + 1; }
  return { severities: sev, coverageWarnings: unknown };
}

function registerIpc(app) {
  let scanning = false;
  let last = null;
  let controller = null;
  const send = (ch, d) => { const w = app.mainWindow(); if (w && !w.isDestroyed()) w.webContents.send(ch, d); };
  const handle = (ch, fn) => ipcMain.handle(ch, async (e, ...args) => {
    if (!senderIsUi(e)) return { success: false, error: "rejected: sender is not the app UI" };
    try { return await fn(...args); } catch (err) { return { success: false, error: err.message }; }
  });
  const publicSession = (s) => ({ id: s.id, name: s.name, loginUrl: s.loginUrl || null, site: s.site || SITES.siteOf(s.loginHost || "") || null, savedAt: s.savedAt, expired: !!s.expiredAt, loggedIn: !!s.savedAt, check: s.check ? s.check.verdict : null, storage: s.storage, encrypted: !!s.encrypted });
  // Everything the main screen needs about a pasted URL's site.
  const siteStatus = (url) => {
    const site = SITES.siteOf(url);
    const auth = app.siteAuth.status(url);
    const sessions = app.sessions.forSite(url).map(publicSession);
    return { success: true, url, site, kind: SITES.looksLikeLogin(url) ? "login" : "scan", authorized: auth.authorized, authExpired: auth.expired, authExpiresAt: auth.expiresAt, sessions };
  };

  handle("list-sessions", () => ({ success: true, sessions: app.sessions.list().map(publicSession), sites: app.siteAuth.list().map((x) => ({ site: x.site, authorized: x.authorized, expiresAt: x.expiresAt })), storage: app.sessions.box.kind, encrypted: !!app.sessions.box.encrypted, notice: app.notice || null }));
  handle("site-status", (u) => { const url = V.httpUrl(u); if (!url) return { success: false, error: "That doesn't look like a web address." }; return siteStatus(url); });
  // Paste a login URL -> a visible window opens there; the person logs in and
  // presses Enter in the app. A saved login that expired logs in again into
  // the same record. Named after the site; renameable.
  handle("start-login", async (arg) => {
    const a = arg || {};
    const url = V.httpUrl(a.url);
    if (!url) return { success: false, error: "That doesn't look like a web address. Paste the site's login page, for example https://example.com/login." };
    if (loginWindowOpen()) return { success: false, error: "A login window is already open. Finish there, then press Enter here." };
    let rec = a.sessionId && V.id(a.sessionId) ? app.sessions.get(a.sessionId) : null;
    if (!rec) {
      const site = SITES.siteOf(url);
      rec = app.sessions.create({ name: SITES.nameFor(site, app.sessions.list().map((x) => x.name)), label: "custom", loginHost: new URL(url).hostname, loginUrl: url, site });
      rec.autoName = true;
    }
    send("login-open", { site: rec.site, name: rec.name });
    const res = await openLoginBrowser(url, rec, app.sessions, (t, k) => send("scan-progress", { text: t, kind: k }), {
      onCheck: (c) => send("login-check", c),
      rename: (site, id) => SITES.nameFor(site, app.sessions.list().filter((x) => x.id !== id).map((x) => x.name)),
      testDriverJs: app.testMode && process.env.RS_TEST_LOGIN_DRIVER_JS ? (() => { try { return fs.readFileSync(process.env.RS_TEST_LOGIN_DRIVER_JS, "utf-8"); } catch (e) { return null; } })() : null,
    });
    if (!res.success && rec.autoName && !rec.savedAt && !(app.sessions.get(rec.id) || {}).savedAt) app.sessions.remove(rec.id); // no orphan records
    return res;
  });
  handle("rename-session", (arg) => { const a = arg || {}; const id = V.id(a.id), name = V.name(a.name); if (!id || !name || !app.sessions.get(id)) return { success: false, error: "invalid name" }; return { success: true, session: publicSession(app.sessions.rename(id, name)) }; });
  handle("delete-session", async (id) => {
    const sid = V.id(id);
    const rec = sid && app.sessions.get(sid);
    if (!rec) return { success: false, error: "unknown session" };
    app.sessions.remove(sid);
    try { await session.fromPartition(rec.partition).clearStorageData(); } catch (e) {}
    return { success: true };
  });
  // The one-time, per-site authorization (90 days, revocable). It covers the
  // bounded extra checks the scan runs on its own; each is listed in the report.
  handle("authorize-site", (u) => { const url = V.httpUrl(u); if (!url) return { success: false, error: "invalid address" }; app.siteAuth.confirm(url, "operator (app)"); return siteStatus(url); });
  handle("revoke-site", (site) => { if (typeof site !== "string" || site.length > 253) return { success: false, error: "invalid site" }; app.siteAuth.revoke(site); return { success: true }; });

  // Paste a paywall URL, press Enter: the saved logins of that site, the
  // guest view and the automatic plan. Refused without the site's
  // authorization (the UI asks for it first).
  const runScanFor = async (url, extra) => {
    const authRec = app.siteAuth.recordFor(url);
    if (!authRec) return { success: false, needsAuthorization: true, site: SITES.siteOf(url) };
    if (scanning) return { success: false, error: "A scan is already running." };
    const recs = app.sessions.forSite(url).filter((s) => s.savedAt);
    scanning = true; last = null; controller = new AbortController();
    send("scan-start", { site: authRec.site, sessions: recs.map((r) => r.name) });
    try {
      const res = await performScan(url, (p) => send("scan-progress", p), Object.assign({
        rootDir: app.stateDir, appVersion: app.version, salt: app.salt.salt, saltStable: app.salt.stable, saltRotated: !!app.salt.rotated, osSandbox: app.osSandbox, testMode: !!app.testMode,
        sessions: recs.map((rec) => ({ record: Object.assign({ storage: app.sessions.box.kind }, rec), exportState: app.sessions.loadExport(rec.id) })),
        includeGuest: true, profile: "auto", controller, authorization: authRec,
        caps: app.testMode && process.env.RS_CAPS_JSON ? JSON.parse(process.env.RS_CAPS_JSON) : undefined,
      }, extra || {}));
      if (res && res.ok) {
        last = res;
        for (const x of res.expiredSessions || []) if (x.id) app.sessions.markExpired(x.id, true);
        const g = (res.bundle.facts && res.bundle.facts.gate) || {};
        const FL = require("../analyzers/gate/flow");
        const names = {}; for (const st of g.states || []) names[st.label] = st.name || st.label;
        send("scan-done", { ok: true, scanId: path.basename(res.scanDir), site: authRec.site, answer: g.answer || [], next: g.next || null,
          flow: g.flow ? FL.flowPlain(g.flow, names) : [], coverage: g.flow ? FL.coveragePlain(g.flow) : [],
          gates: (g.gates || []).slice(0, 4).map((x) => ({ id: x.id, typeName: x.typeName, verdict: x.verdict.name, label: x.verdict.label })),
          expired: (res.expiredSessions || []).map((x) => ({ id: x.id, name: x.name })), stopped: res.stopped || null, usedSessions: recs.map((r) => r.name),
          suggestion: recs.length ? null : "Add a logged-in session for " + authRec.site + " to see what an account unlocks.",
          report: res.outputs && res.outputs.html ? "report.html" : null, cancelled: !!res.bundle.scan.cancelled });
      } else send("scan-done", { ok: false, error: friendlyError(res && res.error) });
    } finally { scanning = false; controller = null; }
    return { success: true };
  };
  handle("scan", async (u) => { const url = V.httpUrl(u); if (!url) return { success: false, error: "That doesn't look like a web address. Paste the page with the paywall, for example https://example.com/premium/article." }; return runScanFor(url); });

  // Record Flow, offered by the report when page loads alone could not show
  // how access comes back: a visible window; the person clicks; the tool
  // never does. The charge guard is always on.
  let recorder = null;
  handle("run-record", async (arg) => {
    const a = arg || {};
    const url = V.httpUrl(a.url);
    if (!url) return { success: false, error: "invalid start URL" };
    const authRec = app.siteAuth.recordFor(url);
    if (!authRec) return { success: false, needsAuthorization: true, site: SITES.siteOf(url) };
    if (scanning) return { success: false, error: "A scan is already running." };
    const recs = app.sessions.forSite(url).filter((s) => s.savedAt).slice(0, 1);
    scanning = true; last = null; controller = new AbortController();
    const { EventEmitter } = require("events");
    recorder = new EventEmitter();
    send("scan-start", { record: true });
    try {
      const res = await performScan(url, (p) => send("scan-progress", p), {
        rootDir: app.stateDir, appVersion: app.version, salt: app.salt.salt, saltStable: app.salt.stable, saltRotated: !!app.salt.rotated, osSandbox: app.osSandbox,
        sessions: recs.map((rec) => ({ record: Object.assign({ storage: app.sessions.box.kind }, rec), exportState: app.sessions.loadExport(rec.id) })),
        profile: "standard", controller, record: { controller: recorder, chargeGuard: true, maxMs: 30 * 60 * 1000 }, authorization: Object.assign({}, authRec, { checks: false }),
      });
      if (res && res.ok) { last = res; const g = (res.bundle.facts && res.bundle.facts.gate) || {}; const FL = require("../analyzers/gate/flow"); const names = {}; for (const st of g.states || []) names[st.label] = st.name || st.label; send("scan-done", { ok: true, record: true, scanId: path.basename(res.scanDir), site: authRec.site, answer: g.answer || [], next: g.next || null, flow: g.flow ? FL.flowPlain(g.flow, names) : [], coverage: g.flow ? FL.coveragePlain(g.flow) : [], gates: [], expired: [], report: res.outputs && res.outputs.html ? "report.html" : null }); }
      else send("scan-done", { ok: false, error: friendlyError(res && res.error) });
    } finally { scanning = false; controller = null; recorder = null; }
    return { success: true };
  });
  handle("record-action", (arg) => {
    const a = arg || {};
    if (!recorder) return { success: false, error: "not recording" };
    if (!/^(mark|snapshot|stop)$/.test(a.type || "")) return { success: false, error: "invalid action" };
    recorder.emit("action", { type: a.type, label: a.type === "mark" && typeof a.label === "string" ? a.label.slice(0, 80) : null });
    return { success: true };
  });
  handle("cancel-scan", () => { if (controller) { controller.abort(); return { success: true }; } return { success: false, error: "no scan running" }; });
  handle("list-history", () => ({ success: true, history: listHistory(app.stateDir) }));
  // Evidence pane: the redacted journal records behind a statement.
  handle("evidence-lines", async (arg) => {
    const a = arg || {};
    if (typeof a.scanId !== "string" || !/^[\w.-]{10,120}$/.test(a.scanId)) return { success: false, error: "invalid scan id" };
    const dir = path.join(app.stateDir, "scans", a.scanId);
    if (!dir.startsWith(path.join(app.stateDir, "scans") + path.sep) || !fs.existsSync(dir)) return { success: false, error: "unknown scan" };
    return { success: true, items: require("../store/evidence-lines").evidenceLines(dir, a.refs) };
  });
  // In-app graph view: the knowledge graph in pages (validated arguments;
  // the last loaded graph is kept in memory).
  let graphCache = { id: null, graph: null };
  handle("graph-page", async (arg) => {
    const a = arg || {};
    if (typeof a.scanId !== "string" || !/^[\w.-]{10,120}$/.test(a.scanId)) return { success: false, error: "invalid scan id" };
    const opts = {
      type: typeof a.type === "string" && /^[A-Za-z]{1,40}$/.test(a.type) ? a.type : null,
      q: typeof a.q === "string" ? a.q.slice(0, 80) : "",
      page: Number.isInteger(a.page) && a.page >= 0 && a.page < 10000 ? a.page : 0,
      focus: typeof a.focus === "string" && a.focus.length <= 400 ? a.focus : null,
    };
    const dir = path.join(app.stateDir, "scans", a.scanId);
    if (!dir.startsWith(path.join(app.stateDir, "scans") + path.sep)) return { success: false, error: "invalid scan id" };
    if (graphCache.id !== a.scanId) {
      let g = null;
      try { g = JSON.parse(fs.readFileSync(path.join(dir, "bkg.json"), "utf-8")); } catch (e) {
        try { g = JSON.parse(fs.readFileSync(path.join(dir, "bundle.json"), "utf-8")).graph || null; } catch (e2) { g = null; }
      }
      if (!g || !Array.isArray(g.nodes)) return { success: false, error: "this scan has no knowledge graph" };
      graphCache = { id: a.scanId, graph: g };
    }
    return Object.assign({ success: true }, require("../store/graph-pages").graphPage(graphCache.graph, opts));
  });
  handle("open-atlas", async (id) => {
    if (typeof id !== "string" || !/^[\w.-]{10,120}$/.test(id)) return { success: false, error: "invalid scan id" };
    const file = path.join(app.stateDir, "scans", id, "atlas.html");
    if (!file.startsWith(path.join(app.stateDir, "scans") + path.sep) || !fs.existsSync(file)) return { success: false, error: "this scan has no Backend Atlas (older scan)" };
    require("./atlas-window").openAtlasWindow(file, id);
    return { success: true };
  });
  handle("open-scan-folder", async (id) => {
    if (typeof id !== "string" || !/^[\w.-]{10,120}$/.test(id)) return { success: false, error: "invalid scan id" };
    const dir = path.join(app.stateDir, "scans", id);
    if (!dir.startsWith(path.join(app.stateDir, "scans") + path.sep) || !fs.existsSync(dir)) return { success: false, error: "unknown scan" };
    const err = await shell.openPath(dir);
    return err ? { success: false, error: err } : { success: true };
  });
  // Open the full report (offline HTML, its own strict CSP) in the default browser.
  handle("open-report", async (id) => {
    if (typeof id !== "string" || !/^[\w.-]{10,120}$/.test(id)) return { success: false, error: "invalid scan id" };
    const file = path.join(app.stateDir, "scans", id, "report.html");
    if (!file.startsWith(path.join(app.stateDir, "scans") + path.sep) || !fs.existsSync(file)) return { success: false, error: "This scan has no report." };
    const err = await shell.openPath(file);
    return err ? { success: false, error: err } : { success: true };
  });
  // Download results: the all-in-one results file (answer, paywall flow,
  // every endpoint with its status, coverage, the full report and the
  // data), saved straight to the Downloads folder and shown in Finder /
  // Explorer. An older scan without one gets it built from its saved
  // bundle and report (through the leak guard, like every output).
  handle("download-results", async (id) => {
    if (typeof id !== "string" || !/^[\w.-]{10,120}$/.test(id)) return { success: false, error: "invalid scan id" };
    const root = path.join(app.stateDir, "scans");
    const dir = path.join(root, id);
    if (!dir.startsWith(root + path.sep) || !fs.existsSync(dir)) return { success: false, error: "unknown scan" };
    const R = require("../report/results");
    const file = path.join(dir, "results.html");
    let target = null, when = null;
    try { const sm = JSON.parse(fs.readFileSync(path.join(dir, "summary.json"), "utf-8")); target = sm.target; when = sm.finishedAt || sm.startedAt; } catch (e) { /* older scan */ }
    if (!fs.existsSync(file)) {
      let bundle;
      try { bundle = JSON.parse(fs.readFileSync(path.join(dir, "bundle.json"), "utf-8")); } catch (e) { return { success: false, error: "This scan has no saved results." }; }
      let reportText = ""; try { reportText = fs.readFileSync(path.join(dir, "report.txt"), "utf-8"); } catch (e) {}
      const { guardValue } = require("../redact/guard");
      fs.writeFileSync(file, guardValue(R.renderResults(bundle, { reportText })), "utf-8");
      target = target || (bundle.scan && bundle.scan.target); when = when || (bundle.scan && (bundle.scan.finishedAt || bundle.scan.startedAt));
    }
    let site = "site";
    try { site = require("../shared/psl").registrableDomain(new URL(target).hostname) || new URL(target).hostname; } catch (e) {}
    const base = String(site).replace(/[^a-z0-9.-]/gi, "_") + "-paywall-map-" + String(when || new Date().toISOString()).slice(0, 10);
    const { app: eapp } = require("electron");
    const downloads = app.testMode && process.env.RS_DOWNLOADS_DIR ? process.env.RS_DOWNLOADS_DIR : eapp.getPath("downloads");
    let dest = path.join(downloads, base + ".html");
    for (let k = 2; fs.existsSync(dest) && k < 100; k++) dest = path.join(downloads, base + " (" + k + ").html");
    fs.copyFileSync(file, dest);
    if (!app.testMode) { try { shell.showItemInFolder(dest); } catch (e) {} }
    return { success: true, filePath: dest, name: path.basename(dest) };
  });
  // Save a copy of the report (the HTML report; every output is written
  // through the leak guard).
  handle("save-report", async () => {
    if (!last) return { success: false, error: "No report available yet" };
    const F = { html: ["report.html", "Report", "html"] };
    const fmt = "html";
    const src = F[fmt][0];
    const abs = path.join(last.scanDir, src);
    if (!abs.startsWith(path.join(app.stateDir, "scans") + path.sep) || !fs.existsSync(abs)) return { success: false, error: "output missing" };
    const base = (last.reportName || "reverse-scan.txt").replace(/\.txt$/, "");
    const { canceled, filePath } = await dialog.showSaveDialog(app.mainWindow(), {
      title: "Save scan " + F[fmt][1], defaultPath: base + "." + F[fmt][2], filters: [{ name: F[fmt][1], extensions: [F[fmt][2]] }],
    });
    if (canceled || !filePath) return { success: false, error: "cancelled" };
    fs.copyFileSync(abs, filePath);
    return { success: true, filePath };
  });
}

// Errors in plain words (never a stack trace).
function friendlyError(e) {
  const m = String(e || "");
  if (/authorization/i.test(m)) return "This site isn't authorized yet. Confirm that you're allowed to test it, then press Enter again.";
  if (/invalid-url|invalid target/i.test(m)) return "That doesn't look like a web address.";
  if (/cancel/i.test(m)) return "The scan was cancelled.";
  if (/no pass completed|ERR_NAME_NOT_RESOLVED|ERR_CONNECTION|net::/i.test(m)) return "The page couldn't be loaded. Check the address and your connection, then try again.";
  return "The scan didn't finish. Try again; if it keeps failing, open the scan folder from Recent reports.";
}

module.exports = { registerIpc, listHistory, summarizeFindings, decodedSummary, friendlyError };
