"use strict";

// IPC between the UI renderer (app://ui) and the main process. Every handler
// checks that the sender is the app UI and validates its arguments.

const fs = require("fs");
const path = require("path");
const { ipcMain, dialog, session, shell } = require("electron");
const { listProfiles, PROFILES } = require("../engine/profiles");
const { openLoginBrowser, loginWindowOpen } = require("./login");
const { performScan } = require("../engine/runner");
const { senderIsUi, V } = require("./security");

const SETTINGS_DEFAULT = { profile: "standard", loads: null, includeGuest: true, selectedSessions: [], scope: { extraFirstPartyHosts: [] } };

function readSettings(stateDir) {
  try { return Object.assign({}, SETTINGS_DEFAULT, JSON.parse(fs.readFileSync(path.join(stateDir, "settings.json"), "utf-8"))); } catch (e) { return Object.assign({}, SETTINGS_DEFAULT); }
}
function cleanSettings(a) {
  const o = a || {};
  const hosts = Array.isArray(o.scope && o.scope.extraFirstPartyHosts) ? o.scope.extraFirstPartyHosts : [];
  return {
    profile: PROFILES[o.profile] ? o.profile : "standard",
    loads: o.loads == null || o.loads === "" ? null : Math.max(1, Math.min(10, parseInt(o.loads, 10) || 1)),
    includeGuest: o.includeGuest !== false,
    selectedSessions: Array.isArray(o.selectedSessions) ? o.selectedSessions.filter((x) => /^[a-f0-9]{6,32}$/.test(x)).slice(0, 10) : [],
    scope: { extraFirstPartyHosts: hosts.map((h) => String(h).trim().toLowerCase()).filter((h) => /^[a-z0-9.-]{1,253}$/.test(h)).slice(0, 30) },
    // Opt-in extra requests (lazy chunks, public metadata files): off unless true.
    optIns: { lazyChunks: !!(o.optIns && o.optIns.lazyChunks === true), metadataFiles: !!(o.optIns && o.optIns.metadataFiles === true), crawl: !!(o.optIns && o.optIns.crawl === true), sourceMapsWithSession: !!(o.optIns && o.optIns.sourceMapsWithSession === true) },
    // Opt-in leak channels: off unless explicitly true.
    leakChannels: { noJs: !!(o.leakChannels && o.leakChannels.noJs === true), crawlerUa: !!(o.leakChannels && o.leakChannels.crawlerUa === true), alternates: !!(o.leakChannels && o.leakChannels.alternates === true) },
  };
}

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

// Authorization record v2: host, basis, optional program URL and expiry
// (validated; stamped into the bundle, the report header and every export).
function authorizationV2(a, url) {
  const x = (a && a.authorization) || {};
  const basis = /^(owner|written-permission|bug-bounty|other)$/.test(x.basis || "") ? x.basis : "other";
  const programUrl = x.programUrl && V.httpUrl(x.programUrl) ? V.httpUrl(x.programUrl) : null;
  const expires = /^\d{4}-\d{2}-\d{2}$/.test(String(x.expires || "")) ? x.expires : null;
  return { host: new URL(url).hostname, acknowledged: true, at: new Date().toISOString(), by: "operator (UI checkbox)", basis, programUrl, expires };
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

  handle("list-sessions", () => ({ success: true, sessions: app.sessions.list(), storage: app.sessions.box.kind, encrypted: !!app.sessions.box.encrypted, notice: app.notice || null }));
  handle("create-session-login", async (arg) => {
    const a = arg || {};
    const name = V.name(a.name), label = V.label(a.label), url = V.httpUrl(a.loginUrl);
    if (!name || !label || !url) return { success: false, error: "invalid session name, label or login URL" };
    // Refuse BEFORE creating a session record (no orphan records).
    if (loginWindowOpen()) return { success: false, error: "Login window already open" };
    const rec = a.sessionId && V.id(a.sessionId) && app.sessions.get(a.sessionId) ? app.sessions.get(a.sessionId) : app.sessions.create({ name, label, loginHost: new URL(url).hostname });
    return openLoginBrowser(url, rec, app.sessions, (t, k) => send("scan-progress", { text: t, kind: k }));
  });
  handle("delete-session", async (id) => {
    const sid = V.id(id);
    const rec = sid && app.sessions.get(sid);
    if (!rec) return { success: false, error: "unknown session" };
    app.sessions.remove(sid);
    try { await session.fromPartition(rec.partition).clearStorageData(); } catch (e) {}
    return { success: true };
  });
  handle("list-profiles", () => ({ success: true, profiles: listProfiles() }));
  handle("get-settings", () => ({ success: true, settings: readSettings(app.stateDir) }));
  // Opt-ins and leak channels are per scan: never persisted, so "off by
  // default" cannot silently become "on forever" across launches.
  handle("save-settings", (a) => {
    const clean = cleanSettings(a);
    const stored = Object.assign({}, clean, { optIns: cleanSettings({}).optIns, leakChannels: cleanSettings({}).leakChannels });
    fs.mkdirSync(app.stateDir, { recursive: true });
    fs.writeFileSync(path.join(app.stateDir, "settings.json"), JSON.stringify(stored, null, 2));
    return { success: true, settings: clean };
  });
  // Record Flow: a visible window in the chosen session; the operator drives
  // it, the main window sends Mark / Snapshot / Stop. Charge guard on by default.
  let recorder = null;
  handle("run-record", async (arg) => {
    const a = arg || {};
    const url = V.httpUrl(a.url);
    if (!url) return { success: false, error: "invalid start URL" };
    if (!V.bool(a.authorized)) return { success: false, error: "authorization acknowledgement required" };
    const multi = a.multi === true;
    const ids = Array.isArray(a.sessionIds) ? a.sessionIds.slice(0, multi ? 3 : 1) : [];
    const recs = [];
    for (const id of ids) { const sid = V.id(id); const rec = sid && app.sessions.get(sid); if (!rec) return { success: false, error: "unknown session" }; recs.push(rec); }
    if (scanning) return { success: false, error: "a scan is already running" };
    const settings = cleanSettings(Object.assign({}, readSettings(app.stateDir), a.settings || {}));
    scanning = true; last = null; controller = new AbortController();
    const { EventEmitter } = require("events");
    recorder = new EventEmitter();
    send("scan-start", { record: true });
    try {
      const res = await performScan(url, (p) => send("scan-progress", p), {
        rootDir: app.stateDir, appVersion: app.version, salt: app.salt.salt, saltStable: app.salt.stable, saltRotated: !!app.salt.rotated, osSandbox: app.osSandbox,
        sessions: recs.map((rec) => ({ record: Object.assign({ storage: app.sessions.box.kind }, rec), exportState: app.sessions.loadExport(rec.id) })),
        profile: settings.profile, scope: settings.scope, controller, optIns: settings.optIns,
        record: { controller: recorder, chargeGuard: a.chargeGuard !== false, maxMs: 30 * 60 * 1000, multi }, includeGuest: multi && a.includeGuest === true,
        authorization: authorizationV2(a, url),
      });
      if (res && res.ok) { last = res; send("scan-done", { ok: true, record: true, summary: Object.assign({}, res.summary, summarizeFindings(res.bundle)), decoded: decodedSummary(res.bundle), reportName: res.reportName, scanDir: res.scanDir, scanId: path.basename(res.scanDir), cancelled: !!res.bundle.scan.cancelled }); }
      else send("scan-done", { ok: false, error: (res && res.error) || "unknown" });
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
  handle("run-scan", async (arg) => {
    const a = arg || {};
    const url = V.httpUrl(a.url);
    if (!url) return { success: false, error: "invalid target URL" };
    if (!V.bool(a.authorized)) return { success: false, error: "authorization acknowledgement required" };
    const ids = Array.isArray(a.sessionIds) ? a.sessionIds : (a.sessionId ? [a.sessionId] : []);
    const recs = [];
    for (const id of ids.slice(0, 10)) { const sid = V.id(id); const rec = sid && app.sessions.get(sid); if (!rec) return { success: false, error: "unknown session" }; recs.push(rec); }
    const settings = cleanSettings(Object.assign({}, readSettings(app.stateDir), a.settings || {}));
    if (scanning) return { success: false, error: "a scan is already running" };
    scanning = true; last = null; controller = new AbortController();
    send("scan-start", {});
    try {
      const res = await performScan(url, (p) => send("scan-progress", p), {
        rootDir: app.stateDir, appVersion: app.version, salt: app.salt.salt, saltStable: app.salt.stable, saltRotated: !!app.salt.rotated, osSandbox: app.osSandbox,
        sessions: recs.map((rec) => ({ record: Object.assign({ storage: app.sessions.box.kind }, rec), exportState: app.sessions.loadExport(rec.id) })),
        includeGuest: settings.includeGuest, profile: settings.profile, loads: settings.loads, scope: settings.scope, controller, optIns: settings.optIns,
        authorization: authorizationV2(a, url),
        // Per-domain attestation for the opt-in leak channels (per scan, never persisted).
        leakChannels: Object.assign({}, settings.leakChannels, { ack: a.leakAuthorized === true ? { host: new URL(url).hostname, acknowledged: true, at: new Date().toISOString(), by: "operator (UI checkbox)" } : null }),
      });
      if (res && res.ok) { last = res; send("scan-done", { ok: true, summary: Object.assign({}, res.summary, summarizeFindings(res.bundle)), decoded: decodedSummary(res.bundle), reportName: res.reportName, scanDir: res.scanDir, scanId: path.basename(res.scanDir), cancelled: !!res.bundle.scan.cancelled }); }
      else send("scan-done", { ok: false, error: (res && res.error) || "unknown" });
    } finally { scanning = false; controller = null; }
    return { success: true };
  });
  handle("cancel-scan", () => { if (controller) { controller.abort(); return { success: true }; } return { success: false, error: "no scan running" }; });
  handle("list-history", () => ({ success: true, history: listHistory(app.stateDir) }));
  // Pinned baselines: the diff of later scans of the same target compares against it.
  handle("pin-baseline", (id) => {
    if (typeof id !== "string" || !/^[\w.-]{10,120}$/.test(id)) return { success: false, error: "invalid scan id" };
    const host = history.hostOf(id); if (!host || !fs.existsSync(path.join(app.stateDir, "scans", id, "bundle.json"))) return { success: false, error: "unknown scan" };
    history.setBaseline(app.stateDir, host, id);
    return { success: true, host };
  });
  handle("unpin-baseline", (id) => {
    const host = typeof id === "string" ? history.hostOf(id) : null; if (!host) return { success: false, error: "invalid scan id" };
    history.setBaseline(app.stateDir, host, null);
    return { success: true };
  });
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
  // Export one of the scan's outputs (all written through the leak guard).
  handle("save-report", async (format) => {
    if (!last) return { success: false, error: "No report available yet" };
    const F = { txt: ["report.txt", "Text", "txt"], html: ["report.html", "HTML", "html"], md: ["report.md", "Markdown", "md"], sarif: ["findings.sarif", "SARIF", "sarif"], json: ["bundle.json", "JSON", "json"], har: [null, "HAR", "har"],
      openapi: ["openapi.json", "OpenAPI 3.1", "openapi.json"], dts: ["api.d.ts", "TypeScript", "d.ts"], postman: ["postman.json", "Postman collection", "postman_collection.json"],
      atlas: ["atlas.html", "Backend Atlas", "atlas.html"], asyncapi: ["asyncapi.json", "AsyncAPI 3.0", "asyncapi.json"], bom: ["bom.cdx.json", "CycloneDX BOM", "cdx.json"], bkg: ["bkg.json", "Knowledge graph", "bkg.json"], disclosure: ["disclosure-draft.md", "Disclosure draft", "md"],
      erd: ["erd.mmd", "Mermaid ER diagram", "mmd"], dbml: ["schema.dbml", "DBML schema", "dbml"], sdl: ["schema.partial.graphql", "GraphQL SDL (partial)", "graphql"], proto: ["schema.partial.proto", "Protobuf schema (partial)", "proto"] };
    const fmt = F[format] ? format : "txt";
    let src = F[fmt][0];
    if (fmt === "har") src = (last.outputs && last.outputs.har && last.outputs.har[0]) || null;
    if (!src) return { success: false, error: "format not available for this scan" };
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

module.exports = { registerIpc, cleanSettings, listHistory, summarizeFindings, decodedSummary };
