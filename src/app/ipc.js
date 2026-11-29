"use strict";

// IPC between the UI renderer (app://ui) and the main process. Every handler
// checks that the sender is the app UI and validates its arguments.

const fs = require("fs");
const { ipcMain, dialog, session } = require("electron");
const { openLoginBrowser } = require("./login");
const { performScan } = require("../engine/runner");
const { senderIsUi, V } = require("./security");

function registerIpc(app) {
  let scanning = false;
  let last = null;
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
  handle("run-scan", async (arg) => {
    const a = arg || {};
    const url = V.httpUrl(a.url);
    if (!url) return { success: false, error: "invalid target URL" };
    if (!V.bool(a.authorized)) return { success: false, error: "authorization acknowledgement required" };
    const sid = a.sessionId ? V.id(a.sessionId) : null;
    const rec = sid ? app.sessions.get(sid) : null;
    if (a.sessionId && !rec) return { success: false, error: "unknown session" };
    if (scanning) return { success: false, error: "a scan is already running" };
    scanning = true; last = null;
    send("scan-start", {});
    try {
      const res = await performScan(url, (p) => send("scan-progress", p), {
        rootDir: app.stateDir, appVersion: app.version, salt: app.salt.salt, saltStable: app.salt.stable, osSandbox: app.osSandbox,
        session: rec ? { record: Object.assign({ storage: app.sessions.box.kind }, rec), exportState: app.sessions.loadExport(rec.id) } : null,
        authorization: { host: new URL(url).hostname, acknowledged: true, at: new Date().toISOString(), by: "operator (UI checkbox)" },
      });
      if (res && res.ok) { last = res; send("scan-done", { ok: true, summary: res.summary, reportName: res.reportName, scanDir: res.scanDir }); }
      else send("scan-done", { ok: false, error: (res && res.error) || "unknown" });
    } finally { scanning = false; }
    return { success: true };
  });
  handle("save-report", async () => {
    if (!last) return { success: false, error: "No report available yet" };
    const { canceled, filePath } = await dialog.showSaveDialog(app.mainWindow(), {
      title: "Save scan report", defaultPath: last.reportName || "reverse-scan.txt", filters: [{ name: "Text", extensions: ["txt"] }],
    });
    if (canceled || !filePath) return { success: false, error: "cancelled" };
    fs.writeFileSync(filePath, last.report, "utf-8");
    return { success: true, filePath };
  });
}

module.exports = { registerIpc };
