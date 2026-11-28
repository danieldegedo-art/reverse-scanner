"use strict";

// IPC handlers between the UI renderer and the main process.

const fs = require("fs");
const { ipcMain, dialog, session } = require("electron");
const { openLoginBrowser, LOGIN_PARTITION } = require("./login");
const { performScan } = require("../engine/runner");

function registerIpc(app) {
  let scanning = false;
  let last = null;
  const send = (ch, d) => { const w = app.mainWindow(); if (w && !w.isDestroyed()) w.webContents.send(ch, d); };

  ipcMain.handle("has-session", () => app.store.summary());
  ipcMain.handle("open-login-browser", (_e, url) => openLoginBrowser(url, app.store, (t, k) => send("scan-progress", { text: t, kind: k })));
  ipcMain.handle("clear-session", async () => {
    app.store.clear();
    try { await session.fromPartition(LOGIN_PARTITION).clearStorageData(); } catch (e) {}
    return app.store.summary();
  });
  ipcMain.handle("run-scan", async (_e, url) => {
    if (scanning) return false;
    scanning = true; last = null;
    send("scan-start", {});
    try {
      const res = await performScan(url, (p) => send("scan-progress", p), { rootDir: app.stateDir, state: app.store.load(), appVersion: app.version });
      if (res && res.ok) { last = res; send("scan-done", { ok: true, summary: res.summary, reportName: res.reportName, scanDir: res.scanDir }); }
      else send("scan-done", { ok: false, error: (res && res.error) || "unknown" });
    } catch (e) {
      send("scan-done", { ok: false, error: e.message });
    } finally { scanning = false; }
    return true;
  });
  ipcMain.handle("save-report", async () => {
    if (!last) return { success: false, error: "No report available yet" };
    const { canceled, filePath } = await dialog.showSaveDialog(app.mainWindow(), {
      title: "Save scan report", defaultPath: last.reportName || "reverse-scan.txt", filters: [{ name: "Text", extensions: ["txt"] }],
    });
    if (canceled || !filePath) return { success: false, error: "cancelled" };
    try { fs.writeFileSync(filePath, last.report, "utf-8"); return { success: true, filePath }; }
    catch (e) { return { success: false, error: e.message }; }
  });
}

module.exports = { registerIpc };
