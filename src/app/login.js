"use strict";

// Manual login into a NAMED session's persistent partition. No script is
// injected into the page and no credentials are automated. On the operator's
// explicit confirm (Enter / Save) cookies and per-frame storage are exported
// (encrypted by the session manager) as the cookie-restore fallback; the
// partition itself keeps everything for live-partition scans. Login popups
// (OAuth/SSO) are adopted into the same partition.

const { BrowserWindow, ipcMain, session } = require("electron");
const sessionLib = require("../sessions/apply");
const { withTimeout } = require("../engine/cdp");
const { hardenPartition, senderIsUi } = require("./security");

const STORAGE_SNAPSHOT_JS =
  "(() => { const r = { localStorage:{}, sessionStorage:{} };" +
  " try { for (let i=0;i<localStorage.length;i++){ const k=localStorage.key(i); r.localStorage[k]=localStorage.getItem(k);} } catch(e){}" +
  " try { for (let i=0;i<sessionStorage.length;i++){ const k=sessionStorage.key(i); r.sessionStorage[k]=sessionStorage.getItem(k);} } catch(e){}" +
  " return r; })()";

let loginWindow = null;

function loginWindowOpen() { return !!(loginWindow && !loginWindow.isDestroyed()); }

async function openLoginBrowser(url, rec, manager, progress, opts) {
  const o = opts || {};
  if (loginWindow && !loginWindow.isDestroyed()) { loginWindow.focus(); return { success: false, error: "Login window already open" }; }
  const partition = rec.partition;
  const loginSession = session.fromPartition(partition);
  hardenPartition(loginSession, {});
  loginWindow = new BrowserWindow({
    width: 1180, height: 820,
    title: "Reverse Scanner - Login for \"" + rec.name + "\" (log in, then return to the app and press Enter)",
    webPreferences: { partition, contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  const win = loginWindow;
  const adopt = (wc) => wc.setWindowOpenHandler(() => ({ action: "allow", overrideBrowserWindowOptions: { webPreferences: { partition, contextIsolation: true, nodeIntegration: false, sandbox: true } } }));
  adopt(win.webContents);
  win.webContents.on("did-create-window", (child) => adopt(child.webContents));

  const visitedOrigins = new Set();
  const noteOrigin = (u) => { try { const og = new URL(u).origin; if (og && og !== "null") visitedOrigins.add(og); } catch (e) {} };
  win.webContents.on("did-navigate", (_e, u) => noteOrigin(u));
  win.webContents.on("did-frame-navigate", (_e, u) => noteOrigin(u));

  // Registered BEFORE the page loads, so pressing Enter during a slow load is never lost.
  const result = new Promise((resolve) => {
    let resolved = false;
    const finish = async (ev) => {
      if (ev && !senderIsUi(ev)) return; // only the app UI may confirm a login
      if (resolved) return;
      resolved = true;
      ipcMain.removeListener("confirm-login", finish);
      try {
        const cookies = await loginSession.cookies.get({});
        const mapped = cookies.map(sessionLib.captureCookie);
        const byOrigin = new Map();
        let frames = [];
        try { frames = win.webContents.mainFrame.framesInSubtree; } catch (e) { frames = []; }
        for (const fr of frames) {
          let origin = null;
          try { origin = fr.origin || new URL(fr.url).origin; } catch (e) {}
          if (!origin || origin === "null" || byOrigin.has(origin)) continue;
          const snap = await withTimeout(fr.executeJavaScript(STORAGE_SNAPSHOT_JS, false).catch(() => null), o.storageTimeoutMs || 5000, null);
          if (snap) byOrigin.set(origin, { origin, localStorage: snap.localStorage || {}, sessionStorage: snap.sessionStorage || {} });
        }
        const origins = Array.from(byOrigin.values());
        const uncapturedOrigins = Array.from(visitedOrigins).filter((og) => !byOrigin.has(og));
        manager.saveExport(rec.id, { version: 2, savedAt: new Date().toISOString(), cookies: mapped, origins, uncapturedOrigins });
        if (win && !win.isDestroyed()) win.close();
        loginWindow = null;
        resolve({ success: true, sessionId: rec.id, cookieCount: mapped.length, origins: origins.map((x) => x.origin), uncapturedOrigins, storage: manager.box.kind });
      } catch (err) {
        resolve({ success: false, error: err.message });
      }
    };
    ipcMain.on("confirm-login", finish);
    win.on("closed", () => {
      ipcMain.removeListener("confirm-login", finish);
      loginWindow = null;
      if (!resolved) { resolved = true; resolve({ success: false, error: "Login window closed before the session was saved" }); }
    });
  });

  try { await win.loadURL(url); }
  catch (e) { progress("Login page load warning: " + e.message, "warn"); }
  return result;
}

module.exports = { openLoginBrowser, loginWindowOpen };
