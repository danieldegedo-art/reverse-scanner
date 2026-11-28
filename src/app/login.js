"use strict";

// Manual login window. No script is injected into the page and no credentials
// are automated. Session State is saved only after the operator explicitly
// confirms (Enter / Save in the app). The confirm listener is registered
// BEFORE the page loads; storage capture per frame origin is bounded.

const { BrowserWindow, ipcMain, session } = require("electron");
const sessionLib = require("../sessions/apply");
const { withTimeout } = require("../engine/cdp");

const LOGIN_PARTITION = "persist:rs-login";
const STORAGE_SNAPSHOT_JS =
  "(() => { const r = { localStorage:{}, sessionStorage:{} };" +
  " try { for (let i=0;i<localStorage.length;i++){ const k=localStorage.key(i); r.localStorage[k]=localStorage.getItem(k);} } catch(e){}" +
  " try { for (let i=0;i<sessionStorage.length;i++){ const k=sessionStorage.key(i); r.sessionStorage[k]=sessionStorage.getItem(k);} } catch(e){}" +
  " return r; })()";

let loginWindow = null;

async function openLoginBrowser(url, store, progress, opts) {
  const o = opts || {};
  if (loginWindow && !loginWindow.isDestroyed()) { loginWindow.focus(); return { success: false, error: "Login window already open" }; }
  const loginSession = session.fromPartition(LOGIN_PARTITION);
  loginWindow = new BrowserWindow({
    width: 1180, height: 820,
    title: "Reverse Scanner - Manual Login (log in, then return to the app and press Enter)",
    webPreferences: { partition: LOGIN_PARTITION, contextIsolation: true, nodeIntegration: false },
  });
  const win = loginWindow;
  const visitedOrigins = new Set();
  const noteOrigin = (u) => { try { const og = new URL(u).origin; if (og && og !== "null") visitedOrigins.add(og); } catch (e) {} };
  win.webContents.on("did-navigate", (_e, u) => noteOrigin(u));
  win.webContents.on("did-frame-navigate", (_e, u) => noteOrigin(u));

  const result = new Promise((resolve) => {
    let resolved = false;
    const finish = async () => {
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
        store.save({ version: 2, savedAt: new Date().toISOString(), cookies: mapped, origins, uncapturedOrigins });
        if (win && !win.isDestroyed()) win.close();
        loginWindow = null;
        resolve({ success: true, cookieCount: mapped.length, origins: origins.map((x) => x.origin), uncapturedOrigins });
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

module.exports = { openLoginBrowser, LOGIN_PARTITION };
