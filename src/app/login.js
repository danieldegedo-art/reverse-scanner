"use strict";

// Manual login into a saved login's persistent partition. No script is
// injected into the page's own world and no credentials are automated: the
// person logs in (2FA, SSO and CAPTCHAs included), comes back to the app and
// presses Enter.
//
// On Enter the app runs a value-free login check in the login window (counts
// of log-out / account / log-in controls and password fields, in an isolated
// world). Logged in -> cookies and per-frame storage are saved (encrypted by
// the session manager: the OS keychain) and the window closes. Not sure ->
// the window stays open and the app asks "Save anyway?"; Enter again (or the
// button) saves. Login popups (OAuth / SSO) are adopted into the same
// partition. Test mode only: a driver script may stand in for the person
// typing (test/, never shipped behaviour).

const { BrowserWindow, ipcMain, session } = require("electron");
const sessionLib = require("../sessions/apply");
const { withTimeout } = require("../engine/cdp");
const { hardenPartition, senderIsUi } = require("./security");
const { LOGIN_CHECK_SOURCE, loginCheckVerdict } = require("../collectors/inpage/logincheck");
const SITES = require("../sessions/sites");

const STORAGE_SNAPSHOT_JS =
  "(() => { const r = { localStorage:{}, sessionStorage:{} };" +
  " try { for (let i=0;i<localStorage.length;i++){ const k=localStorage.key(i); r.localStorage[k]=localStorage.getItem(k);} } catch(e){}" +
  " try { for (let i=0;i<sessionStorage.length;i++){ const k=sessionStorage.key(i); r.sessionStorage[k]=sessionStorage.getItem(k);} } catch(e){}" +
  " return r; })()";
const CHECK_WORLD_ID = 1007;

let loginWindow = null;

function loginWindowOpen() { return !!(loginWindow && !loginWindow.isDestroyed()); }

async function checkLogin(win) {
  try {
    const c = await withTimeout(win.webContents.executeJavaScriptInIsolatedWorld(CHECK_WORLD_ID, [{ code: LOGIN_CHECK_SOURCE }], false), 5000, null);
    return Object.assign({ counts: c ? { logout: c.logout, account: c.account, login: c.login, password: c.password } : null }, loginCheckVerdict(c));
  } catch (e) { return { verdict: "not-sure", reason: "the page could not be checked" }; }
}

// opts: { onCheck(result) (the UI asks "Save anyway?"), storageTimeoutMs,
//         testDriverJs (test mode only), rename(site) -> name for an auto-named login }
async function openLoginBrowser(url, rec, manager, progress, opts) {
  const o = opts || {};
  if (loginWindow && !loginWindow.isDestroyed()) { loginWindow.focus(); return { success: false, error: "A login window is already open." }; }
  const partition = rec.partition;
  const loginSession = session.fromPartition(partition);
  hardenPartition(loginSession, {});
  loginWindow = new BrowserWindow({
    width: 1180, height: 820,
    title: "Log in to " + (rec.site || rec.name) + " - then return to the app and press Enter",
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
    let resolved = false, busy = false;
    const save = async (check) => {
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
      let finalUrl = null; try { finalUrl = win.webContents.getURL(); } catch (e) {}
      let saved = manager.saveExport(rec.id, { version: 2, savedAt: new Date().toISOString(), cookies: mapped, origins, uncapturedOrigins }, { finalUrl, check });
      if (rec.autoName && typeof o.rename === "function" && saved.site) { try { saved = manager.rename(rec.id, o.rename(saved.site, rec.id)); } catch (e) {} }
      return { success: true, sessionId: rec.id, name: saved.name, site: saved.site, check: { verdict: check.verdict, reason: check.reason }, cookieCount: mapped.length, origins: origins.map((x) => x.origin), uncapturedOrigins, storage: manager.box.kind };
    };
    const finish = async (ev, arg) => {
      if (ev && !senderIsUi(ev)) return; // only the app UI may confirm a login
      if (resolved || busy) return;
      busy = true;
      try {
        const force = !!(arg && arg.force === true);
        const check = await checkLogin(win);
        if (check.verdict !== "logged-in" && !force) {
          // Not sure: ask the person (the window stays open; Enter again saves).
          busy = false;
          try { o.onCheck && o.onCheck({ verdict: check.verdict, reason: check.reason, site: rec.site || null }); } catch (e) {}
          return;
        }
        resolved = true;
        ipcMain.removeListener("confirm-login", finish);
        const out = await save(force && check.verdict !== "logged-in" ? Object.assign({}, check, { verdict: "saved-unconfirmed" }) : check);
        if (win && !win.isDestroyed()) win.close();
        loginWindow = null;
        resolve(out);
      } catch (err) {
        resolved = true;
        resolve({ success: false, error: err.message });
      } finally { busy = false; }
    };
    ipcMain.on("confirm-login", finish);
    win.on("closed", () => {
      ipcMain.removeListener("confirm-login", finish);
      loginWindow = null;
      if (!resolved) { resolved = true; resolve({ success: false, cancelled: true, error: "The login window was closed before the login was saved." }); }
    });
  });

  try { await win.loadURL(url); }
  catch (e) { progress("Login page load warning: " + e.message, "warn"); }
  // Test mode only: a script standing in for the person who logs in.
  if (o.testDriverJs) { try { await win.webContents.executeJavaScript(o.testDriverJs, true); } catch (e) { progress("test login driver: " + e.message, "warn"); } }
  return result;
}

module.exports = { openLoginBrowser, loginWindowOpen, checkLogin, SITES };
