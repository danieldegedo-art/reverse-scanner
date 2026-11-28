"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("scanner", {
  hasSession: () => ipcRenderer.invoke("has-session"),
  openLoginBrowser: (url) => ipcRenderer.invoke("open-login-browser", url),
  confirmLogin: () => ipcRenderer.send("confirm-login"),
  clearSession: () => ipcRenderer.invoke("clear-session"),
  runScan: (url) => ipcRenderer.invoke("run-scan", url),
  saveReport: () => ipcRenderer.invoke("save-report"),
  onScanStart: (cb) => ipcRenderer.on("scan-start", (_e, d) => cb(d)),
  onScanProgress: (cb) => ipcRenderer.on("scan-progress", (_e, d) => cb(d)),
  onScanDone: (cb) => ipcRenderer.on("scan-done", (_e, d) => cb(d)),
});
