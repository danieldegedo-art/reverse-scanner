"use strict";

// Narrow, namespaced bridge between the sandboxed UI and the main process.
// No generic invoke: one function per allowed operation.

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("scanner", {
  siteStatus: (url) => ipcRenderer.invoke("site-status", url),
  listSessions: () => ipcRenderer.invoke("list-sessions"),
  startLogin: (url, sessionId) => ipcRenderer.invoke("start-login", { url, sessionId: sessionId || null }),
  confirmLogin: (force) => ipcRenderer.send("confirm-login", { force: force === true }),
  renameSession: (id, name) => ipcRenderer.invoke("rename-session", { id, name }),
  deleteSession: (id) => ipcRenderer.invoke("delete-session", id),
  authorizeSite: (url) => ipcRenderer.invoke("authorize-site", url),
  revokeSite: (site) => ipcRenderer.invoke("revoke-site", site),
  scan: (url) => ipcRenderer.invoke("scan", url),
  cancelScan: () => ipcRenderer.invoke("cancel-scan"),
  runRecord: (url) => ipcRenderer.invoke("run-record", { url }),
  recordAction: (type, label) => ipcRenderer.invoke("record-action", { type, label }),
  listHistory: () => ipcRenderer.invoke("list-history"),
  openReport: (id) => ipcRenderer.invoke("open-report", id),
  openScanFolder: (id) => ipcRenderer.invoke("open-scan-folder", id),
  openAtlas: (id) => ipcRenderer.invoke("open-atlas", id),
  saveReport: () => ipcRenderer.invoke("save-report"),
  downloadResults: (id) => ipcRenderer.invoke("download-results", id),
  evidenceLines: (scanId, refs) => ipcRenderer.invoke("evidence-lines", { scanId, refs }),
  onLoginOpen: (cb) => ipcRenderer.on("login-open", (_e, d) => cb(d)),
  onLoginCheck: (cb) => ipcRenderer.on("login-check", (_e, d) => cb(d)),
  onScanStart: (cb) => ipcRenderer.on("scan-start", (_e, d) => cb(d)),
  onScanProgress: (cb) => ipcRenderer.on("scan-progress", (_e, d) => cb(d)),
  onScanDone: (cb) => ipcRenderer.on("scan-done", (_e, d) => cb(d)),
});
