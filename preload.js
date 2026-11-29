"use strict";

// Narrow, namespaced bridge between the sandboxed UI and the main process.
// No generic invoke: one function per allowed operation.

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("scanner", {
  listSessions: () => ipcRenderer.invoke("list-sessions"),
  createSessionLogin: (opts) => ipcRenderer.invoke("create-session-login", opts),
  confirmLogin: () => ipcRenderer.send("confirm-login"),
  deleteSession: (id) => ipcRenderer.invoke("delete-session", id),
  runScan: (opts) => ipcRenderer.invoke("run-scan", opts),
  saveReport: () => ipcRenderer.invoke("save-report"),
  onScanStart: (cb) => ipcRenderer.on("scan-start", (_e, d) => cb(d)),
  onScanProgress: (cb) => ipcRenderer.on("scan-progress", (_e, d) => cb(d)),
  onScanDone: (cb) => ipcRenderer.on("scan-done", (_e, d) => cb(d)),
});
