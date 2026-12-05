"use strict";

// Narrow, namespaced bridge between the sandboxed UI and the main process.
// No generic invoke: one function per allowed operation.

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("scanner", {
  listSessions: () => ipcRenderer.invoke("list-sessions"),
  createSessionLogin: (opts) => ipcRenderer.invoke("create-session-login", opts),
  confirmLogin: () => ipcRenderer.send("confirm-login"),
  deleteSession: (id) => ipcRenderer.invoke("delete-session", id),
  listProfiles: () => ipcRenderer.invoke("list-profiles"),
  getSettings: () => ipcRenderer.invoke("get-settings"),
  saveSettings: (s) => ipcRenderer.invoke("save-settings", s),
  runScan: (opts) => ipcRenderer.invoke("run-scan", opts),
  cancelScan: () => ipcRenderer.invoke("cancel-scan"),
  runRecord: (opts) => ipcRenderer.invoke("run-record", opts),
  recordAction: (type, label) => ipcRenderer.invoke("record-action", { type, label }),
  listHistory: () => ipcRenderer.invoke("list-history"),
  openScanFolder: (id) => ipcRenderer.invoke("open-scan-folder", id),
  openAtlas: (id) => ipcRenderer.invoke("open-atlas", id),
  evidenceLines: (scanId, refs) => ipcRenderer.invoke("evidence-lines", { scanId, refs }),
  graphPage: (scanId, opts) => ipcRenderer.invoke("graph-page", Object.assign({}, opts || {}, { scanId })),
  saveReport: (format) => ipcRenderer.invoke("save-report", format),
  pinBaseline: (id) => ipcRenderer.invoke("pin-baseline", id),
  unpinBaseline: (id) => ipcRenderer.invoke("unpin-baseline", id),
  onScanStart: (cb) => ipcRenderer.on("scan-start", (_e, d) => cb(d)),
  onScanProgress: (cb) => ipcRenderer.on("scan-progress", (_e, d) => cb(d)),
  onScanDone: (cb) => ipcRenderer.on("scan-done", (_e, d) => cb(d)),
});
