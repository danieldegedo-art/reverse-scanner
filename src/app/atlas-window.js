"use strict";

// In-app viewer for a scan's Backend Atlas (v3 M10). The atlas is a static,
// self-contained file with its own CSP; this window adds belt and braces:
// a fresh in-memory partition, sandboxed renderer without preload or Node,
// every request other than the atlas file itself cancelled, no navigation,
// no popups, no permissions, no downloads.

const { BrowserWindow, session } = require("electron");
const { pathToFileURL } = require("url");
const { hardenPartition } = require("./security");

let seq = 0;

function openAtlasWindow(atlasPath, title) {
  const fileUrl = pathToFileURL(atlasPath).href;
  const partition = "atlas-viewer-" + (++seq);
  const ses = session.fromPartition(partition, { cache: false });
  hardenPartition(ses, {});
  ses.webRequest.onBeforeRequest((details, cb) => cb({ cancel: details.url !== fileUrl }));
  const win = new BrowserWindow({
    width: 1280, height: 860, title: "Backend Atlas - " + String(title || "").slice(0, 120),
    webPreferences: { partition, sandbox: true, contextIsolation: true, nodeIntegration: false, javascript: true, webSecurity: true, allowRunningInsecureContent: false, spellcheck: false },
  });
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (ev) => ev.preventDefault());
  win.webContents.on("will-redirect", (ev) => ev.preventDefault());
  win.loadURL(fileUrl);
  return win;
}

module.exports = { openAtlasWindow };
