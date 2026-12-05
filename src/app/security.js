"use strict";

// Electron hardening.
//  - every renderer sandboxed (app.enableSandbox before ready)
//  - UI served from app://ui/ (allowlisted files only) instead of file://
//  - global guards: no <webview>, window.open denied unless a window adopts
//    popups explicitly, the main window can never navigate away from app://ui/
//  - per-partition hardening: permission requests/checks denied and reported,
//    downloads cancelled and reported
//  - IPC: sender must be the app UI; arguments validated

const fs = require("fs");
const path = require("path");
const { app, protocol } = require("electron");

const ROOT = path.resolve(__dirname, "..", "..");
const UI_ORIGIN = "app://ui";
const UI_FILES = {
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8" },
  "/renderer.js": { file: "renderer.js", type: "application/javascript; charset=utf-8" },
  "/styles.css": { file: "styles.css", type: "text/css; charset=utf-8" },
};

function registerAppScheme() {
  protocol.registerSchemesAsPrivileged([{ scheme: "app", privileges: { standard: true, secure: true, supportFetchAPI: false, corsEnabled: false } }]);
}

const UI_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";
function serveAppScheme() {
  protocol.handle("app", (req) => {
    let u; try { u = new URL(req.url); } catch (e) { return new Response("bad request", { status: 400 }); }
    const entry = u.host === "ui" ? UI_FILES[u.pathname] : null;
    if (!entry) return new Response("not found", { status: 404 });
    // The CSP travels as a header too: frame-ancestors only works there
    // (a <meta> CSP ignores it).
    const headers = { "content-type": entry.type, "cache-control": "no-store" };
    if (/html/.test(entry.type)) headers["content-security-policy"] = UI_CSP;
    return new Response(fs.readFileSync(path.join(ROOT, entry.file)), { status: 200, headers });
  });
}

function installGlobalGuards(opts) {
  const o = opts || {};
  app.on("web-contents-created", (_e, wc) => {
    wc.on("will-attach-webview", (ev) => ev.preventDefault());
    // Default: deny popups. Windows that legitimately adopt popups (login,
    // record flow) install their own handler after creation.
    wc.setWindowOpenHandler(() => ({ action: "deny" }));
    wc.on("will-navigate", (ev, url) => {
      if (o.isMainContents && o.isMainContents(wc) && !String(url).startsWith(UI_ORIGIN + "/")) ev.preventDefault();
    });
  });
}

// Deny-by-default permissions and downloads for a partition, reporting each.
function hardenPartition(ses, report) {
  const r = report || {};
  try {
    ses.setPermissionRequestHandler((wc, permission, cb, details) => {
      try { r.permission && r.permission({ kind: "request", permission, origin: details && (details.requestingUrl || details.securityOrigin) || null }); } catch (e) {}
      cb(false);
    });
    ses.setPermissionCheckHandler((wc, permission, origin) => {
      try { r.permission && r.permission({ kind: "check", permission, origin: origin || null }); } catch (e) {}
      return false;
    });
  } catch (e) {}
  if (!ses.__rsDownloadGuard) {
    ses.__rsDownloadGuard = true;
    ses.on("will-download", (ev, item) => {
      try { (ses.__rsDownloadReport || (() => {}))({ url: item.getURL(), mime: item.getMimeType(), filename: item.getFilename() }); } catch (e) {}
      try { item.cancel(); } catch (e) {}
      ev.preventDefault();
    });
  }
  ses.__rsDownloadReport = r.download || null;
}

// ---- IPC validation ----------------------------------------------------------
function senderIsUi(event) {
  try { return !!(event && event.senderFrame && String(event.senderFrame.url).startsWith(UI_ORIGIN + "/")); } catch (e) { return false; }
}
const V = {
  httpUrl(v) {
    if (typeof v !== "string" || v.length > 2048) return null;
    let u; try { u = new URL(v.trim()); } catch (e) { return null; }
    return /^https?:$/.test(u.protocol) ? u.href : null;
  },
  name(v) { return typeof v === "string" && v.trim().length >= 1 && v.length <= 64 ? v.trim() : null; },
  label(v) { return ["free", "subscriber", "custom"].includes(v) ? v : null; },
  id(v) { return typeof v === "string" && /^[a-f0-9]{6,32}$/.test(v) ? v : null; },
  bool(v) { return v === true; },
};

module.exports = { registerAppScheme, serveAppScheme, installGlobalGuards, hardenPartition, senderIsUi, V, UI_ORIGIN };
