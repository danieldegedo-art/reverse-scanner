"use strict";

// App lifecycle: test-mode hooks, main window, IPC, headless smoke mode.

const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { app, BrowserWindow } = require("electron");

const APP_VERSION = "1.0.0";
const ROOT = path.resolve(__dirname, "..", "..");

// Test-mode hooks. Inert unless RS_TEST=1 on an unpackaged app (see
// test/e2e/harness.js): isolated userData, *.test hosts mapped to the local
// fixture server, no system proxy, trust only the fixture server's certificate.
const TEST_MODE = process.env.RS_TEST === "1" && !app.isPackaged;
if (TEST_MODE) {
  if (process.env.RS_USER_DATA) app.setPath("userData", process.env.RS_USER_DATA);
  if (process.env.RS_HOST_RULES) app.commandLine.appendSwitch("host-resolver-rules", process.env.RS_HOST_RULES);
  app.commandLine.appendSwitch("no-proxy-server");
  if (process.env.RS_TEST_CERT_SHA256) {
    const expected = process.env.RS_TEST_CERT_SHA256;
    app.on("session-created", (ses) => {
      ses.setCertificateVerifyProc((req, cb) => {
        let fp = null;
        try { fp = crypto.createHash("sha256").update(new crypto.X509Certificate(req.certificate.data).raw).digest("hex"); } catch (e) {}
        cb(fp === expected ? 0 : -3);
      });
    });
  }
}

// Required after setPath so the state dir resolves inside the test userData.
const { createSessionStore } = require("../sessions/store");
const { registerIpc } = require("./ipc");
const { performScan } = require("../engine/runner");
const { redactUrl } = require("../redact/mask");

const STATE_DIR = path.join(app.getPath("userData"), "reverse-scanner");
const store = createSessionStore(STATE_DIR);
let mainWindow = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 760, height: 680, minWidth: 560, minHeight: 520, backgroundColor: "#f4f4f4", title: "Reverse Scanner",
    webPreferences: { preload: path.join(ROOT, "preload.js"), contextIsolation: true, nodeIntegration: false },
  });
  mainWindow.loadFile(path.join(ROOT, "index.html"));
}

registerIpc({ store, stateDir: STATE_DIR, version: APP_VERSION, mainWindow: () => mainWindow });

// Headless smoke test: `RS_SMOKE_URL=<url> electron .` runs one scan, writes
// the report to RS_SMOKE_OUT and exits. Seeding a Session State is only
// allowed into an isolated test userData directory.
async function runSmokeTest() {
  const url = process.env.RS_SMOKE_URL;
  const out = process.env.RS_SMOKE_OUT || path.join(process.cwd(), "smoke-report.txt");
  const watchdogMs = parseInt(process.env.RS_SMOKE_TIMEOUT_MS || "240000", 10);
  const watchdog = setTimeout(() => { console.error("[smoke] WATCHDOG: no result after " + watchdogMs + "ms"); app.exit(2); }, watchdogMs);
  let code = 1;
  console.log("[smoke] scanning " + redactUrl(url));
  try {
    if (process.env.RS_SEED_STATE) {
      if (!(TEST_MODE && process.env.RS_USER_DATA)) throw new Error("RS_SEED_STATE requires RS_TEST=1 and an isolated RS_USER_DATA directory");
      store.importFrom(process.env.RS_SEED_STATE);
      console.log("[smoke] seeded session state into isolated userData");
    }
    const res = await performScan(url, (p) => console.log("[smoke] " + (p.kind || "info") + ": " + p.text), { rootDir: STATE_DIR, state: store.load(), appVersion: APP_VERSION, testMode: TEST_MODE });
    if (res && res.ok) {
      fs.writeFileSync(out, res.report, "utf-8");
      console.log("[smoke] scanDir=" + res.scanDir);
      console.log("[smoke] guard hits=" + res.guard.hits + " " + JSON.stringify(res.guard.byPattern));
      console.log("[smoke] OK -> " + out + " (" + res.report.length + " chars)  summary=" + JSON.stringify(res.summary));
      code = 0;
    } else {
      console.error("[smoke] FAILED: " + (res && res.error));
    }
  } catch (e) {
    console.error("[smoke] EXCEPTION: " + (e.stack || e.message));
  } finally {
    clearTimeout(watchdog);
    setTimeout(() => app.exit(code), 200);
  }
}

app.whenReady().then(() => {
  if (process.env.RS_SMOKE_URL) { runSmokeTest(); return; }
  createWindow();
});
app.on("activate", () => { if (!process.env.RS_SMOKE_URL && BrowserWindow.getAllWindows().length === 0) createWindow(); });
// In smoke mode there is no persistent UI window, so closing a transient scan
// window must NOT quit the app - runSmokeTest controls the lifecycle itself.
app.on("window-all-closed", () => { if (!process.env.RS_SMOKE_URL) app.quit(); });

module.exports = { APP_VERSION, STATE_DIR, TEST_MODE };
