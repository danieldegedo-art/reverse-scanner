"use strict";

// App lifecycle: hardening, test-mode hooks, sessions, main window, IPC,
// headless smoke mode.

const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { app, BrowserWindow, safeStorage, session } = require("electron");
const security = require("./security");

const APP_VERSION = "1.0.0";

// Every renderer is sandboxed (OS-level), unless the process was started with
// --no-sandbox (e.g. a root container, where Chromium cannot sandbox and
// enableSandbox() would crash-loop the network service). Windows still request
// sandbox:true, which restricts preload capabilities either way. The mode is
// recorded in every scan bundle. The UI scheme must be registered before ready.
const OS_SANDBOX = !app.commandLine.hasSwitch("no-sandbox");

// Present the stock Chromium user agent everywhere (pages, workers, service
// workers): strip the app name/version and Electron tokens.
app.userAgentFallback = String(app.userAgentFallback || "").replace(/\sElectron\/\S+/, "").replace(/\sreverse-scanner\/\S+/, "").replace(/\s{2,}/g, " ").trim();
if (OS_SANDBOX) app.enableSandbox();
security.registerAppScheme();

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

const { createSecretBox } = require("../sessions/secretbox");
const { createSessionManager } = require("../sessions/store");
const sessionLib = require("../sessions/apply");
const { registerIpc } = require("./ipc");
const { performScan } = require("../engine/runner");
const { redactUrl } = require("../redact/mask");

const STATE_DIR = path.join(app.getPath("userData"), "reverse-scanner");
let mainWindow = null;
const ctx = { stateDir: STATE_DIR, version: APP_VERSION, osSandbox: OS_SANDBOX, mainWindow: () => mainWindow, sessions: null, salt: null, notice: null };

security.installGlobalGuards({ isMainContents: (wc) => !!mainWindow && !mainWindow.isDestroyed() && wc === mainWindow.webContents });

function initSessions() {
  const box = createSecretBox({ safeStorage, testPlaintext: TEST_MODE && process.env.RS_TEST_PLAINTEXT_SESSIONS === "1" });
  ctx.sessions = createSessionManager(STATE_DIR, box);
  ctx.salt = ctx.sessions.installSalt();
  const mig = ctx.sessions.migrateLegacy();
  if (!box.persistent) ctx.notice = "Encryption is unavailable on this system: sessions are kept in memory for this run only." + (mig.reason ? " " + mig.reason + "." : "");
  else if (mig.migrated) ctx.notice = "The old plaintext session file was imported as an encrypted session (\"migrated session\") and deleted.";
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 820, height: 760, minWidth: 600, minHeight: 560, backgroundColor: "#f4f4f4", title: "Reverse Scanner",
    webPreferences: { preload: path.join(__dirname, "..", "..", "preload.js"), contextIsolation: true, nodeIntegration: false, sandbox: true, webSecurity: true, allowRunningInsecureContent: false },
  });
  mainWindow.loadURL(security.UI_ORIGIN + "/index.html");
}

registerIpc(ctx);

// Headless smoke test: `RS_SMOKE_URL=<url> electron .` runs one scan, writes
// the report to RS_SMOKE_OUT and exits. Test mode: RS_SEED_STATE imports a
// session (RS_SEED_MODE=partition also logs it into the session partition,
// simulating a manual login); authorization is acknowledged unless
// RS_SMOKE_NO_ACK=1.
async function runSmokeTest() {
  const url = process.env.RS_SMOKE_URL;
  const out = process.env.RS_SMOKE_OUT || path.join(process.cwd(), "smoke-report.txt");
  const watchdogMs = parseInt(process.env.RS_SMOKE_TIMEOUT_MS || "240000", 10);
  const watchdog = setTimeout(() => { console.error("[smoke] WATCHDOG: no result after " + watchdogMs + "ms"); app.exit(2); }, watchdogMs);
  let code = 1;
  console.log("[smoke] scanning " + redactUrl(url));
  try {
    const recs = [];
    if (process.env.RS_SEED_STATE) {
      if (!(TEST_MODE && process.env.RS_USER_DATA)) throw new Error("RS_SEED_STATE requires RS_TEST=1 and an isolated RS_USER_DATA directory");
      // Comma-separated lists seed several sessions (state matrix tests).
      const files = process.env.RS_SEED_STATE.split(","), names = String(process.env.RS_SEED_NAME || "seed").split(","), labels = String(process.env.RS_SEED_LABEL || "subscriber").split(",");
      for (let i = 0; i < files.length; i++) {
        const rec = ctx.sessions.importState(files[i], { name: names[i] || names[0] + (i + 1), label: labels[i] || labels[0] });
        if (process.env.RS_SEED_MODE === "partition") {
          const r = await sessionLib.restoreCookies(session.fromPartition(rec.partition), (ctx.sessions.loadExport(rec.id) || {}).cookies || []);
          console.log("[smoke] seeded session partition: " + r.applied + " cookie(s)");
        }
        console.log("[smoke] seeded session " + rec.id + " (" + ctx.sessions.box.kind + ")");
        recs.push(rec);
      }
    } else if (process.env.RS_SMOKE_SESSION) recs.push(ctx.sessions.get(process.env.RS_SMOKE_SESSION));
    const controller = new AbortController();
    // Record Flow in test mode: RS_SMOKE_RECORD=1 and RS_RECORD_TEST_PLAN
    // ("mark:pricing@2500,snapshot@4000,stop@7000") stand in for the operator's
    // buttons. The tool itself still never clicks or types.
    let record;
    if (TEST_MODE && process.env.RS_SMOKE_RECORD === "1") {
      const { EventEmitter } = require("events");
      const ee = new EventEmitter();
      for (const part of String(process.env.RS_RECORD_TEST_PLAN || "stop@5000").split(",")) {
        const m = /^(\w+)(?::([^@]+))?@(\d+)$/.exec(part.trim()); if (!m) continue;
        setTimeout(() => { console.log("[smoke] record action " + m[1]); ee.emit("action", { type: m[1], label: m[2] || null }); }, parseInt(m[3], 10));
      }
      record = { controller: ee, chargeGuard: process.env.RS_RECORD_CHARGE_GUARD !== "0", maxMs: parseInt(process.env.RS_RECORD_MAX_MS || "1800000", 10) };
      // Test mode only: a click script standing in for the operator (the
      // Docker bench drives real apps this way). It is read as text from the
      // path given; nothing under test/ is ever required by the app.
      if (process.env.RS_TEST_DRIVER_JS) { try { record.driverJs = require("fs").readFileSync(process.env.RS_TEST_DRIVER_JS, "utf-8"); } catch (e) { console.log("[smoke] test driver unreadable: " + e.message); } }
    }
    if (TEST_MODE && process.env.RS_SMOKE_CANCEL_AFTER_MS) setTimeout(() => { console.log("[smoke] cancelling"); controller.abort(); }, parseInt(process.env.RS_SMOKE_CANCEL_AFTER_MS, 10));
    let host = null; try { host = new URL(url).hostname; } catch (e) {}
    const res = await performScan(url, (p) => console.log("[smoke] " + (p.kind || "info") + ": " + p.text), {
      rootDir: STATE_DIR, appVersion: APP_VERSION, testMode: TEST_MODE, salt: ctx.salt.salt, saltStable: ctx.salt.stable, saltRotated: !!ctx.salt.rotated, osSandbox: OS_SANDBOX,
      caps: TEST_MODE && process.env.RS_CAPS_JSON ? JSON.parse(process.env.RS_CAPS_JSON) : undefined,
      sessions: recs.filter(Boolean).map((rec) => ({ record: Object.assign({ storage: ctx.sessions.box.kind }, rec), exportState: ctx.sessions.loadExport(rec.id) })),
      profile: process.env.RS_SMOKE_PROFILE || "standard", loads: process.env.RS_SMOKE_LOADS || (TEST_MODE && process.env.RS_SMOKE_PROFILE !== "auto" ? 1 : null),
      includeGuest: process.env.RS_SMOKE_NO_GUEST !== "1", controller,
      authorization: process.env.RS_SMOKE_NO_ACK === "1" ? null : { host, acknowledged: true, by: TEST_MODE ? "test harness" : "smoke runner", checks: process.env.RS_SMOKE_SITE_CHECKS === "1" },
      optIns: { lazyChunks: process.env.RS_SMOKE_LAZY_CHUNKS === "1", metadataFiles: process.env.RS_SMOKE_METADATA === "1", crawl: process.env.RS_SMOKE_CRAWL === "1" },
      crawlMaxPages: TEST_MODE && process.env.RS_CRAWL_MAX_PAGES ? parseInt(process.env.RS_CRAWL_MAX_PAGES, 10) : undefined,
      crawlRescanTop: TEST_MODE && process.env.RS_CRAWL_RESCAN_TOP ? parseInt(process.env.RS_CRAWL_RESCAN_TOP, 10) : undefined,
      retainPerTarget: TEST_MODE && process.env.RS_RETAIN_PER_TARGET ? parseInt(process.env.RS_RETAIN_PER_TARGET, 10) : undefined,
      record,
      scope: process.env.RS_SMOKE_EXTRA_HOSTS ? { extraFirstPartyHosts: process.env.RS_SMOKE_EXTRA_HOSTS.split(",") } : undefined,
      // Opt-in leak channels: RS_SMOKE_LEAK_CHANNELS=noJs,crawlerUa,alternates
      // and RS_SMOKE_LEAK_ACK=1 for the per-domain attestation.
      leakChannels: process.env.RS_SMOKE_LEAK_CHANNELS ? Object.assign(Object.fromEntries(process.env.RS_SMOKE_LEAK_CHANNELS.split(",").map((k) => [k.trim(), true])),
        { ack: process.env.RS_SMOKE_LEAK_ACK === "1" ? { host, acknowledged: true, by: TEST_MODE ? "test harness" : "smoke runner" } : null }) : null,
    });
    if (res && res.ok) {
      fs.writeFileSync(out, res.report, "utf-8");
      console.log("[smoke] scanDir=" + res.scanDir);
      console.log("[smoke] outputs=" + JSON.stringify(res.outputs || {}));
      console.log("[smoke] guard hits=" + res.guard.hits + " " + JSON.stringify(res.guard.byPattern));
      console.log("[smoke] OK -> " + out + " (" + res.report.length + " chars)  summary=" + JSON.stringify(res.summary));
      code = 0;
    } else {
      console.error("[smoke] FAILED: " + (res && res.error));
      if (res && res.error === "authorization-required") code = 3;
    }
  } catch (e) {
    console.error("[smoke] EXCEPTION: " + (e.stack || e.message));
  } finally {
    clearTimeout(watchdog);
    setTimeout(() => app.exit(code), 200);
  }
}

// Test mode: load the real UI from app://, report what the renderer can
// see (bridge present, Node absent, sessions listed, navigation blocked), exit.
// Test mode: open a Backend Atlas file in the in-app viewer, exercise it and
// report what rendered and what the lockdown blocked.
async function runAtlasProbe(file) {
  const win = require("./atlas-window").openAtlasWindow(file, "probe");
  const wc = win.webContents;
  const errors = [];
  wc.on("console-message", (e) => { const lvl = e && e.level; if (lvl === "error" || lvl === 3) errors.push(String(e.message || "").slice(0, 200)); });
  await new Promise((r) => wc.once("did-finish-load", r));
  await new Promise((r) => setTimeout(r, 300));
  const probe = await wc.executeJavaScript(`(async () => {
    const tabs = Array.from(document.querySelectorAll("nav button")).map((b) => b.textContent);
    document.querySelector('nav button[data-v="endpoints"]').click();
    const rows = document.querySelectorAll("#main tbody tr").length;
    let fetchBlocked = false; try { await fetch("https://example.invalid/x"); } catch (e) { fetchBlocked = true; }
    return { tabs, rows, fetchBlocked, node: typeof require !== "undefined" || typeof process !== "undefined" };
  })()`, false);
  await wc.executeJavaScript("location.href = 'https://example.invalid/'; 1", false).catch(() => {});
  await new Promise((r) => setTimeout(r, 600));
  probe.urlAfterNavigationAttempt = wc.getURL();
  probe.errors = errors;
  console.log("[atlasprobe] " + JSON.stringify(probe));
  setTimeout(() => app.exit(0), 100);
}

async function runUiProbe() {
  createWindow();
  const wc = mainWindow.webContents;
  await new Promise((r) => wc.once("did-finish-load", r));
  await new Promise((r) => setTimeout(r, 500));
  const probe = await wc.executeJavaScript(`({
    url: location.href, title: document.title,
    bridge: typeof window.scanner === "object" && typeof window.scanner.runScan === "function",
    node: typeof require !== "undefined" || typeof process !== "undefined",
    sessionsListed: document.querySelectorAll("#sessionList .session-item").length,
    startDisabled: document.getElementById("btnStart").disabled,
    profiles: Array.from(document.querySelectorAll("#profile option")).map((o) => o.value),
    historyShown: !!document.querySelector("#history .muted, #history .h")
  })`, false);
  await wc.executeJavaScript("location.href = 'https://example.invalid/'; 1", false).catch(() => {});
  await new Promise((r) => setTimeout(r, 800));
  probe.urlAfterNavigationAttempt = wc.getURL();
  console.log("[uiprobe] " + JSON.stringify(probe));
  setTimeout(() => app.exit(0), 100);
}

// Test mode: open the in-app knowledge graph of one scan, click a node and
// drill into its neighbourhood; print what the window shows.
async function runGraphProbe(scanId) {
  createWindow();
  const wc = mainWindow.webContents;
  const errors = [];
  wc.on("console-message", (_e, level, message) => { if (level >= 2) errors.push(String(message).slice(0, 200)); });
  await new Promise((r) => wc.once("did-finish-load", r));
  await new Promise((r) => setTimeout(r, 500));
  const probe = await wc.executeJavaScript(`(async () => {
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    lastScanId = ${JSON.stringify(String(scanId))};
    document.getElementById("btnGraph").classList.remove("hidden");
    document.getElementById("btnGraph").click();
    for (let i = 0; i < 40 && !document.querySelector("#graphView .g-node"); i++) await sleep(100);
    const out = { nodes: document.querySelectorAll("#graphView .g-node").length, edges: document.querySelectorAll("#graphView .g-edge").length, types: document.querySelectorAll("#graphView select option").length, pager: (document.querySelector("#graphView .graph-bar .muted") || {}).textContent || null };
    const first = document.querySelector("#graphView .g-node:not(.g-ctx)");
    if (first) { first.dispatchEvent(new MouseEvent("click", { bubbles: true })); await sleep(200); }
    out.details = (document.querySelector("#graphView .graph-details") || {}).textContent || "";
    const nb = Array.from(document.querySelectorAll("#graphView .graph-details button")).find((b) => b.textContent === "Neighbourhood");
    if (nb) { nb.click(); for (let i = 0; i < 40 && !/neighbourhood/.test((document.querySelector("#graphView .graph-bar") || {}).textContent || ""); i++) await sleep(100); }
    out.focusBar = (document.querySelector("#graphView .graph-bar") || {}).textContent || "";
    out.focusNodes = document.querySelectorAll("#graphView .g-node").length;
    return out;
  })()`, true);
  probe.consoleErrors = errors;
  console.log("[graphprobe] " + JSON.stringify(probe));
  setTimeout(() => app.exit(0), 100);
}

app.whenReady().then(() => {
  security.serveAppScheme();
  initSessions();
  // The headless smoke runner auto-acknowledges authorization: test builds only.
  if (process.env.RS_SMOKE_URL && TEST_MODE) { runSmokeTest(); return; }
  if (process.env.RS_SMOKE_URL) console.error("RS_SMOKE_URL ignored: the smoke runner only works in test mode (RS_TEST=1, unpackaged).");
  if (TEST_MODE && process.env.RS_UI_PROBE === "1") { runUiProbe(); return; }
  if (TEST_MODE && process.env.RS_ATLAS_PROBE) { runAtlasProbe(process.env.RS_ATLAS_PROBE); return; }
  if (TEST_MODE && process.env.RS_GRAPH_PROBE) { runGraphProbe(process.env.RS_GRAPH_PROBE); return; }
  createWindow();
});
app.on("activate", () => { if (!(process.env.RS_SMOKE_URL && TEST_MODE) && BrowserWindow.getAllWindows().length === 0) createWindow(); });
// In smoke mode there is no persistent UI window, so closing a transient scan
// window must NOT quit the app - runSmokeTest controls the lifecycle itself.
app.on("window-all-closed", () => { if (!process.env.RS_SMOKE_URL) app.quit(); });

module.exports = { APP_VERSION, STATE_DIR, TEST_MODE };
