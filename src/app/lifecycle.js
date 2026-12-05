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
const ctx = { stateDir: STATE_DIR, version: APP_VERSION, osSandbox: OS_SANDBOX, mainWindow: () => mainWindow, sessions: null, siteAuth: null, salt: null, notice: null, testMode: TEST_MODE };

security.installGlobalGuards({ isMainContents: (wc) => !!mainWindow && !mainWindow.isDestroyed() && wc === mainWindow.webContents });

function initSessions() {
  const box = createSecretBox({ safeStorage, testPlaintext: TEST_MODE && process.env.RS_TEST_PLAINTEXT_SESSIONS === "1" });
  ctx.sessions = createSessionManager(STATE_DIR, box);
  ctx.siteAuth = require("../sessions/site-auth").createSiteAuth(STATE_DIR);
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
    bridge: typeof window.scanner === "object" && typeof window.scanner.scan === "function",
    node: typeof require !== "undefined" || typeof process !== "undefined",
    pasteBox: !!document.getElementById("url"),
    // Zero configuration: no selects, checkboxes, number fields or option panels.
    settingsControls: document.querySelectorAll("main select, main input[type=checkbox], main input[type=number], main input[type=date], main details:not(.why)").length,
    historyShown: !!document.querySelector("#history li")
  })`, false);
  await wc.executeJavaScript("location.href = 'https://example.invalid/'; 1", false).catch(() => {});
  await new Promise((r) => setTimeout(r, 800));
  probe.urlAfterNavigationAttempt = wc.getURL();
  console.log("[uiprobe] " + JSON.stringify(probe));
  setTimeout(() => app.exit(0), 100);
}

// Test mode: the whole flow through the real UI, with no other input:
// paste the login URL, Enter, log in inside the window (a test-only driver
// stands in for the person), Enter, paste the paywall URL, Enter, confirm
// the one-time authorization with Enter, wait for the finished report.
async function runUxProbe() {
  createWindow();
  const wc = mainWindow.webContents;
  await new Promise((r) => wc.once("did-finish-load", r));
  await new Promise((r) => setTimeout(r, 600));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const js = (code) => wc.executeJavaScript(code, true);
  const type = (v) => js("(() => { const i = document.getElementById('url'); i.focus(); i.value = " + JSON.stringify(v) + "; i.dispatchEvent(new Event('input', { bubbles: true })); return true; })()");
  const enter = () => js("(() => { const t = document.activeElement || document.body; t.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); return true; })()");
  const waitFor = async (expr, ms) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { try { if (await js(expr)) return true; } catch (e) {} await sleep(200); } return false; };
  const text = (id) => js("(document.getElementById(" + JSON.stringify(id) + ") || {}).textContent || ''");
  const out = { inputs: 0 };
  try {
    await type(process.env.RS_UX_LOGIN_URL); out.inputs++;
    out.loginHint = await waitFor("/login window/.test(document.getElementById('hint').textContent)", 8000);
    await enter(); out.inputs++;
    const t0 = Date.now();
    let lw = null;
    while (Date.now() - t0 < 15000 && !lw) { lw = BrowserWindow.getAllWindows().find((w) => w !== mainWindow && !w.isDestroyed()) || null; await sleep(200); }
    out.loginWindow = !!lw;
    // The person logs in there (test driver); wait for the account page.
    const t1 = Date.now();
    while (lw && !lw.isDestroyed() && Date.now() - t1 < 20000 && !/\/account/.test(lw.webContents.getURL())) await sleep(200);
    out.loggedInPage = !!(lw && !lw.isDestroyed() && /\/account/.test(lw.webContents.getURL()));
    await sleep(500);
    await enter(); out.inputs++;
    out.saved = await waitFor("/^Saved/.test(document.getElementById('status').textContent)", 20000);
    out.savedText = await text("status");
    out.loginWindowClosed = !BrowserWindow.getAllWindows().some((w) => w !== mainWindow && !w.isDestroyed());
    await type(process.env.RS_UX_PAYWALL_URL); out.inputs++;
    out.scanHint = await waitFor("/map this page/.test(document.getElementById('hint').textContent)", 8000);
    out.scanHintText = await text("hint");
    await enter(); out.inputs++;
    out.asked = await waitFor("!document.getElementById('ask').classList.contains('hidden')", 8000);
    out.askText = await text("askText");
    await enter(); out.inputs++;
    out.stagesSeen = await waitFor("document.querySelectorAll('#stages .s-done').length > 0", 60000);
    out.answered = await waitFor("!document.getElementById('answer').classList.contains('hidden')", parseInt(process.env.RS_UX_TIMEOUT_MS || "240000", 10));
    out.answer = await js("Array.from(document.querySelectorAll('#card dt')).map((dt) => ({ q: dt.textContent, a: dt.nextElementSibling ? dt.nextElementSibling.textContent : '' }))");
    out.next = await text("nextText");
    out.stages = await js("Array.from(document.querySelectorAll('#stages li')).map((li) => li.className.replace('stage ', '') + ':' + li.querySelector('.name').textContent)");
    out.settingsControls = await js("document.querySelectorAll('main select, main input[type=checkbox], main input[type=number], main details:not(.why)').length");
    out.status = await text("status");
    // The paywall flow and coverage under the answer; "Download results"
    // saves the all-in-one file to the Downloads folder.
    out.flowLines = await js("document.querySelectorAll('#flowLines li').length");
    out.coverageLines = await js("Array.from(document.querySelectorAll('#covLines li')).map((li) => li.textContent)");
    out.walkThrough = await js("!document.getElementById('walkThrough').classList.contains('hidden') || /Walk through/.test(document.getElementById('nextAction').textContent)");
    await js("document.getElementById('downloadResults').click(), true");
    out.downloaded = await waitFor("/^Saved to your Downloads folder/.test(document.getElementById('status').textContent)", 15000);
    out.downloadStatus = await text("status");
    const dl = process.env.RS_DOWNLOADS_DIR;
    out.downloads = dl && fs.existsSync(dl) ? fs.readdirSync(dl) : [];
    const scans = path.join(STATE_DIR, "scans");
    const ids = fs.existsSync(scans) ? fs.readdirSync(scans).sort() : [];
    out.scanDir = ids.length ? path.join(scans, ids[ids.length - 1]) : null;
    out.reportHtml = !!(out.scanDir && fs.existsSync(path.join(out.scanDir, "report.html")));
    out.resultsHtml = !!(out.scanDir && fs.existsSync(path.join(out.scanDir, "results.html")));
    out.sessions = ctx.sessions.list().map((x) => ({ name: x.name, site: x.site, check: x.check ? x.check.verdict : null }));
  } catch (e) { out.error = String(e && e.stack || e); }
  console.log("[uxprobe] " + JSON.stringify(out));
  setTimeout(() => app.exit(0), 200);
}

// Test mode: the knowledge-graph pages the main process serves (the graph
// itself is explored in the Backend Atlas, from the report's expert section;
// the main screen shows no expert views).
async function runGraphProbe(scanId) {
  const gp = require("../store/graph-pages");
  const dir = path.join(STATE_DIR, "scans", String(scanId));
  let g = null;
  try { g = JSON.parse(fs.readFileSync(path.join(dir, "bkg.json"), "utf-8")); } catch (e) { try { g = JSON.parse(fs.readFileSync(path.join(dir, "bundle.json"), "utf-8")).graph; } catch (e2) {} }
  const out = {};
  if (g) {
    const page = gp.graphPage(g, { page: 0 });
    out.nodes = page.nodes.length; out.edges = page.edges.length; out.types = Object.keys(page.types || {}).length; out.pages = page.pages; out.total = page.total;
    const first = page.nodes.find((n) => !n.neighbor);
    const focus = first ? gp.graphPage(g, { focus: first.id }) : null;
    out.focusNodes = focus ? focus.nodes.length : 0; out.focus = !!(focus && focus.focus);
    out.label = first ? first.label : null;
  }
  console.log("[graphprobe] " + JSON.stringify(out));
  setTimeout(() => app.exit(0), 100);
}

app.whenReady().then(() => {
  security.serveAppScheme();
  initSessions();
  // The headless smoke runner auto-acknowledges authorization: test builds only.
  if (process.env.RS_SMOKE_URL && TEST_MODE) { runSmokeTest(); return; }
  if (process.env.RS_SMOKE_URL) console.error("RS_SMOKE_URL ignored: the smoke runner only works in test mode (RS_TEST=1, unpackaged).");
  if (TEST_MODE && process.env.RS_UI_PROBE === "1") { runUiProbe(); return; }
  if (TEST_MODE && process.env.RS_UX_PROBE === "1") { runUxProbe(); return; }
  if (TEST_MODE && process.env.RS_ATLAS_PROBE) { runAtlasProbe(process.env.RS_ATLAS_PROBE); return; }
  if (TEST_MODE && process.env.RS_GRAPH_PROBE) { runGraphProbe(process.env.RS_GRAPH_PROBE); return; }
  createWindow();
});
app.on("activate", () => { if (!(process.env.RS_SMOKE_URL && TEST_MODE) && BrowserWindow.getAllWindows().length === 0) createWindow(); });
// In smoke mode there is no persistent UI window, so closing a transient scan
// window must NOT quit the app - runSmokeTest controls the lifecycle itself.
app.on("window-all-closed", () => { if (!process.env.RS_SMOKE_URL) app.quit(); });

module.exports = { APP_VERSION, STATE_DIR, TEST_MODE };
