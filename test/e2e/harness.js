"use strict";

// Launches the real Electron app headlessly against the fixture server.
//
// - Isolated userData per run (RS_USER_DATA) so tests never read or overwrite
//   the operator's real Session State.
// - *.test hostnames resolve to the local fixture server (RS_HOST_RULES).
// - Linux without a display runs under `xvfb-run -a`.
// - Root (e.g. CI containers) requires --no-sandbox; otherwise the sandbox stays on.

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn, spawnSync } = require("child_process");

const ROOT = path.resolve(__dirname, "..", "..");

function electronBinary() {
  try { return require("electron"); } catch (e) { return null; }
}

function haveXvfb() {
  if (process.platform !== "linux" || process.env.DISPLAY) return false;
  return spawnSync("sh", ["-c", "command -v xvfb-run"], { stdio: "ignore" }).status === 0;
}

function e2eAvailability() {
  const bin = electronBinary();
  if (!bin || !fs.existsSync(bin)) return { ok: false, reason: "electron binary not installed (run npm install)" };
  if (process.platform === "linux" && !process.env.DISPLAY && !haveXvfb()) return { ok: false, reason: "no DISPLAY and no xvfb-run" };
  return { ok: true };
}
// With RS_REQUIRE_E2E=1 (CI) an unavailable e2e environment is a failure,
// never a silent skip.
function e2eAvailable() {
  const a = e2eAvailability();
  if (!a.ok && process.env.RS_REQUIRE_E2E === "1") throw new Error("e2e required (RS_REQUIRE_E2E=1) but unavailable: " + a.reason);
  return a;
}

function tmpDir(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix || "rs-e2e-")); }

// Run one headless scan. Returns { code, stdout, stderr, report, reportPath, userData }.
function runScan(opts) {
  const o = Object.assign({ timeoutMs: 120000 }, opts);
  const bin = electronBinary();
  const userData = o.userData || tmpDir("rs-userdata-");
  const outDir = o.outDir || tmpDir("rs-out-");
  const reportPath = path.join(outDir, "report.txt");
  const flags = [];
  if (process.getuid && process.getuid() === 0) flags.push("--no-sandbox");
  const env = Object.assign({}, process.env, {
    RS_TEST: "1",
    RS_USER_DATA: userData,
    RS_HOST_RULES: "MAP *.test 127.0.0.1",
    RS_TEST_PLAINTEXT_SESSIONS: "1",
    RS_SMOKE_URL: o.url,
    RS_SMOKE_OUT: reportPath,
    ELECTRON_DISABLE_SECURITY_WARNINGS: "1",
  }, o.env || {});
  if (o.certSha256) env.RS_TEST_CERT_SHA256 = o.certSha256;
  if (o.seedStatePath) env.RS_SEED_STATE = o.seedStatePath;

  const useXvfb = haveXvfb();
  const cmd = useXvfb ? "xvfb-run" : bin;
  const args = useXvfb ? ["-a", bin].concat(flags, [ROOT]) : flags.concat([ROOT]);

  return new Promise((resolve) => {
    const child = spawn(cmd, args, { env, cwd: ROOT, detached: true });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    // Kill the whole process group (xvfb-run, Xvfb, Electron and its helpers):
    // killing only xvfb-run leaves Electron holding the output pipes open.
    const killer = setTimeout(() => { try { process.kill(-child.pid, "SIGKILL"); } catch (e) { try { child.kill("SIGKILL"); } catch (_) {} } }, o.timeoutMs);
    child.on("close", (code) => {
      clearTimeout(killer);
      let report = null;
      try { report = fs.readFileSync(reportPath, "utf-8"); } catch (e) {}
      const m = /\[smoke\] scanDir=(.+)/.exec(stdout);
      const g = /\[smoke\] guard hits=(\d+)/.exec(stdout);
      const scanDir = m ? m[1].trim() : null;
      let bundle = null;
      try { bundle = JSON.parse(fs.readFileSync(path.join(scanDir, "bundle.json"), "utf-8")); } catch (e) {}
      resolve({ code, stdout, stderr, report, reportPath, outDir, userData, scanDir, bundle, guardHits: g ? parseInt(g[1], 10) : null });
    });
  });
}

// Launch the app without a smoke URL (e.g. RS_UI_PROBE=1). Returns { code, stdout, stderr }.
function runApp(opts) {
  const o = Object.assign({ timeoutMs: 60000 }, opts);
  const bin = electronBinary();
  const flags = [];
  if (process.getuid && process.getuid() === 0) flags.push("--no-sandbox");
  const env = Object.assign({}, process.env, { RS_TEST: "1", RS_USER_DATA: o.userData || tmpDir("rs-userdata-"), RS_TEST_PLAINTEXT_SESSIONS: "1", ELECTRON_DISABLE_SECURITY_WARNINGS: "1" }, o.env || {});
  delete env.RS_SMOKE_URL;
  const useXvfb = haveXvfb();
  const cmd = useXvfb ? "xvfb-run" : bin;
  const args = useXvfb ? ["-a", bin].concat(flags, [ROOT]) : flags.concat([ROOT]);
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { env, cwd: ROOT, detached: true });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    // Kill the whole process group (xvfb-run, Xvfb, Electron and its helpers):
    // killing only xvfb-run leaves Electron holding the output pipes open.
    const killer = setTimeout(() => { try { process.kill(-child.pid, "SIGKILL"); } catch (e) { try { child.kill("SIGKILL"); } catch (_) {} } }, o.timeoutMs);
    child.on("close", (code) => { clearTimeout(killer); resolve({ code, stdout, stderr }); });
  });
}

module.exports = { runScan, runApp, e2eAvailable, tmpDir, ROOT };
