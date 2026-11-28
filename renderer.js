"use strict";

const $ = (id) => document.getElementById(id);
const loginUrl = $("loginUrl");
const targetUrl = $("targetUrl");
const btnLogin = $("btnLogin");
const btnConfirm = $("btnConfirm");
const btnClear = $("btnClear");
const btnStart = $("btnStart");
const btnDownload = $("btnDownload");
const sessionStatus = $("sessionStatus");
const loginWait = $("loginWait");
const summary = $("summary");
const logEl = $("log");

let appState = "IDLE"; // IDLE | LOGIN_WAIT | SCANNING

function log(text, kind) {
  const line = document.createElement("span");
  line.className = "l";
  const t = new Date().toLocaleTimeString();
  const stamp = document.createElement("span");
  stamp.className = "t";
  stamp.textContent = t + "  ";
  const body = document.createElement("span");
  body.className = kind || "info";
  body.textContent = text;
  line.appendChild(stamp);
  line.appendChild(body);
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}

function normalizeUrl(raw) {
  let v = (raw || "").trim();
  if (!v) return null;
  if (!/^https?:\/\//i.test(v)) v = "https://" + v;
  try { new URL(v); return v; } catch (e) { return null; }
}

async function refreshSession() {
  let s;
  try { s = await window.scanner.hasSession(); } catch (e) { s = { present: false }; }
  if (s && s.present) {
    sessionStatus.innerHTML = '<span class="dot on"></span>Session saved &middot; ' + s.cookieCount +
      ' cookie(s)' + (s.origins && s.origins.length ? ' &middot; ' + s.origins.join(", ") : "") +
      (s.savedAt ? ' &middot; ' + new Date(s.savedAt).toLocaleString() : "");
    sessionStatus.classList.remove("muted");
  } else {
    sessionStatus.innerHTML = '<span class="dot off"></span>No session saved yet. A scan will run as a guest until you save one.';
    sessionStatus.classList.add("muted");
  }
}

function setState(s) {
  appState = s;
  btnLogin.disabled = s !== "IDLE";
  btnStart.disabled = s === "SCANNING";
  loginWait.classList.toggle("hidden", s !== "LOGIN_WAIT");
}

// --- Session State login ---
btnLogin.addEventListener("click", async () => {
  const url = normalizeUrl(loginUrl.value);
  if (!url) { log("Enter a valid login URL first.", "error"); return; }
  setState("LOGIN_WAIT");
  log("Opening login window: " + url, "info");
  log("Log in manually, then press Enter here (or click Save Session State).", "muted");
  let res;
  try { res = await window.scanner.openLoginBrowser(url); }
  catch (e) { res = { success: false, error: e.message }; }
  setState("IDLE");
  if (res && res.success) {
    log("Session State saved: " + res.cookieCount + " cookie(s)" + (res.origins && res.origins.length ? " for " + res.origins.join(", ") : "") + ".", "ok");
    await refreshSession();
  } else {
    log("Login not saved: " + ((res && res.error) || "unknown error"), "warn");
  }
});

function confirmLogin() {
  if (appState !== "LOGIN_WAIT") return;
  log("Saving authenticated session state...", "info");
  window.scanner.confirmLogin();
}
btnConfirm.addEventListener("click", confirmLogin);

btnClear.addEventListener("click", async () => {
  try { await window.scanner.clearSession(); log("Saved Session State cleared.", "info"); }
  catch (e) { log("Clear failed: " + e.message, "error"); }
  await refreshSession();
});

// --- Scan ---
btnStart.addEventListener("click", async () => {
  if (appState === "SCANNING") return;
  const url = normalizeUrl(targetUrl.value);
  if (!url) { log("Enter a valid target (paywall) URL first.", "error"); return; }
  summary.classList.add("hidden");
  summary.textContent = "";
  btnDownload.classList.add("hidden");
  logEl.innerHTML = "";
  setState("SCANNING");
  log("Starting scan of " + url, "info");
  try { await window.scanner.runScan(url); }
  catch (e) { log("Could not start scan: " + e.message, "error"); setState("IDLE"); }
});

btnDownload.addEventListener("click", async () => {
  let res;
  try { res = await window.scanner.saveReport(); }
  catch (e) { res = { success: false, error: e.message }; }
  if (res && res.success) log("Report saved: " + res.filePath, "ok");
  else if (res && res.error === "cancelled") log("Save cancelled.", "muted");
  else log("Save failed: " + ((res && res.error) || "unknown"), "error");
});

// --- IPC events ---
window.scanner.onScanStart(() => { /* UI already set */ });
window.scanner.onScanProgress((d) => log(d.text, d.kind));
window.scanner.onScanDone((d) => {
  setState("IDLE");
  if (d && d.ok) {
    const s = d.summary || {};
    summary.textContent =
      "HTTP status        : " + (s.status || "?") + "\n" +
      "Network requests   : " + (s.requests || 0) + "\n" +
      "Distinct hosts     : " + (s.hosts || 0) + "\n" +
      "Paywall indicators : " + (s.paywallIndicators || 0) + "\n" +
      "Secret findings    : " + (s.confirmedSecrets || 0) + " confirmed, " + (s.suspectedSecrets || 0) + " suspected";
    summary.classList.remove("hidden");
    btnDownload.classList.remove("hidden");
  } else {
    log("Scan did not complete" + (d && d.error ? ": " + d.error : "."), "error");
  }
});

// Global Enter: confirm login while waiting.
document.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  if (appState === "LOGIN_WAIT") { e.preventDefault(); confirmLogin(); return; }
  if (document.activeElement === loginUrl && appState === "IDLE") { e.preventDefault(); btnLogin.click(); return; }
  if (document.activeElement === targetUrl && appState !== "SCANNING") { e.preventDefault(); btnStart.click(); return; }
});

refreshSession();
log("Ready. Step 1: save a Session State. Step 2: enter a target URL and Start.", "muted");
