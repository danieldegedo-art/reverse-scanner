"use strict";

const $ = (id) => document.getElementById(id);
const els = {
  sessionList: $("sessionList"), sessionNotice: $("sessionNotice"), newSession: $("newSession"),
  sessName: $("sessName"), sessLabel: $("sessLabel"), loginUrl: $("loginUrl"), btnLogin: $("btnLogin"),
  loginWait: $("loginWait"), btnConfirm: $("btnConfirm"), targetUrl: $("targetUrl"), authorized: $("authorized"),
  authText: $("authText"), btnStart: $("btnStart"), btnDownload: $("btnDownload"), summary: $("summary"), log: $("log"),
};
let appState = "IDLE"; // IDLE | LOGIN_WAIT | SCANNING
let selectedSession = ""; // "" = guest only

function log(text, kind) {
  const line = document.createElement("span"); line.className = "l";
  const stamp = document.createElement("span"); stamp.className = "t"; stamp.textContent = new Date().toLocaleTimeString() + "  ";
  const body = document.createElement("span"); body.className = kind || "info"; body.textContent = text;
  line.appendChild(stamp); line.appendChild(body); els.log.appendChild(line); els.log.scrollTop = els.log.scrollHeight;
}

function normalizeUrl(raw) {
  let v = (raw || "").trim();
  if (!v) return null;
  if (!/^https?:\/\//i.test(v)) v = "https://" + v;
  try { return new URL(v).href; } catch (e) { return null; }
}

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

function sessionRow(value, title, meta, tags, removable) {
  const row = el("label", "session-item");
  const r = document.createElement("input"); r.type = "radio"; r.name = "session"; r.value = value; r.checked = selectedSession === value;
  r.addEventListener("change", () => { selectedSession = value; });
  row.appendChild(r);
  row.appendChild(el("strong", null, title));
  row.appendChild(el("span", "meta", meta));
  for (const t of tags) row.appendChild(el("span", "tag " + (t.cls || ""), t.text));
  if (removable) {
    const del = el("button", "ghost", "Delete");
    del.addEventListener("click", async (ev) => {
      ev.preventDefault();
      const res = await window.scanner.deleteSession(value);
      if (res && res.success) { log("Session deleted.", "info"); if (selectedSession === value) selectedSession = ""; refreshSessions(); }
      else log("Delete failed: " + ((res && res.error) || "unknown"), "error");
    });
    row.appendChild(del);
  }
  return row;
}

async function refreshSessions() {
  let res;
  try { res = await window.scanner.listSessions(); } catch (e) { res = { sessions: [] }; }
  const list = (res && res.sessions) || [];
  if (selectedSession && !list.some((s) => s.id === selectedSession)) selectedSession = "";
  els.sessionList.textContent = "";
  els.sessionList.appendChild(sessionRow("", "No session", "guest view only", [], false));
  for (const s of list) {
    const meta = (s.cookieCount || 0) + " cookie(s)" + (s.savedAt ? " · saved " + new Date(s.savedAt).toLocaleString() : " · not logged in yet") + (s.loginHost ? " · " + s.loginHost : "");
    const tags = [{ text: s.label }, s.encrypted ? { text: "encrypted", cls: "enc" } : { text: s.storage === "memory" ? "memory only" : s.storage, cls: "mem" }];
    els.sessionList.appendChild(sessionRow(s.id, s.name, meta, tags, true));
  }
  els.sessionNotice.textContent = (res && res.notice) || "";
  els.sessionNotice.classList.toggle("hidden", !(res && res.notice));
}

function updateStart() {
  const url = normalizeUrl(els.targetUrl.value);
  let host = null; try { host = url ? new URL(url).hostname : null; } catch (e) {}
  els.authText.textContent = host ? "I am authorized to test " + host + "." : "I am authorized to test this site.";
  els.btnStart.disabled = appState === "SCANNING" || !url || !els.authorized.checked;
}

function setState(s) {
  appState = s;
  els.btnLogin.disabled = s !== "IDLE";
  els.loginWait.classList.toggle("hidden", s !== "LOGIN_WAIT");
  updateStart();
}

els.btnLogin.addEventListener("click", async () => {
  const url = normalizeUrl(els.loginUrl.value);
  const name = els.sessName.value.trim();
  if (!name) { log("Give the session a name first.", "error"); return; }
  if (!url) { log("Enter a valid login URL first.", "error"); return; }
  setState("LOGIN_WAIT");
  log("Opening login window for \"" + name + "\": " + url, "info");
  log("Log in manually, then press Enter here (or click Save session).", "muted");
  let res;
  try { res = await window.scanner.createSessionLogin({ name, label: els.sessLabel.value, loginUrl: url }); } catch (e) { res = { success: false, error: e.message }; }
  setState("IDLE");
  if (res && res.success) {
    log("Session saved: " + res.cookieCount + " cookie(s)" + (res.origins && res.origins.length ? " for " + res.origins.join(", ") : "") + " (" + res.storage + ").", "ok");
    if (res.uncapturedOrigins && res.uncapturedOrigins.length) log("Storage not captured for: " + res.uncapturedOrigins.join(", ") + " (the live session partition still has it).", "muted");
    selectedSession = res.sessionId; els.newSession.open = false;
  } else log("Login not saved: " + ((res && res.error) || "unknown error"), "warn");
  refreshSessions();
});

function confirmLogin() { if (appState !== "LOGIN_WAIT") return; log("Saving session...", "info"); window.scanner.confirmLogin(); }
els.btnConfirm.addEventListener("click", confirmLogin);
els.targetUrl.addEventListener("input", updateStart);
els.authorized.addEventListener("change", updateStart);

els.btnStart.addEventListener("click", async () => {
  if (appState === "SCANNING") return;
  const url = normalizeUrl(els.targetUrl.value);
  if (!url) { log("Enter a valid target (paywall) URL first.", "error"); return; }
  if (!els.authorized.checked) { log("Confirm that you are authorized to test this site.", "error"); return; }
  els.summary.classList.add("hidden"); els.summary.textContent = ""; els.btnDownload.classList.add("hidden"); els.log.textContent = "";
  setState("SCANNING");
  log("Starting scan of " + url, "info");
  let res;
  try { res = await window.scanner.runScan({ url, sessionId: selectedSession || null, authorized: true }); } catch (e) { res = { success: false, error: e.message }; }
  if (res && res.success === false) { log("Could not start scan: " + res.error, "error"); setState("IDLE"); }
});

els.btnDownload.addEventListener("click", async () => {
  let res;
  try { res = await window.scanner.saveReport(); } catch (e) { res = { success: false, error: e.message }; }
  if (res && res.success) log("Report saved: " + res.filePath, "ok");
  else if (res && res.error === "cancelled") log("Save cancelled.", "muted");
  else log("Save failed: " + ((res && res.error) || "unknown"), "error");
});

window.scanner.onScanProgress((d) => log(d.text, d.kind));
window.scanner.onScanDone((d) => {
  setState("IDLE");
  if (d && d.ok) {
    const s = d.summary || {};
    els.summary.textContent =
      "HTTP status        : " + (s.status || "?") + "\n" +
      "Session applied    : " + (s.sessionApplied ? "yes" : "no") + "\n" +
      "Network requests   : " + (s.requests || 0) + "\n" +
      "Distinct hosts     : " + (s.hosts || 0) + "\n" +
      "Paywall indicators : " + (s.paywallIndicators || 0) + "\n" +
      "Secret findings    : " + (s.confirmedSecrets || 0) + " confirmed, " + (s.suspectedSecrets || 0) + " suspected\n" +
      "Findings (bundle)  : " + (s.findings || 0) + "\n" +
      "Scan folder        : " + (d.scanDir || "?");
    els.summary.classList.remove("hidden"); els.btnDownload.classList.remove("hidden");
  } else log("Scan did not complete" + (d && d.error ? ": " + d.error : "."), "error");
});

document.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  if (appState === "LOGIN_WAIT") { e.preventDefault(); confirmLogin(); return; }
  if (document.activeElement === els.targetUrl && !els.btnStart.disabled) { e.preventDefault(); els.btnStart.click(); }
});

refreshSessions();
updateStart();
log("Ready. Step 1: pick or create a session (optional). Step 2: enter a URL, confirm authorization, Start.", "muted");
