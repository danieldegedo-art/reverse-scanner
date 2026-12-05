"use strict";

// Zero-configuration UI: one paste box; Enter does the obvious thing.
//   a login page       -> a login window opens; Enter again saves the login
//   any other page     -> (one-time per-site authorization) -> scan -> answer
// No modes, profiles, toggles or options. Every message is plain language
// and every screen offers one next action.

const $ = (id) => document.getElementById(id);
const E = {
  url: $("url"), hint: $("hint"), switchRow: $("switchRow"), switchKind: $("switchKind"),
  ask: $("ask"), askText: $("askText"), askList: $("askList"), askYes: $("askYes"), askNo: $("askNo"),
  loginWait: $("loginWait"), loginSite: $("loginSite"), loginDone: $("loginDone"),
  progress: $("progress"), progressTitle: $("progressTitle"), stages: $("stages"), progressNote: $("progressNote"), cancel: $("cancel"), recordStop: $("recordStop"),
  answer: $("answer"), answerTitle: $("answerTitle"), banner: $("banner"), card: $("card"), nextText: $("nextText"), nextAction: $("nextAction"), openReport: $("openReport"),
  downloadResults: $("downloadResults"), walkThrough: $("walkThrough"), flowBox: $("flowBox"), flowLines: $("flowLines"), coverageBox: $("coverageBox"), covLines: $("covLines"),
  status: $("status"), loginList: $("loginList"), loginsEmpty: $("loginsEmpty"), notice: $("notice"), history: $("history"),
};

const STAGES = [["load", "Loading the page"], ["identity", "Checking who you are"], ["requests", "Watching the content requests"], ["decision", "Finding the access decision"], ["compare", "Comparing guest and your account"], ["hidden", "Looking for hidden endpoints"], ["report", "Preparing your report"]];
const LABEL_PLAIN = { CONFIRMED: "Confirmed", INFERRED: "Likely", UNKNOWN: "Not determined" };

let state = "IDLE";   // IDLE | ASK | LOGIN_WAIT | SCANNING | RECORDING | ANSWER
let current = null;   // last site status for the box: { url, site, kind, authorized, sessions }
let override = null;  // "login" | "scan" when the operator switched the guess
let askHandlers = null;
let lastScan = null;  // { scanId, site, next }

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function show(node, on) { node.classList.toggle("hidden", !on); }
function say(text, kind) { E.status.textContent = text || ""; E.status.className = "status " + (kind || ""); }
function normalizeUrl(raw) {
  let v = String(raw || "").trim();
  if (!v) return null;
  if (!/^https?:\/\//i.test(v)) v = "https://" + v;
  try { const u = new URL(v); return /^https?:$/.test(u.protocol) && u.hostname.includes(".") ? u.href : null; } catch (e) { return null; }
}
function setState(s) {
  state = s;
  show(E.loginWait, s === "LOGIN_WAIT");
  show(E.ask, s === "ASK");
  show(E.progress, s === "SCANNING" || s === "RECORDING");
  show(E.answer, s === "ANSWER");
  show(E.recordStop, s === "RECORDING");
  E.url.disabled = s === "SCANNING" || s === "RECORDING" || s === "LOGIN_WAIT";
}
const kindOf = () => override || (current && current.kind) || "scan";

// ---------------------------------------------------------------- the box
async function refreshHint() {
  const url = normalizeUrl(E.url.value);
  if (!url) { current = null; E.hint.textContent = E.url.value.trim() ? "That doesn't look like a web address yet." : "Paste a site's login page to save your login, or a page with a paywall to map it. Then press Enter."; show(E.switchRow, false); return; }
  let st = null;
  try { st = await window.scanner.siteStatus(url); } catch (e) { st = null; }
  if (!st || !st.success) { current = null; return; }
  if (current && current.url !== url) override = null;
  current = st;
  const k = kindOf();
  const live = st.sessions.filter((s) => s.loggedIn && !s.expired), expired = st.sessions.filter((s) => s.expired);
  if (k === "login") {
    E.hint.textContent = "Press Enter to open a login window for " + st.site + ". You log in there; the app saves your login.";
    E.switchKind.textContent = "Not a login page? Map it instead";
  } else {
    E.hint.textContent = "Press Enter to map this page " + (live.length ? "as a guest and with your saved login" + (live.length > 1 ? "s " : " ") + live.map((s) => "\"" + s.name + "\"").join(", ") : "as a guest (no saved login for " + st.site + " yet)") + "." + (expired.length ? " Your saved login \"" + expired[0].name + "\" has expired: log in again to include it." : "");
    E.switchKind.textContent = "This is a login page";
  }
  show(E.switchRow, true);
}
let hintTimer = null;
E.url.addEventListener("input", () => { clearTimeout(hintTimer); hintTimer = setTimeout(refreshHint, 150); });
E.switchKind.addEventListener("click", () => { override = kindOf() === "login" ? "scan" : "login"; refreshHint(); E.url.focus(); });

async function act() {
  const url = normalizeUrl(E.url.value);
  if (!url) { say("Paste a web address first, for example https://example.com/login.", "warn"); return; }
  if (!current || current.url !== url) await refreshHint();
  if (kindOf() === "login") return startLogin(url, null);
  return startScan(url);
}

// ------------------------------------------------------------- questions
function ask(text, yes, no, onYes, onNo, list) {
  E.askText.textContent = text;
  E.askList.textContent = "";
  for (const x of list || []) E.askList.appendChild(el("li", null, x));
  show(E.askList, !!(list && list.length));
  E.askYes.textContent = yes; E.askNo.textContent = no;
  askHandlers = { yes: onYes, no: onNo };
  setState("ASK");
  E.askYes.focus();
}
E.askYes.addEventListener("click", () => { const h = askHandlers; askHandlers = null; if (h && h.yes) h.yes(); });
E.askNo.addEventListener("click", () => { const h = askHandlers; askHandlers = null; if (h && h.no) h.no(); });

// ----------------------------------------------------------------- login
async function startLogin(url, sessionId) {
  say("");
  E.loginSite.textContent = (current && current.site) || "the site";
  setState("LOGIN_WAIT");
  E.loginDone.focus();
  let r;
  try { r = await window.scanner.startLogin(url, sessionId); } catch (e) { r = { success: false, error: e.message }; }
  setState("IDLE");
  if (r && r.success) {
    const ok = r.check && r.check.verdict === "logged-in";
    say(ok ? "Saved: you're logged in on " + r.site + "." : "Saved without confirmation: we couldn't tell whether you're logged in on " + r.site + ".", ok ? "ok" : "warn");
    E.url.value = ""; current = null; override = null;
    E.hint.textContent = "Now paste a page with a paywall on " + r.site + " and press Enter.";
    show(E.switchRow, false);
  } else say(r && r.cancelled ? "The login window was closed before the login was saved. Paste the login page again to retry." : (r && r.error) || "The login was not saved.", "warn");
  refreshLogins();
  E.url.focus();
}
function confirmLogin() { if (state === "LOGIN_WAIT") { say("Checking that you're logged in..."); window.scanner.confirmLogin(false); } }
E.loginDone.addEventListener("click", confirmLogin);
window.scanner.onLoginOpen((d) => { E.loginSite.textContent = (d && d.site) || "the site"; });
window.scanner.onLoginCheck((c) => {
  if (state !== "LOGIN_WAIT") return;
  say("");
  ask("We couldn't confirm you're logged in (" + ((c && c.reason) || "no account control was found") + "). Save anyway?", "Save anyway", "Keep trying",
    () => { setState("LOGIN_WAIT"); say("Saving..."); window.scanner.confirmLogin(true); },
    () => { setState("LOGIN_WAIT"); say("Finish logging in in the other window, then press Enter here."); E.loginDone.focus(); });
});

// ------------------------------------------------------------------ scan
async function startScan(url) {
  say("");
  const st = current && current.url === url ? current : await window.scanner.siteStatus(url);
  if (!st || !st.success) { say("That doesn't look like a web address.", "warn"); return; }
  if (!st.authorized) {
    ask("Before mapping " + st.site + ": are you allowed to test this site?" + (st.authExpired ? " (Your earlier confirmation is more than 90 days old.)" : ""), "Yes, I'm allowed to test " + st.site, "Cancel",
      async () => { await window.scanner.authorizeSite(url); current = null; runScan(url, st.site); },
      () => { setState("IDLE"); say("Nothing was scanned."); E.url.focus(); },
      ["The app loads the page as a guest and with your saved logins for " + st.site + ", reads the site's own code files, and runs a few extra checks (each one is listed in the report).", "It never bypasses a wall, never solves a bot check, never submits forms and never buys anything.", "This confirmation covers " + st.site + " for 90 days."]);
    return;
  }
  runScan(url, st.site);
}
let scanUrl = null;
async function runScan(url, site) {
  scanUrl = url;
  renderStages({});
  E.progressTitle.textContent = "Mapping " + site;
  E.progressNote.textContent = "";
  setState("SCANNING");
  let r;
  try { r = await window.scanner.scan(url); } catch (e) { r = { success: false, error: e.message }; }
  if (r && r.success === false) { setState("IDLE"); say(r.needsAuthorization ? "This site isn't authorized yet. Press Enter to confirm, then try again." : r.error || "The scan could not start.", "warn"); E.url.focus(); }
}
const stageState = {};
function renderStages(next) {
  Object.assign(stageState, next);
  if (!Object.keys(next).length) for (const k of Object.keys(stageState)) delete stageState[k];
  E.stages.textContent = "";
  for (const [id, name] of STAGES) {
    const s = stageState[id] || { status: "waiting" };
    const li = el("li", "stage s-" + s.status);
    li.appendChild(el("span", "mark", s.status === "done" ? "✓" : s.status === "working" ? "…" : s.status === "skipped" ? "–" : "·"));
    li.appendChild(el("span", "name", name));
    li.appendChild(el("span", "state", s.status === "skipped" ? "skipped: " + (s.reason || "not needed") : s.status === "done" ? (s.reason ? "done (" + s.reason + ")" : "done") : s.status === "working" ? "working" : ""));
    E.stages.appendChild(li);
  }
}
window.scanner.onScanStart((d) => { if (d && d.record) { setState("RECORDING"); E.progressTitle.textContent = "Walk through the upgrade page in the window"; E.progressNote.textContent = "Click through it yourself. Nothing is bought: payments are blocked. Then press Stop."; } });
window.scanner.onScanProgress((d) => {
  if (!d) return;
  if (d.kind === "stage") { renderStages({ [d.stage]: { status: d.status, reason: d.reason } }); return; }
  if (d.kind === "warn" && d.text && !/^\[/.test(d.text)) E.progressNote.textContent = d.text;
});
window.scanner.onScanDone((d) => {
  if (!d || !d.ok) { setState("IDLE"); say((d && d.error) || "The scan didn't finish.", "error"); E.url.focus(); return; }
  lastScan = { scanId: d.scanId, site: d.site, next: d.next, url: scanUrl };
  renderAnswer(d);
  setState("ANSWER");
  refreshLogins(); refreshHistory();
  (E.nextAction.classList.contains("hidden") ? E.openReport : E.nextAction).focus();
});
E.cancel.addEventListener("click", async () => { say("Stopping after the current step..."); await window.scanner.cancelScan(); });
E.recordStop.addEventListener("click", () => window.scanner.recordAction("stop"));

// ---------------------------------------------------------------- answer
function renderAnswer(d) {
  E.answerTitle.textContent = "How the paywall on " + d.site + " works";
  E.card.textContent = "";
  for (const q of d.answer || []) {
    E.card.appendChild(el("dt", null, q.question));
    const dd = el("dd");
    dd.appendChild(el("span", "chip c-" + String(q.status).toLowerCase(), LABEL_PLAIN[q.status] || q.status));
    dd.appendChild(document.createTextNode(" " + String(q.answer).replace(/^Not determined:\s*/, "")));
    if (q.how) { const w = el("details", "why"); w.appendChild(el("summary", null, "How we know")); w.appendChild(el("p", null, q.how)); dd.appendChild(w); }
    E.card.appendChild(dd);
  }
  const notes = [];
  if (d.cancelled) notes.push("The scan was cancelled: this covers only what finished.");
  for (const x of d.expired || []) notes.push("Your saved login \"" + x.name + "\" has expired, so it wasn't used.");
  if (d.stopped && d.stopped.reason === "bot-challenge") notes.push("The site's bot protection showed a challenge, so we stopped. We never solve or get around these.");
  E.banner.textContent = notes.join(" ");
  show(E.banner, notes.length > 0);
  // The paywall flow and the coverage numbers (plain lines).
  E.flowLines.textContent = "";
  for (const l of d.flow || []) E.flowLines.appendChild(el("li", /^\s/.test(l) ? "sub" : null, l.trim()));
  show(E.flowBox, (d.flow || []).length > 0);
  E.covLines.textContent = "";
  for (const l of d.coverage || []) E.covLines.appendChild(el("li", null, l));
  show(E.coverageBox, (d.coverage || []).length > 0);
  const n = d.next || {};
  E.nextText.textContent = n.plain ? "Next: " + n.plain : "";
  // The walk-through is always offered (the next step may already be it).
  show(E.walkThrough, !!scanUrl && n.kind !== "record-upgrade" && !d.record);
  const action = { "login-again": "Log in again", "add-session": "Add a login for " + d.site, "add-paid-session": "Add a paid login for " + d.site, "record-upgrade": "Walk through the upgrade page", "rescan": "Scan again", "rescan-later": null, "retry-later": null, "other-page": null }[n.kind];
  E.nextAction.textContent = action || "";
  show(E.nextAction, !!action);
}
E.nextAction.addEventListener("click", async () => {
  const n = (lastScan && lastScan.next) || {};
  if (n.kind === "login-again") {
    const list = (await window.scanner.listSessions()).sessions || [];
    const s = list.find((x) => x.expired && x.site === lastScan.site) || list.find((x) => x.site === lastScan.site);
    if (s && s.loginUrl) return startLogin(s.loginUrl, s.id);
    setState("IDLE"); E.url.value = ""; E.hint.textContent = "Paste the login page of " + lastScan.site + " and press Enter."; E.url.focus(); return;
  }
  if (n.kind === "add-session" || n.kind === "add-paid-session") { setState("IDLE"); E.url.value = ""; override = "login"; E.hint.textContent = "Paste the login page of " + lastScan.site + " and press Enter."; E.url.focus(); return; }
  if (n.kind === "record-upgrade") { const u = (lastScan && lastScan.url) || normalizeUrl(E.url.value); if (u) { renderStages({}); window.scanner.runRecord(u); } return; }
  if (n.kind === "rescan") { const u = normalizeUrl(E.url.value); if (u) runScan(u, lastScan.site); }
});
E.downloadResults.addEventListener("click", async () => {
  if (!lastScan) return;
  const r = await window.scanner.downloadResults(lastScan.scanId);
  if (r && r.success) say("Saved to your Downloads folder: " + r.name, "ok"); else say((r && r.error) || "The results could not be saved.", "warn");
});
E.walkThrough.addEventListener("click", () => { const u = (lastScan && lastScan.url) || normalizeUrl(E.url.value); if (u) { renderStages({}); window.scanner.runRecord(u); } });
E.openReport.addEventListener("click", async () => { if (!lastScan) return; const r = await window.scanner.openReport(lastScan.scanId); if (!r || !r.success) say((r && r.error) || "The report could not be opened.", "warn"); });

// ------------------------------------------------- saved logins, history
async function refreshLogins() {
  let r; try { r = await window.scanner.listSessions(); } catch (e) { r = { sessions: [] }; }
  const list = (r && r.sessions) || [];
  E.loginList.textContent = "";
  show(E.loginsEmpty, !list.length);
  E.notice.textContent = (r && r.notice) || ""; show(E.notice, !!(r && r.notice));
  for (const s of list) {
    const li = el("li", "item");
    const name = el("strong", null, s.name);
    li.appendChild(name);
    li.appendChild(el("span", "meta", (s.site ? s.site + " · " : "") + (s.expired ? "expired" : s.savedAt ? "saved " + new Date(s.savedAt).toLocaleDateString() : "not saved yet") + (s.check === "saved-unconfirmed" ? " · login not confirmed" : "")));
    if (s.expired && s.loginUrl) { const b = el("button", "ghost", "Log in again"); b.addEventListener("click", () => startLogin(s.loginUrl, s.id)); li.appendChild(b); }
    const rn = el("button", "ghost", "Rename");
    rn.addEventListener("click", () => {
      const input = el("input"); input.value = s.name; input.setAttribute("aria-label", "New name");
      li.replaceChild(input, name); input.focus(); input.select();
      input.addEventListener("keydown", async (e) => { if (e.key === "Enter") { e.stopPropagation(); e.preventDefault(); const v = input.value.trim(); if (v) await window.scanner.renameSession(s.id, v); refreshLogins(); } if (e.key === "Escape") refreshLogins(); });
    });
    li.appendChild(rn);
    const del = el("button", "ghost", "Remove");
    del.addEventListener("click", async () => { await window.scanner.deleteSession(s.id); say("Login removed."); refreshLogins(); });
    li.appendChild(del);
    E.loginList.appendChild(li);
  }
}
async function refreshHistory() {
  let r; try { r = await window.scanner.listHistory(); } catch (e) { r = { history: [] }; }
  const items = ((r && r.history) || []).filter((h) => !h.error).slice(0, 10);
  E.history.textContent = "";
  if (!items.length) { E.history.appendChild(el("li", "muted", "No reports yet.")); return; }
  for (const h of items) {
    const li = el("li", "item");
    li.appendChild(el("span", null, (h.target || "") + "  ·  " + (h.startedAt ? new Date(h.startedAt).toLocaleString() : "")));
    const b = el("button", "ghost", "Open report");
    b.addEventListener("click", async () => { const x = await window.scanner.openReport(h.id); if (!x || !x.success) say((x && x.error) || "The report could not be opened.", "warn"); });
    li.appendChild(b);
    const dl = el("button", "ghost", "Download results");
    dl.addEventListener("click", async () => { const x = await window.scanner.downloadResults(h.id); if (x && x.success) say("Saved to your Downloads folder: " + x.name, "ok"); else say((x && x.error) || "The results could not be saved.", "warn"); });
    li.appendChild(dl);
    E.history.appendChild(li);
  }
}

// --------------------------------------------------------------- Enter
document.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  if (state === "LOGIN_WAIT") { e.preventDefault(); confirmLogin(); return; }
  if (state === "ASK") { e.preventDefault(); E.askYes.click(); return; }
  if ((state === "IDLE" || state === "ANSWER") && document.activeElement === E.url) { e.preventDefault(); act(); }
});

(async function init() {
  setState("IDLE");
  renderStages({});
  await refreshLogins();
  refreshHistory();
  E.url.focus();
})();
