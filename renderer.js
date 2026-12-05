"use strict";

const $ = (id) => document.getElementById(id);
const els = {
  sessionList: $("sessionList"), sessionNotice: $("sessionNotice"), newSession: $("newSession"),
  sessName: $("sessName"), sessLabel: $("sessLabel"), loginUrl: $("loginUrl"), btnLogin: $("btnLogin"),
  loginWait: $("loginWait"), btnConfirm: $("btnConfirm"), targetUrl: $("targetUrl"), authorized: $("authorized"),
  authText: $("authText"), btnStart: $("btnStart"), btnCancel: $("btnCancel"), btnDownload: $("btnDownload"), btnOpenFolder: $("btnOpenFolder"),
  profile: $("profile"), loads: $("loads"), extraHosts: $("extraHosts"), progressTree: $("progressTree"), results: $("results"),
  log: $("log"), history: $("history"), exportFormat: $("exportFormat"), btnAtlas: $("btnAtlas"), btnGraph: $("btnGraph"), graphView: $("graphView"),
  btnRecord: $("btnRecord"), btnMark: $("btnMark"), btnSnapshot: $("btnSnapshot"), btnStopRecord: $("btnStopRecord"), markLabel: $("markLabel"), chargeGuard: $("chargeGuard"), recordMulti: $("recordMulti"),
  optLazyChunks: $("optLazyChunks"), optMetadata: $("optMetadata"), optCrawl: $("optCrawl"), optNoJs: $("optNoJs"), optCrawlerUa: $("optCrawlerUa"), optAlternates: $("optAlternates"), optMapsSession: $("optMapsSession"), authBasis: $("authBasis"), authProgram: $("authProgram"), authExpires: $("authExpires"), leakAuthorized: $("leakAuthorized"), leakAuthText: $("leakAuthText"),
};
let appState = "IDLE"; // IDLE | LOGIN_WAIT | SCANNING
let settings = { profile: "standard", loads: null, includeGuest: true, selectedSessions: [], scope: { extraFirstPartyHosts: [] }, leakChannels: { noJs: false, crawlerUa: false, alternates: false } };
let lastScanId = null;
let recording = false;
const tree = new Map(); // pass -> Map(load -> { phase, status })

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

function log(text, kind) {
  const line = el("span", "l");
  line.appendChild(el("span", "t", new Date().toLocaleTimeString() + "  "));
  line.appendChild(el("span", kind || "info", text));
  els.log.appendChild(line); els.log.scrollTop = els.log.scrollHeight;
}

function normalizeUrl(raw) {
  let v = (raw || "").trim();
  if (!v) return null;
  if (!/^https?:\/\//i.test(v)) v = "https://" + v;
  try { return new URL(v).href; } catch (e) { return null; }
}

async function persistSettings() {
  settings.profile = els.profile.value;
  settings.loads = els.loads.value ? parseInt(els.loads.value, 10) : null;
  settings.scope = { extraFirstPartyHosts: els.extraHosts.value.split(/[\s,]+/).filter(Boolean) };
  settings.optIns = { lazyChunks: els.optLazyChunks.checked, metadataFiles: els.optMetadata.checked, crawl: els.optCrawl.checked, sourceMapsWithSession: els.optMapsSession.checked };
  settings.leakChannels = { noJs: els.optNoJs.checked, crawlerUa: els.optCrawlerUa.checked, alternates: els.optAlternates.checked };
  try { const r = await window.scanner.saveSettings(settings); if (r && r.settings) settings = r.settings; } catch (e) {}
}

function stateRow(value, title, meta, tags, checked, removable) {
  const row = el("label", "session-item");
  const c = document.createElement("input"); c.type = "checkbox"; c.checked = checked;
  c.addEventListener("change", () => {
    if (value === "__guest__") settings.includeGuest = c.checked;
    else if (c.checked) { if (!settings.selectedSessions.includes(value)) settings.selectedSessions.push(value); }
    else settings.selectedSessions = settings.selectedSessions.filter((x) => x !== value);
    persistSettings();
  });
  row.appendChild(c);
  row.appendChild(el("strong", null, title));
  row.appendChild(el("span", "meta", meta));
  for (const t of tags) row.appendChild(el("span", "tag " + (t.cls || ""), t.text));
  if (removable) {
    const del = el("button", "ghost", "Delete");
    del.addEventListener("click", async (ev) => {
      ev.preventDefault();
      const res = await window.scanner.deleteSession(value);
      if (res && res.success) { log("Session deleted.", "info"); settings.selectedSessions = settings.selectedSessions.filter((x) => x !== value); persistSettings(); refreshSessions(); }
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
  settings.selectedSessions = settings.selectedSessions.filter((id) => list.some((s) => s.id === id));
  els.sessionList.textContent = "";
  els.sessionList.appendChild(stateRow("__guest__", "Guest", "no session (comparison view)", [], settings.includeGuest !== false, false));
  for (const s of list) {
    const meta = (s.cookieCount || 0) + " cookie(s)" + (s.savedAt ? " · saved " + new Date(s.savedAt).toLocaleString() : " · not logged in yet") + (s.loginHost ? " · " + s.loginHost : "");
    const tags = [{ text: s.label }, s.encrypted ? { text: "encrypted", cls: "enc" } : { text: s.storage === "memory" ? "memory only" : s.storage, cls: "mem" }];
    els.sessionList.appendChild(stateRow(s.id, s.name, meta, tags, settings.selectedSessions.includes(s.id), true));
  }
  els.sessionNotice.textContent = (res && res.notice) || "";
  els.sessionNotice.classList.toggle("hidden", !(res && res.notice));
}

async function refreshHistory() {
  let res; try { res = await window.scanner.listHistory(); } catch (e) { res = { history: [] }; }
  els.history.textContent = "";
  const items = (res && res.history) || [];
  if (!items.length) { els.history.appendChild(el("span", "muted", "No scans yet.")); return; }
  for (const h of items.slice(0, 15)) {
    const row = el("div", "h");
    const sev = h.severities || {};
    row.appendChild(el("span", "t", (h.startedAt ? new Date(h.startedAt).toLocaleString() : h.id) + "  " + (h.target || "") + "  [" + (h.profile || "?") + "]" + (h.cancelled ? " (cancelled)" : "")));
    row.appendChild(el("span", null, ["critical", "high", "medium"].map((k) => (sev[k] ? sev[k] + " " + k : "")).filter(Boolean).join(", ") || "no high findings"));
    if (h.grade) row.appendChild(el("span", "muted", " grade " + h.grade + ", risk " + h.risk));
    if (h.diff) row.appendChild(el("span", "muted", " | vs baseline: +" + h.diff.newFindings + " / -" + h.diff.resolved + " findings" + (h.diff.pci1161 ? ", " + h.diff.pci1161 + " payment-page change(s) (PCI 11.6.1)" : "")));
    const b = el("button", "ghost", "Open");
    b.addEventListener("click", () => window.scanner.openScanFolder(h.id));
    row.appendChild(b);
    const at = el("button", "ghost", "Atlas");
    at.addEventListener("click", async () => { const r = await window.scanner.openAtlas(h.id); if (!r || !r.success) log("Backend Atlas: " + ((r && r.error) || "could not open"), "warn"); });
    row.appendChild(at);
    const pin = el("button", "ghost", h.pinned ? "Unpin baseline" : "Pin as baseline");
    pin.addEventListener("click", async () => { await (h.pinned ? window.scanner.unpinBaseline(h.id) : window.scanner.pinBaseline(h.id)); refreshHistory(); });
    row.appendChild(pin);
    els.history.appendChild(row);
  }
}

function renderTree() {
  els.progressTree.textContent = "";
  for (const [pass, loads] of tree) {
    els.progressTree.appendChild(el("div", "pass", pass));
    for (const [n, st] of loads) {
      const row = el("div", "load");
      row.appendChild(el("span", null, "load " + n + ": "));
      row.appendChild(el("span", st.status === "done" ? "done" : "running", st.status === "done" ? "done" : st.phase + "…"));
      els.progressTree.appendChild(row);
    }
  }
}

function updateStart() {
  const url = normalizeUrl(els.targetUrl.value);
  let host = null; try { host = url ? new URL(url).hostname : null; } catch (e) {}
  els.authText.textContent = host ? "I am authorized to test " + host + "." : "I am authorized to test this site.";
  els.leakAuthText.textContent = host ? "I am authorized to run leak-channel checks on " + host + "." : "I am authorized to run leak-channel checks on this site.";
  els.btnStart.disabled = appState === "SCANNING" || !url || !els.authorized.checked;
  els.btnRecord.disabled = appState === "SCANNING" || !url || !els.authorized.checked;
  const rec = appState === "SCANNING" && recording;
  for (const b of [els.btnMark, els.btnSnapshot, els.btnStopRecord, els.markLabel]) b.classList.toggle("hidden", !rec);
  els.btnCancel.classList.toggle("hidden", appState !== "SCANNING");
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
    if (res.uncapturedOrigins && res.uncapturedOrigins.length) log("Storage not exported for: " + res.uncapturedOrigins.join(", ") + " (the live session partition still has it).", "muted");
    if (!settings.selectedSessions.includes(res.sessionId)) settings.selectedSessions.push(res.sessionId);
    persistSettings(); els.newSession.open = false;
  } else log("Login not saved: " + ((res && res.error) || "unknown error"), "warn");
  refreshSessions();
});

function confirmLogin() { if (appState !== "LOGIN_WAIT") return; log("Saving session...", "info"); window.scanner.confirmLogin(); }
els.btnConfirm.addEventListener("click", confirmLogin);
els.targetUrl.addEventListener("input", updateStart);
els.authorized.addEventListener("change", updateStart);
for (const x of [els.profile, els.loads, els.extraHosts, els.optLazyChunks, els.optMetadata, els.optCrawl, els.optNoJs, els.optCrawlerUa, els.optAlternates, els.optMapsSession]) x.addEventListener("change", persistSettings);
// The authorization ticks belong to ONE host: changing the target host clears them.
let authHost = null;
els.authorized.addEventListener("change", () => { authHost = els.authorized.checked ? hostOf(els.targetUrl.value) : null; });
els.leakAuthorized.addEventListener("change", () => { if (els.leakAuthorized.checked) authHost = authHost || hostOf(els.targetUrl.value); });
els.targetUrl.addEventListener("input", () => {
  const h = hostOf(els.targetUrl.value);
  if (authHost && h !== authHost) { els.authorized.checked = false; els.leakAuthorized.checked = false; authHost = null; updateStart(); }
});
// Authorization record v2 (basis, program URL, expiry) sent with every scan.
function authRecord() { return { basis: els.authBasis ? els.authBasis.value : "other", programUrl: els.authProgram && els.authProgram.value ? els.authProgram.value.trim().slice(0, 300) : null, expires: els.authExpires && els.authExpires.value ? els.authExpires.value : null }; }
function hostOf(v) { const u = normalizeUrl(v); try { return u ? new URL(u).hostname.toLowerCase() : null; } catch (e) { return null; } }

els.btnStart.addEventListener("click", async () => {
  if (appState === "SCANNING") return;
  const url = normalizeUrl(els.targetUrl.value);
  if (!url) { log("Enter a valid target (paywall) URL first.", "error"); return; }
  if (!els.authorized.checked) { log("Confirm that you are authorized to test this site.", "error"); return; }
  await persistSettings();
  els.results.classList.add("hidden"); els.results.textContent = "";
  for (const b of [els.btnDownload, els.btnOpenFolder, els.exportFormat, els.btnAtlas, els.btnGraph, els.graphView]) b.classList.add("hidden");
  els.log.textContent = ""; tree.clear(); renderTree(); els.progressTree.classList.remove("hidden"); { const lv = document.getElementById("liveDecode"); if (lv) lv.remove(); }
  setState("SCANNING");
  log("Starting scan of " + url, "info");
  let res;
  const leakOn = settings.leakChannels && (settings.leakChannels.noJs || settings.leakChannels.crawlerUa || settings.leakChannels.alternates);
  if (leakOn && !els.leakAuthorized.checked) log("Leak-channel checks are selected but not authorized for this site - they will be skipped.", "warn");
  try { res = await window.scanner.runScan({ url, sessionIds: settings.selectedSessions, authorized: true, authorization: authRecord(), leakAuthorized: !!els.leakAuthorized.checked, settings }); } catch (e) { res = { success: false, error: e.message }; }
  if (res && res.success === false) { log("Could not start scan: " + res.error, "error"); setState("IDLE"); }
});
els.btnRecord.addEventListener("click", async () => {
  if (appState === "SCANNING") return;
  const url = normalizeUrl(els.targetUrl.value);
  if (!url || !els.authorized.checked) { log("Enter the start URL and confirm authorization first.", "error"); return; }
  await persistSettings();
  recording = true; setState("SCANNING");
  els.log.textContent = ""; tree.clear(); renderTree(); els.progressTree.classList.remove("hidden"); { const lv = document.getElementById("liveDecode"); if (lv) lv.remove(); }
  log("Recording " + url + (els.chargeGuard.checked ? " (charge guard ON)" : " (charge guard OFF - real payments can be confirmed!)"), els.chargeGuard.checked ? "info" : "warn");
  let res;
  const multi = !!(els.recordMulti && els.recordMulti.checked);
  if (multi) log("Multi-session Record Flow: you will record the same flow " + (Math.min(3, settings.selectedSessions.length) || 0) + " time(s) with the selected sessions, then once as a guest. Keep the same pages and order each time.", "info");
  try { res = await window.scanner.runRecord({ url, sessionIds: settings.selectedSessions.slice(0, multi ? 3 : 1), authorized: true, authorization: authRecord(), chargeGuard: els.chargeGuard.checked, multi, includeGuest: multi, settings }); } catch (e) { res = { success: false, error: e.message }; }
  if (res && res.success === false) { log("Could not start recording: " + res.error, "error"); recording = false; setState("IDLE"); }
});
els.btnMark.addEventListener("click", () => { window.scanner.recordAction("mark", els.markLabel.value.trim()); log("Step marked" + (els.markLabel.value.trim() ? ": " + els.markLabel.value.trim() : "") + ".", "muted"); els.markLabel.value = ""; });
els.btnSnapshot.addEventListener("click", () => { window.scanner.recordAction("snapshot"); log("Snapshot requested.", "muted"); });
els.btnStopRecord.addEventListener("click", () => { window.scanner.recordAction("stop"); log("Stopping the recording and analyzing...", "info"); });
els.btnCancel.addEventListener("click", async () => { log("Cancelling - finishing the current step and reporting partial results...", "warn"); await window.scanner.cancelScan(); });
els.btnDownload.addEventListener("click", async () => {
  let res;
  try { res = await window.scanner.saveReport(els.exportFormat.value); } catch (e) { res = { success: false, error: e.message }; }
  if (res && res.success) log("Report saved: " + res.filePath, "ok");
  else if (res && res.error === "cancelled") log("Save cancelled.", "muted");
  else log("Save failed: " + ((res && res.error) || "unknown"), "error");
});
els.btnOpenFolder.addEventListener("click", () => { if (lastScanId) window.scanner.openScanFolder(lastScanId); });
els.btnAtlas.addEventListener("click", async () => { if (!lastScanId) return; const r = await window.scanner.openAtlas(lastScanId); if (!r || !r.success) log("Backend Atlas: " + ((r && r.error) || "could not open"), "warn"); });

// In-app knowledge graph (v3 M10): pages of the scan's graph served by the
// main process with a precomputed layout; SVG built with DOM calls only
// (the window's CSP allows no inline script or style). Click a node for its
// claims and evidence; "Neighbourhood" drills in.
const SVG = "http://www.w3.org/2000/svg";
const svgEl = (tag, attrs) => { const e = document.createElementNS(SVG, tag); for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v)); return e; };
const graphState = { type: "", q: "", page: 0, focus: null };
async function loadGraph() {
  if (!lastScanId) return;
  const view = els.graphView;
  view.classList.remove("hidden");
  let r = null;
  try { r = await window.scanner.graphPage(lastScanId, { type: graphState.type || undefined, q: graphState.q, page: graphState.page, focus: graphState.focus || undefined }); } catch (e) { r = { success: false, error: e.message }; }
  view.textContent = "";
  if (!r || !r.success) { view.appendChild(el("div", "muted", "Knowledge graph unavailable: " + ((r && r.error) || "?"))); return; }
  // Controls: type filter, search, pager, back from a drill-in.
  const bar = el("div", "graph-bar");
  const sel = el("select"); sel.setAttribute("aria-label", "Node type");
  sel.appendChild(Object.assign(el("option", null, "all types"), { value: "" }));
  for (const [t, n] of Object.entries(r.types).sort((a, b) => b[1] - a[1])) { const o = el("option", null, t + " (" + n + ")"); o.value = t; if (t === graphState.type) o.selected = true; sel.appendChild(o); }
  sel.addEventListener("change", () => { graphState.type = sel.value; graphState.page = 0; graphState.focus = null; loadGraph(); });
  const q = el("input"); q.type = "search"; q.placeholder = "search keys"; q.value = graphState.q; q.setAttribute("aria-label", "Search node keys");
  q.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.stopPropagation(); graphState.q = q.value; graphState.page = 0; graphState.focus = null; loadGraph(); } });
  bar.appendChild(sel); bar.appendChild(q);
  if (r.focus) { const back = el("button", "ghost", "Back to pages"); back.addEventListener("click", () => { graphState.focus = null; loadGraph(); }); bar.appendChild(back); bar.appendChild(el("span", "muted", " neighbourhood of one node")); }
  else {
    const prev = el("button", "ghost", "Prev"); prev.disabled = r.page <= 0; prev.addEventListener("click", () => { graphState.page--; loadGraph(); });
    const next = el("button", "ghost", "Next"); next.disabled = r.page >= r.pages - 1; next.addEventListener("click", () => { graphState.page++; loadGraph(); });
    bar.appendChild(prev); bar.appendChild(el("span", "muted", " page " + (r.page + 1) + " / " + r.pages + " (" + r.total + " nodes) ")); bar.appendChild(next);
  }
  view.appendChild(bar);
  const svg = svgEl("svg", { viewBox: "0 0 " + r.width + " " + r.height, class: "graph-svg", role: "img", "aria-label": "Knowledge graph page" });
  const pos = new Map(r.nodes.map((n) => [n.id, n]));
  for (const e of r.edges) { const a = pos.get(e.from), b = pos.get(e.to); if (!a || !b) continue; const line = svgEl("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "g-edge g-" + String(e.label).toLowerCase() }); const t = svgEl("title"); t.textContent = e.type; line.appendChild(t); svg.appendChild(line); }
  const details = el("div", "graph-details muted", "Click a node for its claims and evidence.");
  for (const n of r.nodes) {
    const g = svgEl("g", { class: "g-node g-" + String(n.label).toLowerCase() + (n.neighbor ? " g-ctx" : ""), tabindex: "0" });
    g.appendChild(svgEl("circle", { cx: n.x, cy: n.y, r: n.neighbor ? 4 : 7 }));
    if (!n.neighbor) { const tx = svgEl("text", { x: n.x + 9, y: n.y + 4 }); tx.textContent = (n.type === "Endpoint" ? "" : n.type + ": ") + n.key.slice(0, 40); g.appendChild(tx); }
    const tt = svgEl("title"); tt.textContent = n.type + " " + n.key + " (" + n.label + ")"; g.appendChild(tt);
    const open = () => showNode(n, details);
    g.addEventListener("click", open); g.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.stopPropagation(); open(); } });
    svg.appendChild(g);
  }
  view.appendChild(svg);
  view.appendChild(details);
}
function showNode(n, box) {
  box.textContent = ""; box.className = "graph-details";
  const h = el("div"); h.appendChild(el("span", "chip s-" + String(n.label).toLowerCase(), n.label === "UNKNOWN" ? "NOT DETERMINED" : n.label)); h.appendChild(document.createTextNode(" " + n.type + " " + n.key + (n.b != null ? "  (belief " + n.b + ")" : "")));
  box.appendChild(h);
  const dl = el("dl", "graph-attrs");
  for (const [k, v] of Object.entries(n.attrs || {})) { dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, v)); }
  if ((n.signals || []).length) { dl.appendChild(el("dt", null, "signals")); dl.appendChild(el("dd", null, n.signals.join(", "))); }
  box.appendChild(dl);
  const row = el("div", "row");
  const nb = el("button", "ghost", "Neighbourhood"); nb.addEventListener("click", () => { graphState.focus = n.id; loadGraph(); });
  row.appendChild(nb);
  if ((n.ev || []).length) {
    const eb = el("button", "ghost", "evidence (" + n.ev.length + ")"); const pane = el("pre", "evidence-pane hidden");
    eb.addEventListener("click", async () => {
      if (!pane.classList.contains("hidden")) { pane.classList.add("hidden"); return; }
      pane.textContent = "loading..."; pane.classList.remove("hidden");
      let r = null; try { r = await window.scanner.evidenceLines(lastScanId, n.ev); } catch (e) { r = { success: false, error: e.message }; }
      pane.textContent = r && r.success ? r.items.map((it) => "[" + it.ref.t + " " + (it.ref.pass || "") + " " + it.ref.id + "]\n" + (it.lines.length ? it.lines.join("\n") : "  (" + (it.error || "no journal record") + ")")).join("\n\n") : "evidence unavailable: " + ((r && r.error) || "?");
    });
    row.appendChild(eb); box.appendChild(row); box.appendChild(pane);
  } else box.appendChild(row);
}
els.btnGraph.addEventListener("click", () => { if (!els.graphView.classList.contains("hidden")) { els.graphView.classList.add("hidden"); return; } graphState.page = 0; graphState.focus = null; loadGraph(); });

// The decoded backend, right after a scan: Part 0 sentences, the gate
// summary, what to observe next, and first-party host suggestions (added to
// the scope only when the operator clicks).
const GATE_LABEL = { G0: "public", G1: "personalized", G2: "login required", G3: "plan / role gated", G4: "server redaction", G5: "client-side gate", G6: "inconsistent" };
function renderDecoded(d) {
  if (!d) return;
  const box = el("div", "decoded");
  box.appendChild(el("h3", null, "Decoded backend"));
  const ul = el("ul", "sentences");
  for (const s of d.sentences || []) {
    const li = el("li"); li.appendChild(el("span", "chip s-" + String(s.status).toLowerCase(), s.status === "UNKNOWN" ? "NOT DETERMINED" : s.status)); li.appendChild(document.createTextNode(" " + s.text.replace(/^NOT DETERMINED:\s*/, "")));
    if ((s.evidence || []).length) {
      // Evidence pane: the redacted journal records behind the statement.
      const b = el("button", "ghost evidence-btn", "evidence (" + s.evidence.length + ")");
      const pane = el("pre", "evidence-pane hidden");
      b.addEventListener("click", async () => {
        if (!pane.classList.contains("hidden")) { pane.classList.add("hidden"); return; }
        pane.textContent = "loading...";
        pane.classList.remove("hidden");
        let r = null; try { r = await window.scanner.evidenceLines(lastScanId, s.evidence); } catch (e) { r = { success: false, error: e.message }; }
        pane.textContent = r && r.success ? r.items.map((it) => "[" + it.ref.t + " " + (it.ref.pass || "") + " " + it.ref.id + "]\n" + (it.lines.length ? it.lines.join("\n") : "  (" + (it.error || "no journal record") + ")")).join("\n\n") : "evidence unavailable: " + ((r && r.error) || "?");
      });
      li.appendChild(document.createTextNode(" ")); li.appendChild(b); li.appendChild(pane);
    }
    ul.appendChild(li);
  }
  box.appendChild(ul);
  if (d.gates && Object.keys(d.gates).length) box.appendChild(el("div", "muted", "Access gates: " + Object.entries(d.gates).map(([k, v]) => v + " " + (GATE_LABEL[k] || k)).join(", ")));
  if ((d.plan || []).length) {
    box.appendChild(el("h4", null, "What to observe next (you do it; the tool never does)"));
    const pl = el("ul", "plan");
    for (const s of d.plan) pl.appendChild(el("li", null, "[" + s.priority + "] " + s.action + " " + s.why));
    box.appendChild(pl);
  }
  for (const h of d.suggestedHosts || []) {
    const row = el("div", "suggest");
    row.appendChild(el("span", null, h.host + " looks first-party (" + h.strength + ": " + h.signals.join(", ") + "). "));
    const current = ((settings.scope && settings.scope.extraFirstPartyHosts) || []);
    if (current.includes(h.host)) { row.appendChild(el("span", "muted", "In scope.")); }
    else {
      const b = el("button", "ghost", "Add to scope");
      b.addEventListener("click", async () => {
        const hosts = els.extraHosts.value.split(/[\s,]+/).filter(Boolean);
        if (!hosts.includes(h.host)) hosts.push(h.host);
        els.extraHosts.value = hosts.join(", ");
        await persistSettings();
        b.replaceWith(el("span", "muted", "Added: it is first-party from the next scan on."));
      });
      row.appendChild(b);
    }
    box.appendChild(row);
  }
  els.results.appendChild(box);
}

// "The backend is materializing": a live count of what the passes revealed.
function renderLive(x) {
  let box = document.getElementById("liveDecode");
  if (!box) { box = el("div", "live-decode"); box.id = "liveDecode"; els.progressTree.parentNode.insertBefore(box, els.progressTree); }
  box.textContent = "";
  box.appendChild(el("strong", null, "Backend materializing "));
  box.appendChild(el("span", null, (x.operations || 0) + " operations \u00b7 " + (x.hosts || 0) + " hosts \u00b7 " + (x.channels || 0) + " real-time channels \u00b7 states: " + ((x.states || []).join(", ") || "-")));
  const ul = el("ul", "live-sample");
  for (const s of (x.sample || []).slice(0, 8)) ul.appendChild(el("li", null, s));
  box.appendChild(ul);
}

window.scanner.onScanProgress((d) => {
  if (d && d.kind === "live") { renderLive(d.live || {}); return; }
  if (d && d.kind === "phase") {
    if (!tree.has(d.pass)) tree.set(d.pass, new Map());
    tree.get(d.pass).set(d.step, { phase: d.phase, status: d.status });
    renderTree();
    return;
  }
  log(d.text, d.kind);
});
window.scanner.onScanDone((d) => {
  recording = false;
  setState("IDLE");
  if (d && d.ok) {
    const s = d.summary || {};
    lastScanId = d.scanId || null;
    els.results.textContent = "";
    if (d.cancelled) els.results.appendChild(el("div", "banner", "Scan cancelled - the report covers only the completed passes/loads."));
    const sev = s.severities || {};
    for (const k of ["critical", "high", "medium", "low", "info"]) els.results.appendChild(el("span", "sev " + k, (sev[k] || 0) + " " + k));
    els.results.appendChild(el("div", "muted", "Coverage warnings (NOT DETERMINED): " + (s.coverageWarnings || 0) + " · requests: " + (s.requests || 0) + " · hosts: " + (s.hosts || 0) + " · secrets: " + (s.confirmedSecrets || 0) + " confirmed, " + (s.suspectedSecrets || 0) + " suspected · session applied: " + (s.sessionApplied ? "yes" : "no")));
    renderDecoded(d.decoded);
    els.results.classList.remove("hidden");
    for (const b of [els.btnDownload, els.btnOpenFolder, els.exportFormat, els.btnAtlas, els.btnGraph]) b.classList.remove("hidden");
    refreshHistory();
  } else log("Scan did not complete" + (d && d.error ? ": " + d.error : "."), "error");
});

document.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  if (appState === "LOGIN_WAIT") { e.preventDefault(); confirmLogin(); return; }
  if (document.activeElement === els.targetUrl && !els.btnStart.disabled) { e.preventDefault(); els.btnStart.click(); }
});

(async function init() {
  try { const p = await window.scanner.listProfiles(); for (const pr of (p && p.profiles) || []) { const o = document.createElement("option"); o.value = pr.id; o.textContent = pr.label + " (~" + pr.etaMinutes + " min, " + pr.loads + " load" + (pr.loads > 1 ? "s" : "") + ")"; els.profile.appendChild(o); } } catch (e) {}
  try { const r = await window.scanner.getSettings(); if (r && r.settings) settings = r.settings; } catch (e) {}
  els.profile.value = settings.profile || "standard";
  els.loads.value = settings.loads || "";
  els.extraHosts.value = ((settings.scope && settings.scope.extraFirstPartyHosts) || []).join(", ");
  const lc = settings.leakChannels || {};
  // Opt-ins start unchecked on every launch (they are never persisted).
  void lc;
  for (const c of [els.optLazyChunks, els.optMetadata, els.optCrawl, els.optNoJs, els.optCrawlerUa, els.optAlternates, els.optMapsSession]) c.checked = false;
  await refreshSessions();
  refreshHistory();
  updateStart();
  log("Ready. Step 1: pick the states (guest and/or sessions). Step 2: enter a URL, confirm authorization, Start.", "muted");
})();
