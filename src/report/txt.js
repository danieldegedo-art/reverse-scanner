"use strict";

// Report builder. Pure: a template over the bundle (rs.bundle/2: scan,
// passes, facts, graph) that returns the structured .txt report as a string.
// No conclusion is emitted unless the underlying evidence is present in the
// bundle (nothing is hardcoded or invented).
// Every URL is printed through redactUrl(); a capture step that failed or was
// capped is reported as NOT CAPTURED (reason), never as "none found".

const { redactUrl } = require("../redact/mask");

const SEV_LABEL = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };

function pad(s, n) { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); }
function line(ch) { return (ch || "=").repeat(78); }
function h1(t) { return line("=") + "\n" + t + "\n" + line("="); }
function h2(t) { return "\n" + t + "\n" + line("-"); }
function bullet(s) { return "  - " + s; }
function kv(k, v) { return "  " + pad(k + ":", 26) + (v == null ? "(unknown)" : v); }

const {
  regDomain, classifyThirdParty, parseUrl, hostPath, payStages, payClassify, makeFirstParty, apiEndpoints: deriveApiEndpoints, hostCounts, isFalseLike,
  PAYMENT_HOST, PAYMENT_STAGES, PAYFLOW_ID_RE, tokensOf,
} = require("../analyzers/derive");
const ru = (u) => redactUrl(u);
const { buildSummary } = require("../analyzers/summary");
const { loginVerdict: loginVerdictOf, primaryEvidence, guestEvidence } = require("../model/evidence");
const { renderPaywallSection } = require("./paywall-section");
const SS = require("./static-section");

// Coverage helpers ----------------------------------------------------------
function stepOf(bundle, pass, name) {
  const cov = (bundle.passes || []).map((p) => p.coverage).find((c) => c && c.pass === pass);
  return cov && cov.steps ? cov.steps[name] : null;
}
function stepText(st) {
  if (!st) return "not run";
  const extra = Object.keys(st).filter((k) => k !== "status").map((k) => k + "=" + st[k]).join(", ");
  return st.status + (extra ? " (" + extra + ")" : "");
}
function notCaptured(reason) { return "  NOT CAPTURED (" + reason + ") - absence of findings here is NOT evidence of absence."; }


// Report model: { title, header: [lines], sections: [{ n, title, lines }], footer: [lines] }.
// buildReportModel() builds it; renderTxt() turns it into the .txt report.
// Other renderers (Markdown/HTML) consume the same model, so formats agree.
function trustOf(bundle) { try { return require("../model/trust").trustTable(bundle.graph || null, require("../shared/vendor-data").loadJson("calibration/decoder-bench-v1.json")); } catch (e) { return null; } }

// bundle: rs.bundle/2 (scan, passes, facts, graph, findings); opts: { diff }
function buildReportModel(bundle, opts) {
  const o = opts || {};
  const facts = bundle.facts || {};
  const passEvs = (bundle.passes || []).map((p) => p.evidence);
  const trust = trustOf(bundle);
  const model = { title: "PAYWALL MAP", header: [], sections: [], footer: [] };
  let L = model.header;
  const push = (s) => L.push(s == null ? "" : s);
  push.count = () => L.length;
  // kind: "answer" (plain front part), "expert" (technical, collapsed in
  // HTML), "glossary".
  const section = (title, kind) => {
    const m = /^(\d+)\.\s+(.*)$/.exec(title);
    const sec = { n: m ? parseInt(m[1], 10) : model.sections.length + 1, title, lines: [], kind: kind || "expert" };
    model.sections.push(sec);
    L = sec.lines;
  };
  const footer = () => { L = model.footer; };
  const toolInfo = bundle.tool || {};
  const scan = bundle.scan || {};
  const auth = primaryEvidence(bundle);
  const guest = guestEvidence(bundle);
  const net = Array.isArray(auth.requests) ? auth.requests : [];
  const secrets = Array.isArray(facts.secrets) ? facts.secrets : [];
  const targetUrl = scan.target || auth.requestedUrl || "(unknown)";
  const targetHost = (parseUrl(targetUrl) || {}).hostname || "";
  const targetReg = regDomain(targetHost);
  const sessionApplied = !!scan.sessionApplied;
  const primaryLabel = auth.label || (sessionApplied ? "session" : "guest-primary");
  const passName = sessionApplied ? "SESSION" : "PRIMARY (no session - guest view)";
  const reachable = auth.reachable != null ? auth.reachable : auth.ok;
  const dom = auth.dom || {};
  const domOk = !!(auth.dom && auth.dom.ok);
  const domStep = stepOf(bundle, primaryLabel, "domscan");
  const domReason = "DOM scan " + (domStep ? domStep.status : (auth.dom && auth.dom.errors && auth.dom.errors[0]) || "not run");
  const dbgStep = stepOf(bundle, primaryLabel, "debugger");
  const netOk = !dbgStep || dbgStep.status === "ok";

  const firstParty = (host) => {
    const h = String(host || "").replace(/:\d+$/, "");
    return !!h && (h === targetHost || regDomain(h) === targetReg);
  };

  // ---------------------------------------------------------------- Header
  push(h1("REVERSE SCANNER - TECHNICAL SCAN DETAILS"));
  push(kv("Tool", (toolInfo.name || "reverse-scanner") + " v" + (toolInfo.version || "1.0.0")));
  const es = (bundle.tool && bundle.tool.engineSupport) || null;
  if (es && /end-of-life/.test(es.status || "")) push("  WARNING: the browser engine (Electron " + (es.major || "?") + ") is " + es.status + ": it no longer receives Chromium security fixes. Scan only targets you trust, and move to a supported engine (see docs/V3_PLAN.md decision D1).");
  push(kv("Generated", scan.finishedAt || scan.startedAt || new Date().toISOString()));
  push(kv("Target URL", ru(targetUrl)));
  const rs = auth.sessionRestore;
  const si0 = scan.sessionInfo || {};
  const sessName = si0.name ? "session \"" + si0.name + "\"" + (si0.label ? " [" + si0.label + "]" : "") + ", " : "";
  let sessLine;
  if (sessionApplied && rs && rs.mode === "partition") sessLine = "YES (" + sessName + "live session partition, " + rs.total + " cookie(s) present)";
  else if (sessionApplied) sessLine = "YES (" + sessName + (rs ? rs.applied + " of " + rs.total + " saved cookies applied" : "saved Session State applied") + ")";
  else if (scan.sessionPresent) sessLine = "NO - a Session State is saved but " + (rs ? "0 of " + rs.total + " cookies" : "no cookies") + " could be applied";
  else sessLine = "NO (no saved Session State)";
  push(kv("Authenticated session", sessLine));
  if (scan.authorization) {
    const A = scan.authorization;
    push(kv("Authorization", "operator confirmed authorization to test " + A.host + " (" + A.at + ")" + (A.basis ? "; basis: " + A.basis : "") + (A.programUrl ? "; program: " + A.programUrl : "") + (A.expires ? "; valid until " + A.expires : "")));
    push("  AUTHORIZED, OBSERVE-ONLY DECODE of " + ((A.scope && A.scope.registrableDomain) || A.host) + ". Reconstruction is inferred from client-visible behaviour; it is not a penetration test and contains no observed values.");
  }
  if (scan.sessionInfo) {
    push(kv("  Saved session cookies", scan.sessionInfo.cookieCount));
    if (scan.sessionInfo.origins && scan.sessionInfo.origins.length)
      push(kv("  Session origins", scan.sessionInfo.origins.map(ru).join(", ")));
    if (scan.sessionInfo.savedAt) push(kv("  Session saved at", scan.sessionInfo.savedAt));
  }
  push(kv("Scan started", scan.startedAt || "(unknown)"));
  push(kv("Scan finished", scan.finishedAt || "(unknown)"));
  push(kv("Duration", scan.durationMs != null ? (scan.durationMs / 1000).toFixed(1) + "s" : "(unknown)"));
  if (scan.cancelled) { push(""); push("*** SCAN CANCELLED - PARTIAL RESULTS: only the passes/loads that completed are reported. ***"); }
  if (scan.config && scan.config.mode === "record") { push(""); push("Mode: RECORD FLOW - an operator-driven visible window; steps were cut on every navigation and on Mark / Snapshot. Charge guard: " + (scan.config.record && scan.config.record.chargeGuard ? "ON" : "OFF") + "."); }
  push("");
  push("SCOPE & ETHICS: This report contains only evidence observed during an");
  push("authorized scan of a target the operator is permitted to test. Findings are");
  push("passive observations (no brute force, fuzzing, or endpoint guessing was used).");
  push("Sensitive values (secrets, tokens, query values, credentials) are redacted.");
  push("Verify every finding before acting on it.");

  // One evidence index for the whole report: the answer card and the gate
  // lifecycle first, then Part 0 sentences, then findings (the same
  // E-numbers are used everywhere).
  const GS = require("./gate-section");
  const decodedPart = facts.decoded || null;
  const EV = require("./evidence-index").reportEvidenceIndex(bundle);

  // The technical header moves into the expert part; the report opens with a
  // short plain header and the answer.
  const technicalHeader = model.header.splice(0);
  const G = facts.gate || null;
  model.title = "PAYWALL MAP - " + ((G && G.site) || targetHost || "(unknown site)");
  push(h1(model.title));
  push(kv("Page", ru(targetUrl)));
  push(kv("Scanned", (scan.finishedAt || scan.startedAt || "(unknown)").replace("T", " ").replace(/\.\d+Z$/, " UTC")));
  push(kv("Looked at it as", G && G.states && G.states.length ? G.states.map((x) => (x.kind === "guest" ? "a guest" : "your saved login \"" + (x.name || x.label) + "\"")).join(", ") : (bundle.passes || []).length ? (bundle.passes || []).length + " view(s) (see SCAN DETAILS)" : "(no page load completed)"));
  if (scan.authorization) push(kv("Authorization", "you confirmed you may test " + ((scan.authorization.site) || (scan.authorization.scope && scan.authorization.scope.registrableDomain) || scan.authorization.host) + " (" + String(scan.authorization.at || "").slice(0, 10) + "); it covers the extra checks listed below"));
  if (scan.cancelled) push("  SCAN CANCELLED - PARTIAL RESULTS: only what finished is reported.");
  push("  The answer comes first, in plain words. Technical detail follows under EXPERT DETAIL;");
  push("  the GLOSSARY at the end explains every technical term. No article text, personal data or");
  push("  login value is stored or shown anywhere.");
  GS.renderGateSections(section, push, bundle, EV);

  section("EXPERT DETAIL - the technical sections (terms explained in the GLOSSARY at the end)", "divider");
  push("  Everything below is the evidence behind the answer, for people who want the detail.");
  section("SCAN DETAILS (technical header)");
  for (const l of technicalHeader) push(l);
  GS.renderFlowExpert(section, push, bundle);

  // ---------------------------------------------- 0. Decoded backend (Part 0)
  section("0. DECODED BACKEND (what the evidence says; every statement cited or marked NOT DETERMINED)");
  if (!decodedPart) push("  NOT DETERMINED: the backend summary was not produced for this scan.");
  else {
    const TAG = { CONFIRMED: "CONFIRMED", INFERRED: "INFERRED", CONTRADICTED: "CONTRADICTED", UNKNOWN: "NOT DETERMINED" };
    for (const s of decodedPart.sentences) push("  [" + (TAG[s.status] || s.status) + "] " + (s.status === "UNKNOWN" ? s.text.replace(/^NOT DETERMINED:\s*/, "") : s.text) + (s.evidence.length ? "  " + EV.cite(s.id) : ""));
    push("  Reconstructed from what the browser observed (observe-only); not the site's own documentation.");
  }
  // How much to trust this decode: labels per claim family + bench precision.
  if (trust && trust.length) {
    push("  How much to trust this decode (labels in this scan; bench precision = Wilson-95% lower bound, Decoder Bench v1):");
    for (const r of trust) push("    " + r.family.padEnd(13) + " CONFIRMED " + r.CONFIRMED + ", INFERRED " + r.INFERRED + (r.CONTRADICTED ? ", CONTRADICTED " + r.CONTRADICTED : "") + (r.UNKNOWN ? ", UNKNOWN " + r.UNKNOWN : "") + "   " + (r.family === "observation" ? "direct observation (not inferred)" : r.bench && r.bench.n ? "bench " + r.bench.tp + "/" + r.bench.n + " (LB " + r.bench.wilsonLB + ")" + (r.bench.allowConfirmed ? "" : " - CONFIRMED not allowed: " + (r.bench.note || "insufficient data")) + (r.bench.calibration ? "; beliefs avg " + r.bench.calibration.meanBelief + " vs bench accuracy " + r.bench.calibration.accuracy + " (ECE " + r.bench.calibration.ece + (r.bench.calibration.meanBelief < r.bench.calibration.accuracy ? ", under-confident" : "") + ")" : "") : r.bench ? "no bench data yet - " + (r.bench.note && /corroboration/.test(r.bench.note) ? r.bench.note : "capped at INFERRED") : "not benchmarked"));
  }
  // What to observe next (coverage-guided Record Flow; never done by the tool).
  const planned = decodedPart && decodedPart.plan && decodedPart.plan.suggestions || [];
  if (planned.length) {
    push("  What to observe next to answer the NOT DETERMINED parts (suggestions; the tool never does this itself):");
    for (const s of planned.slice(0, 8)) {
      push("    [" + s.priority.toUpperCase() + "] " + s.action + " Why: " + s.why);
      if (s.operations && s.operations.length) push("           operations: " + s.operations.join(", "));
    }
  }
  push("");

  // ------------------------------------------------------------ 1. Summary
  section("1. SCAN SUMMARY");
  const fails = secrets.filter((s) => s.confidence === "confirmed" && !s.publicByDesign);
  const susp = secrets.filter((s) => s.confidence === "suspected");
  const hosts = new Map();
  net.forEach((r) => { const h = (parseUrl(r.url) || {}).host; if (h) hosts.set(h, (hosts.get(h) || 0) + 1); });
  push(bullet("Target reachable" + (sessionApplied ? " with session" : " (no session)") + ": " +
    (reachable ? "YES (HTTP " + (auth.status || "?") + ")" : "NO" + (auth.loadError ? " - " + auth.loadError : auth.navTimedOut ? " - navigation timed out" : auth.status == null ? " - no main document response observed" : ""))));
  push(bullet("Network requests observed: " + net.length));
  push(bullet("Distinct hosts contacted: " + hosts.size));
  const apiCount = net.filter((r) => /xhr|fetch/i.test(r.resourceType || "")).length;
  push(bullet("XHR/fetch (API-style) requests: " + apiCount));
  const pw = (auth.dom && auth.dom.paywall) || {};
  push(bullet("Paywall indicators in DOM: " + (domOk ? (pw.totalIndicators || 0) +
    (pw.providerScripts && pw.providerScripts.length ? " (+" + pw.providerScripts.length + " paywall-provider script[s])" : "") : "NOT CAPTURED (" + domReason + ")")));
  push(bullet("Confirmed secret/credential exposures: " + fails.length));
  push(bullet("Suspected (needs verification): " + susp.length));
  const payReqs = net.map(payClassify).filter(Boolean);
  push(bullet("Payment/billing-relevant endpoints observed: " + payReqs.length));
  if (scan.notes && scan.notes.length) { push(""); push("  Methodology notes:"); scan.notes.forEach((n) => push("    * " + n)); }

  // ------------------------------------------------------ 2. Coverage
  section("2. CAPTURE COVERAGE & LIMITS");
  const cfg = scan.config;
  if (cfg) {
    push("  Profile: " + cfg.profile + "   loads per state: " + cfg.loads + (cfg.betweenLoadsMs && cfg.loads > 1 ? " (" + cfg.betweenLoadsMs / 1000 + "s apart)" : "") + "   states: " + (cfg.states || []).map((x) => x.label + (x.name ? " (\"" + x.name + "\" " + (x.kind || "") + ", " + (x.mode || "?") + ")" : "")).join(", "));
  }
  const covs = (bundle.passes || []).map((p) => p.coverage).filter(Boolean);
  if (!covs.length) push("  No per-step coverage was recorded for this scan.");
  covs.forEach((c) => {
    push("  Pass \"" + c.pass + "\":");
    Object.keys(c.steps || {}).forEach((k) => push("    " + pad(k + ":", 16) + stepText(c.steps[k])));
  });
  if (rs && (rs.failed.length || rs.skipped.length)) {
    push("  Session cookie restore problems (names only):");
    rs.failed.slice(0, 20).forEach((f) => push("    * FAILED  " + f.name + " (" + f.domain + "): " + f.reason));
    rs.skipped.slice(0, 20).forEach((f) => push("    * skipped " + f.name + " (" + f.domain + "): " + f.reason));
  }
  if (scan.sessionInfo && scan.sessionInfo.uncapturedOrigins && scan.sessionInfo.uncapturedOrigins.length)
    push("  Login origins whose storage was NOT captured (not loaded at save time): " + scan.sessionInfo.uncapturedOrigins.map(ru).join(", "));
  if (dom.caps) {
    const pc = dom.caps.paywallNodes, ic = dom.caps.inlineScripts;
    if (pc) push("  DOM paywall scan: " + pc.scanned + " of " + pc.total + " candidate elements" + (pc.capped ? " (CAPPED - remaining elements not scanned)" : ""));
    if (ic) push("  Inline scripts captured for secret scan: " + ic.captured + " of " + ic.inline + (ic.truncated ? " (" + ic.truncated + " truncated)" : "") + (ic.dropped ? " (" + ic.dropped + " dropped over cap)" : ""));
  }
  const smi = bundle.sourceMaps || {};
  if (smi.overCap) push("  Source maps: " + smi.overCap + " first-party reference(s) over the cap were NOT fetched.");
  if (smi.skippedThirdParty && smi.skippedThirdParty.length) push("  Source maps: " + smi.skippedThirdParty.length + " third-party reference(s) not fetched (out of scope).");
  if (smi.error) push("  Source map step error: " + smi.error);
  const caps = scan.caps;
  if (caps) {
    push("  Limits in effect: body " + (caps.maxBodyBytes / 1048576) + " MB each, " + (caps.maxTotalBodyBytesPerPass / 1048576) + " MB / " + caps.maxBodiesPerPass + " bodies per pass;");
    push("    settle max " + caps.settleMaxMs / 1000 + "s (idle " + caps.settleIdleMs / 1000 + "s, min dwell " + caps.minDwellMs / 1000 + "s, long-lived after " + caps.longLivedMs / 1000 + "s);");
    push("    navigation " + caps.navTimeoutMs / 1000 + "s; source maps " + caps.maxSourceMaps + " x " + (caps.maxSourceMapBytes / 1048576) + " MB.");
  }
  for (const pe of [auth].concat(guest && guest.attempted && guest.requests ? [guest] : [])) {
    const tbt = pe.targetsByType || {};
    const tk = Object.keys(tbt);
    if (tk.length) push("  Targets captured (" + (pe.label || "?") + "): page + " + tk.map((k) => tbt[k] + " " + k).join(", ") + (pe.targets && pe.targets.some((t) => t.ready === false || t.domainsOk === false) ? " (some child domains partial)" : ""));
    const bk = pe.backstop;
    if (bk && bk.ok) push("  Request coverage (" + (pe.label || "?") + "): CDP saw " + bk.seenByBoth + " of " + bk.webRequestTotal + " requests the network stack completed" + (bk.missingFromCdp ? " - " + bk.missingFromCdp + " seen only by the network-layer backstop (" + Object.entries(bk.missingByType || {}).map(([k, v]) => k + "=" + v).join(", ") + ")" : "") + ".");
    else if (bk) push("  Request coverage (" + (pe.label || "?") + "): webRequest backstop unavailable (" + (bk.error || "?") + ").");
    const nl = pe.netlog;
    if (nl && nl.ok) push("  Chromium net log (" + (pe.label || "?") + "): " + nl.requests + " URL request(s), " + nl.hostCount + " host(s), " + nl.http2Sessions + " HTTP/2 and " + nl.quicSessions + " QUIC session(s)" + (nl.truncated ? " (log truncated)" : "") + "; raw log deleted after summarizing.");
  }
  const capsOf = passEvs.map((pe) => pe.capabilities).find(Boolean);
  if (capsOf) push("  Capture engine: Electron " + (capsOf.electron || "?") + " / Chromium " + (capsOf.chromium || "?") + "; optional CDP features: " + Object.entries(capsOf.features || {}).map(([k, v]) => k + "=" + v).join(", ") + " (unsupported features are NOT DETERMINED, never \"none\").");
  const gs = (bundle.graph && bundle.graph.stats) || null;
  if (gs) push("  Backend knowledge graph (rs.bkg/1): " + gs.nodes + " node(s), " + gs.edges + " edge(s) - " + Object.entries(gs.byType || {}).sort((a, b) => b[1] - a[1]).map(([k, v]) => k + " " + v).join(", ") + "; labels: " + ["CONFIRMED", "INFERRED", "CONTRADICTED", "UNKNOWN"].filter((k) => (gs.byLabel || {})[k]).map((k) => k + " " + gs.byLabel[k]).join(", ") + (gs.caps && gs.caps.dropped ? " (" + gs.caps.dropped + " item(s) beyond caps not graphed)" : "") + ".");
  const tool = bundle.activeRequests || [];
  push("  Requests made by the scanner itself (not by the page): " + (tool.length ? tool.length : "none"));
  tool.slice(0, 20).forEach((a) => push("    * " + ru(a.url) + " - " + (a.purpose || "?") + (a.status != null ? " (HTTP " + a.status + ")" : "") + (a.error ? " (sent; failed: " + a.error + ")" : "") + (a.credentials ? " [credentials: " + (a.credentials === "session" ? "session cookies" : "none") + "]" : "") + ((a.redirects || []).length ? " [" + a.redirects.length + " redirect(s)]" : "")));
  if (tool.length > 20) push("    ... and " + (tool.length - 20) + " more.");
  push("  Not captured: response bodies of never-ending streams (SSE/long-poll) until they");
  push("  complete, WebTransport payloads, anything that would require interacting with the page.");

  // -------------------------------------------- 3. Architecture & structure
  section("3. WEBSITE ARCHITECTURE & PAGE STRUCTURE");
  if (!domOk) push(notCaptured(domReason));
  if (dom.location) {
    push(kv("Final URL", ru(dom.location.href)));
    push(kv("Origin / host", ru(dom.location.origin) + "  (" + dom.location.host + ")"));
  }
  if (domOk) {
    push(kv("Page title", dom.title));
    push(kv("Document charset", dom.charset));
    push(kv("Referrer", dom.referrer ? ru(dom.referrer) : dom.referrer));
    if (dom.meta) {
      const m = dom.meta;
      if (m.description) push(kv("Meta description", m.description));
      if (m.generator) push(kv("Generator", m.generator));
      if (m.viewport) push(kv("Viewport", m.viewport));
      const og = Object.keys(m).filter((k) => /^og:|^twitter:/.test(k));
      if (og.length) push(kv("Open Graph / Twitter", og.join(", ")));
    }
    if (dom.headings && dom.headings.counts) {
      push("");
      push("  Heading hierarchy: " + Object.entries(dom.headings.counts).map(([k, v]) => k + "=" + v).join("  "));
      if (dom.headings.samples && dom.headings.samples.h1 && dom.headings.samples.h1.length)
        push("    h1: " + dom.headings.samples.h1.map((t) => '"' + t + '"').join(", "));
    }
    if (dom.links) {
      push("");
      push("  Links: total=" + dom.links.total + "  internal=" + dom.links.internal + "  external=" + dom.links.external);
      if (dom.links.externalHosts && dom.links.externalHosts.length)
        push("    External link hosts: " + dom.links.externalHosts.slice(0, 12).map((x) => x.host + "(" + x.count + ")").join(", "));
    }
    push("  Elements: images=" + (dom.imagesCount || 0) + "  iframes=" + ((dom.iframes || []).length) +
      "  forms=" + ((dom.forms || []).length) + "  stylesheets=" + ((dom.stylesheets || []).length));
    if (dom.iframes && dom.iframes.length) { push("  iframes:"); dom.iframes.forEach((f) => push("    * " + (f.src ? ru(f.src) : "(inline)") + (f.title ? "  [" + f.title + "]" : ""))); }
    const fds = auth.frameDoms || [];
    if (fds.length) {
      push("  Sub-frames scanned (isolated world): " + fds.length + " (" + fds.filter((f) => f.crossProcess).length + " cross-site / out-of-process)");
      fds.slice(0, 12).forEach((f) => {
        const fdm = f.dom || {}; const fpw = fdm.paywall || {};
        push("    * " + ru(f.url) + (f.crossProcess ? "  [OOPIF]" : "") + "  forms=" + ((fdm.forms || []).length) + "  scripts=" + ((fdm.scripts && fdm.scripts.total) || 0) + "  paywall-indicators=" + (fpw.totalIndicators || 0));
        (fdm.forms || []).slice(0, 3).forEach((fm) => push("        form " + fm.method + " " + (fm.action ? ru(fm.action) : "(self)") + " fields=[" + (fm.inputs || []).map((i) => i.name + ":" + i.type + (i.autocomplete ? "/" + i.autocomplete : "")).join(", ") + "]"));
      });
    }
    if (dom.forms && dom.forms.length) {
      push("  Forms:");
      dom.forms.forEach((f) => push("    * " + f.method + " " + (f.action ? ru(f.action) : "(self)") + "  fields=[" + f.inputs.map((i) => i.name + ":" + i.type).join(", ") + "]"));
    }
  }

  // --------------------------------------------- 4. Paywall components
  section("4. PAYWALL COMPONENTS & BEHAVIOR");
  if (!domOk) push(notCaptured(domReason));
  else {
    if (pw.providerScripts && pw.providerScripts.length) {
      push("  Known paywall/membership provider scripts loaded (CONFIRMED):");
      pw.providerScripts.forEach((s) => push("    * " + ru(s)));
    }
    if (pw.indicatorHits && Object.keys(pw.indicatorHits).length) {
      push("  DOM paywall-indicator keyword hits (whole tokens in class/id/testid, data-paywall):");
      Object.entries(pw.indicatorHits).sort((a, b) => b[1] - a[1]).forEach(([k, v]) => push("    " + pad(k, 20) + v));
    } else {
      push("  No paywall-indicator keywords matched in element class/id/testid attributes.");
    }
    push("  Overlay/blocking elements (fixed, high z-index, >40% viewport): " + (pw.overlayElements || 0));
    push("  Blurred content elements (CSS filter: blur): " + (pw.blurredElements || 0));
    push("  Line-clamped elements (-webkit-line-clamp): " + (pw.clampedElements || 0));
    if (pw.indicatorSamples && pw.indicatorSamples.length) {
      push("  Sample matched elements:");
      pw.indicatorSamples.slice(0, 12).forEach((s) => push("    * <" + s.tag + "> matched '" + s.matched + "'  id=" + (s.id || "-") + "  class/id='" + s.cls + "'"));
    }
    if (dom.jsonld && dom.jsonld.length) {
      push("");
      push("  schema.org JSON-LD access signals (CONFIRMED - strong paywall marker):");
      dom.jsonld.forEach((b) => {
        push("    * @type=" + (b.type || "?") + (("isAccessibleForFree" in b) ? "  isAccessibleForFree=" + b.isAccessibleForFree : ""));
        if (b.hasPart) b.hasPart.forEach((p) => push("        hasPart @type=" + (p.type || "?") +
          "  isAccessibleForFree=" + p.isAccessibleForFree + (p.cssSelector ? "  cssSelector=" + p.cssSelector : "")));
      });
    }
  }

  push("");
  renderPaywallSection(push, facts.paywall || null, { leakConfig: scan.config && scan.config.leakChannels, meter: facts.meter || null });

  // ------------------------------- 5. Access states & content loading
  section("5. ACCESS STATES & CONTENT-LOADING (" + (sessionApplied ? "session vs guest" : "guest view only") + ")");
  const allPasses = passEvs;
  if (allPasses.length && allPasses.some((pe) => (pe.loads || []).length > 1 || allPasses.length > 2)) {
    push("  States x loads (same partition per state; meters accumulate across loads):");
    push("    " + pad("state", 22) + pad("load", 6) + pad("HTTP", 6) + pad("words", 8) + pad("indicators", 12) + pad("overlays", 10) + pad("blur", 6) + "login/logout");
    allPasses.forEach((pe) => (pe.loads || []).forEach((l) => push("    " + pad(pe.label, 22) + pad(String(l.step), 6) + pad(String((l.document && l.document.status) || "?"), 6) + pad(String(l.words), 8) + pad(String(l.indicators), 12) + pad(String(l.overlays), 10) + pad(String(l.blurred), 6) + l.login + "/" + l.logout)));
    push("");
  }
  const ac = (auth.dom && auth.dom.content) || {};
  push("  " + passName + " pass:");
  push("    HTTP status: " + (auth.status || "?") + "   final URL: " + ru((auth.dom && auth.dom.location && auth.dom.location.href) || auth.finalUrl || "?"));
  if (domOk) push("    Body text length: " + (ac.bodyTextLength || 0) + "   ~words: " + (ac.wordCountApprox || 0) +
    "   paragraphs: " + (ac.paragraphCount || 0) + "   articles: " + (ac.articleCount || 0));
  else push("    Content volume: NOT CAPTURED (" + domReason + ")");
  push("    Requests observed: " + net.length);
  const lv = loginVerdictOf(auth.dom);
  push("    Logged-in verdict (INFERRED from UI controls): " + lv.verdict + " - " + lv.reason);
  const guestOk = guest && guest.attempted && (guest.reachable != null ? guest.reachable : guest.ok);
  if (guest && guest.attempted) {
    if (guestOk) {
      const gc = (guest.dom && guest.dom.content) || {};
      const gpw = (guest.dom && guest.dom.paywall) || {};
      const gnet = guest.requests || [];
      push("  GUEST pass (no session, clean partition, same capture and timing):");
      push("    HTTP status: " + (guest.status || "?") + "   final URL: " + ru(guest.finalUrl || "?"));
      push("    Body text length: " + (gc.bodyTextLength || 0) + "   ~words: " + (gc.wordCountApprox || 0) +
        "   paragraphs: " + (gc.paragraphCount || 0));
      push("    Paywall indicators (guest): " + (gpw.totalIndicators || 0) + "   overlays: " + (gpw.overlayElements || 0) + "   blurred: " + (gpw.blurredElements || 0));
      push("    Requests observed: " + (Array.isArray(guest.requests) ? gnet.length : "(not recorded)"));
      const glv = loginVerdictOf(guest.dom);
      push("    Logged-in verdict (INFERRED from UI controls): " + glv.verdict + " - " + glv.reason);
      const dWords = (ac.wordCountApprox || 0) - (gc.wordCountApprox || 0);
      const dText = (ac.bodyTextLength || 0) - (gc.bodyTextLength || 0);
      push("  OBSERVED DELTA (session - guest):");
      push("    Δ words: " + dWords + "    Δ body-text chars: " + dText +
        "    Δ paywall indicators: " + ((pw.totalIndicators || 0) - (gpw.totalIndicators || 0)));
      // Endpoint-level differences between the two passes (only when the
      // guest pass recorded its requests).
      if (Array.isArray(guest.requests)) {
      const keyOf = (r) => { const u = parseUrl(r.url); return u ? (r.method || "GET") + " " + hostPath(u) : null; };
      const sMap = new Map(), gMap = new Map();
      net.forEach((r) => { const k = keyOf(r); if (k) sMap.set(k, r.status); });
      gnet.forEach((r) => { const k = keyOf(r); if (k) gMap.set(k, r.status); });
      const diffs = [];
      for (const [k, st] of sMap) if (!gMap.has(k)) diffs.push(k + "   session=" + (st || "-") + "  guest=(not requested)");
      else if (gMap.get(k) !== st) diffs.push(k + "   session=" + (st || "-") + "  guest=" + (gMap.get(k) || "-"));
      for (const [k, st] of gMap) if (!sMap.has(k)) diffs.push(k + "   session=(not requested)  guest=" + (st || "-"));
      push("  Endpoint differences (method host path; status per pass): " + diffs.length);
      diffs.slice(0, 25).forEach((d) => push("    * " + d));
      if (diffs.length > 25) push("    ... and " + (diffs.length - 25) + " more.");
      }
    } else {
      push("  GUEST pass: attempted but not usable (" + (guest.loadError || guest.error || "no main document response") + ").");
    }
  } else {
    push("  GUEST pass: not performed" + (guest && guest.skippedReason ? " (" + guest.skippedReason + ")" : "") + ".");
  }

  const extraSessions = allPasses.filter((pe, i) => i > 0 && (pe.role ? pe.role.state === "session" && /^(primary|compare|record)$/.test(pe.role.kind) : /^session/.test(pe.label)));
  extraSessions.forEach((pe) => {
    const c = (pe.dom && pe.dom.content) || {};
    const v = loginVerdictOf(pe.dom);
    push("  " + pe.label.toUpperCase() + " pass (additional session): HTTP " + (pe.status || "?") + "   ~words: " + (c.wordCountApprox || 0) + "   paywall indicators: " + ((pe.dom && pe.dom.paywall && pe.dom.paywall.totalIndicators) || 0) + "   requests: " + (pe.requests || []).length + "   logged-in verdict: " + v.verdict);
  });

  // ---------------------------- 6. Navigation, flow & redirects
  section("6. NAVIGATION, USER FLOW & REDIRECTS");
  const rc = auth.redirectChain || [];
  if (rc.length) { push("  Main-frame redirect chain (" + primaryLabel + "):"); rc.forEach((r, i) => push("    " + (i + 1) + ". [" + (r.status || "-") + "] " + ru(r.url))); }
  else push("  No main-frame redirects observed (" + primaryLabel + " pass).");
  for (const pe of [auth].concat(guestOk ? [guest] : [])) {
    const cr = pe.clientRedirects || [];
    if (!cr.length) continue;
    push("  Client-side main-frame redirects (" + (pe.label || "?") + "; meta refresh / JavaScript / Refresh header):");
    cr.slice(0, 12).forEach((r) => push("    * load " + r.step + ": " + r.reason + " -> " + ru(r.url) + (r.t != null ? "  (+" + r.t + " ms)" : "")));
  }
  if (guestOk && guest.redirectChain && guest.redirectChain.length) {
    push("  Main-frame redirect chain (guest):");
    guest.redirectChain.forEach((r, i) => push("    " + (i + 1) + ". [" + (r.status || "-") + "] " + ru(r.url)));
  }
  for (const pe of passEvs) {
    if (!(pe.recordSteps || []).length) continue;
    push("  Recorded flow (Record Flow mode, " + pe.label + "): " + pe.recordSteps.length + " step(s) - every navigation cut a step; the operator drove the window, the tool never clicked or typed:");
    pe.recordSteps.forEach((st) => push("    " + st.step + ". [" + st.via + (st.soft ? " (soft: SPA route)" : "") + (st.label ? ": " + st.label : "") + "] " + (st.url || "?")));
    const cg = pe.chargeGuard;
    if (cg) {
      push("  Charge guard: " + (cg.enabled ? "ON (payment confirmations at known payment-provider endpoints are cancelled)" : cg.off ? "OFF for this recording (turned off by the operator)" : "NOT ACTIVE" + (cg.error ? " (" + cg.error + ")" : "")) + "; blocked requests: " + (cg.blocks || []).length);
      (cg.blocks || []).slice(0, 20).forEach((b) => push("    * BLOCKED " + b.method + " " + b.url + "  (rule " + b.rule + ")"));
    }
  }
  require("./flows-section").renderFlowsSection(push, facts.flows || null);
  const cr = bundle.crawl || null;
  if (cr) {
    if (cr.error) push("  Bounded crawl (opt-in): FAILED - " + cr.error);
    else {
      push("  Bounded crawl (opt-in): " + cr.pages.length + " page(s) (limits: " + cr.limits.maxPages + " pages, depth " + cr.limits.maxDepth + ", >= " + Math.round(cr.limits.delayMs / 100) / 10 + " s between pages; same host; GET links only; forms never submitted)");
      push("    robots.txt: " + (cr.robots ? (cr.robots.error ? "NOT FETCHED (" + cr.robots.error + ")" : "HTTP " + cr.robots.status + ", " + cr.robots.rules + " rule(s) honoured") : "n/a"));
      cr.pages.forEach((p) => push("    " + p.n + ". [depth " + p.depth + "] " + p.url + "  HTTP " + (p.status == null ? "?" : p.status) + (p.error ? "  ERROR " + p.error : "") + "  (" + p.label + ")"));
      const sk = cr.skipped || {};
      push("    skipped: robots " + (sk.robots || 0) + ", logout/delete-style links " + (sk.denylist || 0) + ", off-site " + (sk.offsite || 0) + ", duplicate path templates " + (sk.duplicateTemplate || 0) + ", assets " + (sk.asset || 0) + ", beyond depth " + (sk.depth || 0) + ", over the page cap " + (sk.cap || 0));
      if ((cr.rescans || []).length) push("    re-scanned in other states: " + cr.rescans.map((r) => r.of + " as " + r.state + " (HTTP " + (r.status == null ? "?" : r.status) + ")").join("; "));
    }
  }
  const subRedirects = net.filter((r) => !r.isDocument && r.redirects && r.redirects.length);
  if (subRedirects.length) {
    push("  Subresource redirects (hops before the final URL):");
    subRedirects.slice(0, 20).forEach((r) => push("    * " + (r.method || "GET") + " " + r.redirects.map((h) => "[" + (h.status || "-") + "] " + ru(h.url)).join(" -> ") + " -> " + ru(r.url)));
  }
  const perms = auth.permissionsDenied || [];
  if (perms.length) { push("  Browser permissions requested by the page (all denied): " + perms.length); Array.from(new Set(perms.map((p) => p.permission + " (" + p.kind + ")"))).slice(0, 12).forEach((p) => push("    * " + p)); }
  const dls = auth.downloadsCancelled || [];
  if (dls.length) { push("  Downloads started by the page (cancelled, nothing saved): " + dls.length); dls.slice(0, 8).forEach((d) => push("    * " + ru(d.url) + "  (" + (d.mime || "?") + ")")); }
  const popups = auth.popupsBlocked || [];
  const adopted = popups.filter((p) => p.adopted), denied = popups.filter((p) => !p.adopted);
  if (adopted.length) { push("  Popup windows opened by the page (adopted hidden into the same partition and captured): " + adopted.length); adopted.slice(0, 10).forEach((p) => push("    * " + ru(p.url) + "  (" + p.disposition + ")")); }
  if (denied.length) { push("  Popup windows requested by the page (denied, not opened): " + denied.length); denied.slice(0, 10).forEach((p) => push("    * " + ru(p.url) + "  (" + p.disposition + (p.reason ? ", " + p.reason : "") + ")")); }
  const spaNav = auth.spaNavigations || [];
  if (spaNav.length) { push("  In-page (SPA) navigations, e.g. history.pushState: " + spaNav.length); spaNav.slice(0, 10).forEach((n) => push("    * " + ru(n.url) + (n.t != null ? "  (+" + n.t + " ms)" : ""))); }
  const dlg = auth.dialogs || [];
  if (dlg.length) push("  JavaScript dialogs opened by the page (dismissed, never accepted): " + dlg.length + " (" + Array.from(new Set(dlg.map((x) => x.type))).join(", ") + ")");
  const lc = auth.lifecycle || [];
  if (lc.length) push("  Page lifecycle (ms after pass start): " + lc.filter((x, i, a) => a.findIndex((y) => y.name === x.name) === i).map((x) => x.name + "=" + x.t).join("  "));

  // ---------------------------- 7. Endpoint & API map
  section("7. ENDPOINT & API MAP (observed requests only)");
  if (!netOk) push(notCaptured("debugger " + dbgStep.status));
  // One endpoint map (derive.apiEndpoints) over every non-leak pass, so calls
  // seen only by the guest, another session or a crawl page are listed too.
  const epPasses = allPasses.filter((pe) => !(pe.role ? pe.role.kind === "leak" : /^leak-/.test(pe.label || "")));
  const epNet = epPasses.flatMap((pe) => (pe.requests || []).map((r) => Object.assign({ __pass: pe.label }, r)));
  const apiEndpoints = deriveApiEndpoints(epNet.length ? epNet : net, firstParty);
  push("  API / data endpoints (XHR/fetch/WebSocket/JSON/GraphQL), all passes: " + apiEndpoints.length);
  apiEndpoints.slice(0, 60).forEach((e) => {
    push("    " + (e.firstParty ? "[1P]" : "[3P]") + " " + pad(e.method, 5) + " " + e.hp + (e.backstopOnly ? "   (seen only by the network-layer backstop: no headers/body from CDP)" : ""));
    const parts = [];
    if (e.passes && e.passes.size && epPasses.length > 1) parts.push("passes=" + Array.from(e.passes).slice(0, 6).join(","));
    if (e.statuses.size) parts.push("status=" + Array.from(e.statuses).join("/"));
    if (e.types.size) parts.push("type=" + Array.from(e.types).slice(0, 2).join("/"));
    if (e.count > 1) parts.push("x" + e.count);
    if (e.params.size) parts.push("params=[" + Array.from(e.params).slice(0, 12).join(",") + "]");
    if (parts.length) push("          " + parts.join("  "));
  });
  if (apiEndpoints.length > 60) push("    ... and " + (apiEndpoints.length - 60) + " more (full list truncated).");
  const chans = auth.channels || [];
  if (chans.length) {
    push("  Real-time channels (WebSocket / EventSource; payloads reduced to sizes and JSON key names):");
    chans.slice(0, 15).forEach((c) => push("    * [" + c.kind + "] " + (c.url ? ru(c.url) : "?") + "  sent=" + c.sent + " received=" + c.received + (c.handshakeStatus ? " handshake=" + c.handshakeStatus : "") + (c.closed ? " closed" : "") + (c.keys && c.keys.length ? "  keys=[" + c.keys.slice(0, 12).join(",") + "]" : "")));
  }
  const failedReqs = net.filter((r) => r.failed && !r.failed.canceled);
  if (failedReqs.length) {
    push("  Failed requests (" + failedReqs.length + "):");
    failedReqs.slice(0, 15).forEach((r) => push("    * " + (r.method || "GET") + " " + hostPath(parseUrl(r.url) || r.url) + "  " + [r.failed.errorText, r.failed.blockedReason && "blocked=" + r.failed.blockedReason, r.failed.corsError && "cors=" + r.failed.corsError].filter(Boolean).join("  ")));
  }
  SS.renderStaticEndpoints(push, facts.static || null);
  push("");
  push("  DECODED API CONTRACT (templates, schemas per status, auth, pagination, limits, errors):");
  require("./api-section").renderApiSection(push, facts.api || null);
  require("./authz-section").renderAuthzSection(push, facts.authz || null);
  require("./authz-section").renderTiers(push, facts.tiers || null);
  require("./authz-section").renderValidation(push, facts.validation || null);
  require("./provenance-section").renderProvenanceSection(push, facts.provenance || null);
  require("./experiments-section").renderExperimentsSection(push, facts.experiments || null);
  require("./pricing-section").renderPricingSection(push, facts.pricing || null);
  require("./datamodel-section").renderDatamodelSection(push, facts.datamodel || null);
  require("./jsintel-section").render(push, facts.jsintel || null); // v3 M5
  require("./wasm-section").render(push, facts.wasm || null);
  require("./protocol-section").renderProtocols(push, facts.protocols || null);
  require("./infra-section").renderInfra(section, push, facts.infra || null);

  // ---------------------------- 8. Payment / billing flow map
  section("8. PAYMENT / BILLING FLOW MAP (observed endpoints, identifiers & order)");
  if (!net.length) {
    push("  NOT DETERMINED: no network requests were captured for the primary pass, so the absence of payment endpoints cannot be stated.");
  } else if (!payReqs.length) {
    push("  No payment/billing-relevant endpoints were observed on this page load.");
    push("  (The checkout flow may live on another page/route - load the actual");
    push("   checkout/upgrade URL to capture it. Nothing here is inferred.)");
  } else {
    const provHosts = new Map();
    net.forEach((r) => { const u = parseUrl(r.url); if (u && PAYMENT_HOST.test(u.hostname)) provHosts.set(u.host, classifyThirdParty(u.hostname) || "payment provider"); });
    if (provHosts.size) {
      push("  Payment/billing providers contacted:");
      Array.from(provHosts.entries()).forEach(([h, c]) => push("    * " + h + "   (" + c + ")"));
    }
    push("");
    push("  Endpoints by lifecycle stage:");
    push("    (endpoints/statuses/fields = OBSERVED; stage label = heuristic INFERENCE from");
    push("     whole path & field-name tokens - verify against the real endpoint before relying on it)");
    const stageOrder = PAYMENT_STAGES.map((s) => s[0]).concat(["provider (unclassified)"]);
    const byStage = new Map();
    payReqs.forEach((p) => p.stages.forEach((s) => {
      if (!byStage.has(s)) byStage.set(s, new Map());
      const m = byStage.get(s);
      const key = (p.r.method || "GET") + " " + hostPath(p.u);
      if (!m.has(key)) m.set(key, { p, statuses: new Set(), names: new Set() });
      const e = m.get(key);
      if (p.r.status) e.statuses.add(p.r.status);
      p.names.forEach((n) => e.names.add(n));
    }));
    stageOrder.filter((s) => byStage.has(s)).forEach((s) => {
      push("    " + s.toUpperCase() + ":");
      Array.from(byStage.get(s).values()).slice(0, 15).forEach(({ p, statuses, names }) => {
        const tag = p.provider ? "[PROV]" : firstParty(p.u.hostname) ? "[1P]  " : "[3P]  ";
        push("      " + tag + pad(p.r.method || "GET", 5) + " " + hostPath(p.u) +
          (statuses.size ? "  (" + Array.from(statuses).join("/") + ")" : ""));
        const ids = Array.from(names).filter((n) => PAYFLOW_ID_RE.test(n));
        if (ids.length) push("            fields: [" + ids.slice(0, 14).join(", ") + "]");
      });
    });
    const reqIds = new Set(), respIds = new Set();
    payReqs.forEach((p) => {
      (p.r.postKeys || []).concat(p.qp).forEach((n) => { if (PAYFLOW_ID_RE.test(n)) reqIds.add(n); });
      (p.r.respSampleKeys || []).forEach((n) => { if (PAYFLOW_ID_RE.test(n)) respIds.add(n); });
    });
    push("");
    push("  Flow identifiers observed (names only, values redacted):");
    push("    sent in requests:     " + (Array.from(reqIds).slice(0, 40).join(", ") || "(none parsed)"));
    push("    returned in responses: " + (Array.from(respIds).slice(0, 40).join(", ") || "(none parsed)"));
    push("");
    push("  Observed call order (payment-relevant requests, in capture order):");
    payReqs.slice(0, 30).forEach((p, i) => {
      push("    " + pad(String(i + 1), 3) + (p.provider ? "[PROV] " : "") + pad(p.r.method || "GET", 5) + " " +
        hostPath(p.u) + (p.r.status ? "  [" + p.r.status + "]" : "") + "   {" + p.stages.join(", ") + "}");
    });
    if (payReqs.length > 30) push("    ... and " + (payReqs.length - 30) + " more.");
    push("");
    push("  NOTE: Endpoints, identifiers and call order above are OBSERVED facts from");
    push("  this scan; only the stage labels are inferred classification. This maps only");
    push("  what the page actually requested - webhooks/callbacks are server-to-server and");
    push("  usually NOT visible here, and server-side validation/entitlement is out of view");
    push("  (NOT OBSERVED). Load the real checkout route to capture the purchase lifecycle.");
    push("  No bypass is attempted or implied.");
  }

  // ---------------------------- 9. Request/response structure summaries
  section("9. REQUEST / RESPONSE STRUCTURE SUMMARIES");
  const withPost = net.filter((r) => r.postKeys && r.postKeys.length);
  if (withPost.length) {
    push("  Requests carrying a body (keys only, values redacted):");
    withPost.slice(0, 25).forEach((r) => { const u = parseUrl(r.url); push("    * " + (r.method || "POST") + " " + (u ? hostPath(u) : ru(r.url)) + "  " + (r.postBodyType ? "[" + r.postBodyType + "] " : "") + "body-keys=[" + r.postKeys.slice(0, 15).join(", ") + "]"); });
  } else push("  No request bodies with parseable keys were observed.");
  const opaque = net.filter((r) => r.postBodyType && !(r.postKeys && r.postKeys.length));
  if (opaque.length) push("  Request bodies of non-structured type (not parsed, nothing printed): " + opaque.length + " (" + Array.from(new Set(opaque.map((r) => r.postBodyType))).slice(0, 6).join(", ") + ")");
  const jsonResp = net.filter((r) => /json/i.test(r.mimeType || "") && r.respSampleKeys && r.respSampleKeys.length);
  if (jsonResp.length) {
    push("  JSON responses (top-level keys only):");
    jsonResp.slice(0, 25).forEach((r) => { const u = parseUrl(r.url); push("    * " + (u ? hostPath(u) : ru(r.url)) + (r.status ? "  [" + r.status + "]" : "") + "  -> keys=[" + r.respSampleKeys.slice(0, 15).join(", ") + "]"); });
  }

  // ---------------------------- 10. Frontend/backend relationships
  section("10. FRONTEND / BACKEND RELATIONSHIPS & HOSTS");
  const hostRows = Array.from(hosts.entries()).sort((a, b) => b[1] - a[1]);
  push("  Hosts contacted (request count):");
  hostRows.slice(0, 40).forEach(([h, c]) => {
    const tp = classifyThirdParty(h.replace(/:\d+$/, ""));
    push("    " + (firstParty(h) ? "[1P]" : "[3P]") + " " + pad(h, 42) + " x" + c + (tp ? "   -> " + tp : ""));
  });
  if (hostRows.length > 40) push("    ... and " + (hostRows.length - 40) + " more host(s).");
  push("  First-party registrable domain (Public Suffix List): " + (targetReg || "?"));

  // ---------------------------- 11. Scripts, modules & dependencies
  section("11. SCRIPTS, MODULES & DEPENDENCIES");
  if (!domOk) push(notCaptured(domReason));
  else {
    if (dom.frameworks && dom.frameworks.length) push("  Detected frameworks/libraries (DOM fingerprints, isolated world; INFERRED): " + dom.frameworks.join(", "));
    if (dom.frameworksPageReported && dom.frameworksPageReported.length) push("  Reported by the page's own globals (page world, spoofable; INFERRED): " + dom.frameworksPageReported.join(", "));
    if (!(dom.frameworks && dom.frameworks.length) && !(dom.frameworksPageReported && dom.frameworksPageReported.length)) push("  No common framework fingerprints detected.");
    const inv = (auth.scripts && auth.scripts.counts) || null;
    if (inv && inv.total) {
      push("  Script inventory (every script the JS engine parsed, all targets): total=" + inv.total + "  with URL=" + inv.withUrl + "  without URL (eval/inline/new Function)=" + inv.noUrl +
        "  modules=" + inv.modules + "  with sourceMappingURL=" + inv.withSourceMap + "  in workers/frames=" + inv.fromWorkers + (inv.failedToParse ? "  failed to parse=" + inv.failedToParse : "") + (inv.wasm ? "  wasm=" + inv.wasm : ""));
    }
    const ssc = auth.scripts && auth.scripts.stylesheetCounts;
    if (ssc && ssc.total) push("  Stylesheets: total=" + ssc.total + "  inline=" + ssc.inline + "  constructed=" + ssc.constructed);
    if (dom.pageGlobals && dom.pageGlobals.hydration && dom.pageGlobals.hydration.length) push("  Hydration/state globals present (page-reported): " + dom.pageGlobals.hydration.join(", "));
    const sc = dom.scripts || {};
    push("  Scripts: total=" + (sc.total || 0) + "  external=" + (sc.externalCount || 0) + "  inline=" + (sc.inlineCount || 0));
    if (sc.external && sc.external.length) {
      push("  External scripts (host-grouped):");
      const byHost = new Map();
      sc.external.forEach((s) => { const u = parseUrl(s.src); const h = u ? u.host : "?"; if (!byHost.has(h)) byHost.set(h, []); byHost.get(h).push(s); });
      Array.from(byHost.entries()).slice(0, 25).forEach(([h, arr]) => {
        push("    " + (firstParty(h) ? "[1P] " : "[3P] ") + h + "  (" + arr.length + ")");
        arr.slice(0, 8).forEach((s) => { const u = parseUrl(redactUrl(s.src)); push("        " + (u ? u.pathname : ru(s.src)) + (s.module ? "  [module]" : "") + (s.integrity ? "  [SRI]" : "")); });
      });
    }
  }

  SS.renderStaticScripts(push, facts.static || null, bundle.chunks || null);

  // ---------------------------- 12. Source maps
  section("12. SOURCE MAPS");
  const sm = (bundle.sourceMaps && bundle.sourceMaps.results) || [];
  if (sm.length) {
    sm.forEach((s) => {
      push("  * " + (s.inline ? s.url : ru(s.url)) + (s.via ? "   (via " + s.via + ")" : ""));
      push("      fetched=" + (s.fetched ? (s.inline ? "yes (inline, " + s.bytes + " bytes)" : "yes (HTTP " + s.status + ", " + s.bytes + " bytes)") : "no") +
        (s.sourceCount != null ? "   original sources=" + s.sourceCount : "") +
        (s.secretsFound ? "   secrets-in-sources=" + s.secretsFound : ""));
      if (s.error) push("      ERROR: " + s.error + " (map contents NOT analyzed)");
      if (s.sampleSources && s.sampleSources.length) push("      sample sources: " + s.sampleSources.slice(0, 6).join(", "));
    });
    push("  NOTE: Exposed source maps let anyone reconstruct original (pre-minified) source.");
  } else push("  No first-party source maps were referenced" + (smi.skippedThirdParty && smi.skippedThirdParty.length ? " (third-party references not fetched: " + smi.skippedThirdParty.length + ")" : "") + ".");
  SS.renderSourceMapInventory(push, facts.static || null);

  // ---------------------------- 13. Network activity & data flows
  section("13. NETWORK ACTIVITY & DATA FLOWS");
  const byType = {};
  net.forEach((r) => { const t = r.resourceType || "other"; byType[t] = (byType[t] || 0) + 1; });
  push("  Requests by resource type: " + (Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([t, c]) => t + "=" + c).join("  ") || "(none)"));
  const protos = {};
  net.forEach((r) => { if (r.protocol) protos[r.protocol] = (protos[r.protocol] || 0) + 1; });
  if (Object.keys(protos).length) push("  Protocols: " + Object.entries(protos).sort((a, b) => b[1] - a[1]).map(([k, v]) => k + "=" + v).join("  "));
  const tls = new Map();
  net.forEach((r) => { if (r.security) { const h = (parseUrl(r.url) || {}).host; if (h && !tls.has(h)) tls.set(h, r.security); } });
  if (tls.size) {
    push("  TLS (first response per host):");
    Array.from(tls.entries()).slice(0, 20).forEach(([h, sd]) => push("    * " + pad(h, 36) + " " + (sd.protocol || "?") + " " + (sd.cipher || "") + "  issuer=" + (sd.issuer || "?") + (sd.validTo ? "  valid to " + new Date(sd.validTo * 1000).toISOString().slice(0, 10) : "") + (sd.certificateTransparencyCompliance ? "  CT=" + sd.certificateTransparencyCompliance : "")));
  }
  const reps = (auth.diagnostics && auth.diagnostics.reports) || [];
  if (reps.length) push("  Reporting API reports queued by the page/browser: " + reps.length + " (" + Array.from(new Set(reps.map((x) => x && x.type))).join(", ") + ")");
  const cached = net.filter((r) => r.fromCache).length, swServed = net.filter((r) => r.fromServiceWorker).length;
  if (cached || swServed) push("  Served from cache: " + cached + "   served by a service worker: " + swServed);
  const thirdParties = {};
  hostRows.forEach(([h]) => { if (!firstParty(h)) { const n = classifyThirdParty(h.replace(/:\d+$/, "")) || "(uncategorized third-party)"; thirdParties[n] = (thirdParties[n] || 0) + 1; } });
  if (Object.keys(thirdParties).length) { push("  Third-party services involved:"); Object.entries(thirdParties).sort((a, b) => b[1] - a[1]).forEach(([n, c]) => push("    * " + n + "  (" + c + " host[s])")); }
  else push("  No third-party hosts observed.");

  // ---------------------------- 14. Relationships / initiator chains
  section("14. COMPONENT / PAGE / ENDPOINT / DEPENDENCY RELATIONSHIPS");
  const withInit = net.filter((r) => r.initiator && r.initiator.type);
  if (withInit.length) {
    push("  Request initiators (who triggered each request, sampled):");
    const initCounts = {};
    withInit.forEach((r) => { initCounts[r.initiator.type] = (initCounts[r.initiator.type] || 0) + 1; });
    push("    by initiator type: " + Object.entries(initCounts).map(([t, c]) => t + "=" + c).join("  "));
    withInit.filter((r) => /xhr|fetch/i.test(r.resourceType || "")).slice(0, 20).forEach((r) => {
      const u = parseUrl(r.url); const src = (r.initiator.url ? parseUrl(redactUrl(r.initiator.url)) : null);
      push("    * " + (u ? (parseUrl(redactUrl(u.href)) || u).pathname : ru(r.url)) + "   <- " + r.initiator.type + (src ? " (" + src.host + src.pathname + ")" : ""));
    });
  } else push("  Initiator information was not available for captured requests.");

  // ---------------------------- 15. Cookies & storage
  section("15. COOKIES & BROWSER STORAGE (names/keys only; values redacted)");
  push("  Session cookies applied for scan: " + (rs ? rs.applied + " of " + rs.total : scan.sessionInfo ? "(not recorded)" : 0));
  if (((scan.sessionInfo && scan.sessionInfo.cookieNames) || []) && ((scan.sessionInfo && scan.sessionInfo.cookieNames) || []).length) push("    saved cookie names: " + ((scan.sessionInfo && scan.sessionInfo.cookieNames) || []).join(", "));
  if (!domOk) push(notCaptured(domReason));
  else {
    const st = dom.storage || {};
    const shapes = new Map(((dom.storageShapes) || []).map((x) => [x.kind + ":" + x.key, x]));
    const withShape = (kind, k) => { const x = shapes.get(kind + ":" + k); return x ? k + " (" + x.shape + ", " + x.length + " chars)" : k; };
    push("  document.cookie names (page-visible): " + ((st.documentCookieNames || []).join(", ") || "(none)"));
    push("  localStorage keys: " + ((st.localStorageKeys || []).map((k) => withShape("localStorage", k)).join(", ") || "(none)"));
    push("  sessionStorage keys: " + ((st.sessionStorageKeys || []).map((k) => withShape("sessionStorage", k)).join(", ") || "(none)"));
  }
  const stor = auth.storage || {};
  if (stor.cookies && stor.cookies.length) {
    push("  Cookie jar at end of pass (" + stor.cookies.length + ", via " + stor.cookiesVia + "; names and attributes only):");
    push("    " + pad("name", 28) + pad("domain", 26) + "Secure HttpOnly SameSite    scope   expiry");
    stor.cookies.slice(0, 40).forEach((c) => push("    " + pad(String(c.name).slice(0, 27), 28) + pad(String(c.domain || "").slice(0, 25), 26) + pad(c.secure ? "yes" : "no", 7) + pad(c.httpOnly ? "yes" : "no", 9) + pad(c.sameSite || "-", 12) + pad(c.hostOnly ? "host" : "domain", 8) + (c.session ? "session" : c.expires ? new Date(c.expires * 1000).toISOString().slice(0, 10) : "?")));
    if (stor.cookies.length > 40) push("    ... and " + (stor.cookies.length - 40) + " more (bundle.json has all).");
  }
  const blocked = net.filter((r) => r.blockedCookies && r.blockedCookies.length);
  if (blocked.length) { push("  Cookies blocked by the browser (name: reasons):"); const seenB = new Set(); blocked.forEach((r) => r.blockedCookies.forEach((b) => { const k = b.dir + b.name + (b.reasons || []).join(); if (seenB.has(k) || seenB.size >= 15) return; seenB.add(k); push("    * [" + b.dir + "] " + b.name + ": " + (b.reasons || []).join(", ")); })); }
  const cc = stor.cookieChangeCounts;
  if (cc && (cc.set || cc.removed)) push("  Cookie changes during the pass: " + cc.set + " set, " + cc.removed + " removed (names: " + Array.from(new Set((stor.cookieChanges || []).map((c) => c.name))).slice(0, 15).join(", ") + ")");
  if (stor.keysWritten && stor.keysWritten.length) push("  Storage writes during the pass: " + (stor.writes || []).length + " (keys: " + stor.keysWritten.slice(0, 15).map((k) => k.area.replace("Storage", "") + ":" + k.key + "x" + k.ops + (k.lastShape ? "/" + k.lastShape : "")).join(", ") + ")");
  const sinv = stor.inventory;
  if (sinv) push("  IndexedDB databases: " + ((sinv.indexedDB || []).join(", ") || "(none)") + "   Cache Storage: " + ((sinv.cacheStorage || []).join(", ") || "(none)") + (sinv.errors && sinv.errors.length ? "   (partial: " + sinv.errors.join("; ") + ")" : ""));
  const sws = stor.serviceWorkers || {};
  if (sws.registrations && sws.registrations.length) push("  Service workers: " + sws.registrations.filter((r) => !r.isDeleted).map((r) => "scope " + ru(r.scopeURL)).join(", ") + (sws.versions && sws.versions.length ? "  scripts: " + Array.from(new Set(sws.versions.map((v) => ru(v.scriptURL)))).slice(0, 5).join(", ") : ""));
  const ac2 = (facts.authContext || { observed: [], inferred: [], mechanisms: [] }) || {};
  if ((ac2.observed && ac2.observed.length) || (ac2.inferred && ac2.inferred.length)) {
    push("  Authentication evidence:");
    (ac2.observed || []).forEach((m) => push("    * OBSERVED: " + m));
    (ac2.inferred || []).forEach((m) => push("    * INFERRED: " + m));
  }

  // ---------------------------- 16. Secret exposure
  section("16. SENSITIVE CREDENTIAL & SECRET EXPOSURE FINDINGS");
  const bodiesStep = stepOf(bundle, primaryLabel, "bodies");
  if (bodiesStep && bodiesStep.status !== "ok") push("  NOTE: response-body capture was '" + bodiesStep.status + "' - some resources were not secret-scanned (see section 2).");
  if (!secrets.length) {
    push("  No credential/secret patterns matched in observed resources.");
    push("  (Absence of a match is NOT proof of absence - see 'Not observed' below.)");
  } else {
    const groups = { confirmed: [], suspected: [], informational: [] };
    secrets.forEach((f) => (groups[f.confidence] || groups.suspected).push(f));
    const render = (title, arr) => {
      push("  " + title + " (" + arr.length + "):");
      if (!arr.length) { push("    (none)"); return; }
      arr.forEach((f) => {
        push("    [" + (SEV_LABEL[f.severity] || f.severity) + "] " + f.label);
        push("        location : " + f.source);
        const others = (f.locations || []).filter((l) => l !== f.source);
        if (others.length) push("        also in  : " + others.slice(0, 3).join(" | ") + (others.length > 3 ? " (+" + (others.length - 3) + " more)" : ""));
        if (f.keyName) push("        key name : " + f.keyName);
        push("        value    : " + f.masked + "   (REDACTED)");
        if (f.context) push("        context  : " + f.context);
        if (f.publicByDesign) push("        note     : public-by-design value; not a leak by itself, but verify restrictions.");
        if (f.note) push("        note     : " + f.note);
        SS.secretExtraLines(f).forEach((l) => push(l));
        push("");
      });
    };
    render("CONFIRMED exposure patterns", groups.confirmed.filter((f) => !f.publicByDesign));
    render("SUSPECTED (verify manually)", groups.suspected);
    render("INFORMATIONAL / public-by-design", groups.informational.concat(groups.confirmed.filter((f) => f.publicByDesign)));
  }
  SS.renderSecretTotals(push, facts.secretStats || null);

  // ---------------------------- 17. Confidence-categorized findings
  section("17. FINDINGS BY CONFIDENCE");
  // Statements come from the summary analyzer (shared with bundle.json).
  const { confirmed, inferred, unverified, unknown } = (facts.summary && facts.summary.lists) || buildSummary(bundle).lists;

  const renderList = (title, arr) => { push("  " + title + ":"); if (!arr.length) { push("    (none)"); } else arr.forEach((x) => push("    - " + x)); push(""); };
  renderList("CONFIRMED (directly observed)", confirmed);
  renderList("INFERRED (reasoned from evidence - verify)", inferred);
  renderList("UNVERIFIED / UNRESOLVED (observed, not confirmed)", unverified);
  renderList("NOT OBSERVED / UNKNOWN", unknown);

  // ---------------------------- 18. Additional discoveries + errors
  section("18. ADDITIONAL DISCOVERIES & SCAN DIAGNOSTICS");
  const dg = auth.diagnostics || {};
  if (dg.issues && dg.issues.length) { push("  Browser-reported issues (Audits):"); dg.issues.slice(0, 15).forEach((i) => push("    * " + pad(i.code, 34) + " x" + i.count)); }
  const cons = dg.console || {};
  if (cons.total) push("  Console messages: " + cons.total + " (" + Object.entries(cons.counts || {}).map(([k, v]) => k + "=" + v).join(", ") + "); texts are secret-scanned, stored truncated.");
  const lg = dg.logs || {};
  if (lg.counts && Object.keys(lg.counts).length) push("  Browser log entries: " + Object.entries(lg.counts).map(([k, v]) => k + "=" + v).join(", "));
  const mu = auth.mutations;
  if (mu && mu.ok) {
    const evs = mu.events || [];
    const first = (k) => evs.find((e) => e.kind === k);
    const fa = evs.find((e) => e.kind === "add" && (e.match || e.cover));
    push("  DOM mutation timeline (isolated-world observer, ms after navigation start): " + evs.length + " event(s)" + (mu.dropped ? " (+" + mu.dropped + " dropped)" : ""));
    if (fa) push("    first wall/overlay insertion at +" + fa.t + " ms: <" + fa.tag + ">" + (fa.match ? " token '" + fa.match + "'" : "") + (fa.cover ? " covers " + fa.cover + "% (z=" + fa.z + ")" : ""));
    if (first("lock")) push("    scroll lock (overflow:hidden on " + first("lock").tag + ") at +" + first("lock").t + " ms");
    if (first("dialog")) push("    modal dialog opened at +" + first("dialog").t + " ms");
    const rm = evs.filter((e) => e.kind === "remove");
    if (rm.length) push("    " + rm.length + " removal(s) of text-bearing subtrees (" + rm.reduce((a, e) => a + (e.chars || 0), 0) + " chars total), first at +" + rm[0].t + " ms");
  } else if (mu) push("  DOM mutation timeline: NOT CAPTURED (observer not readable).");
  const shots = (auth.screenshots || []).filter((x) => x.ok);
  if (shots.length) push("  Screenshots (320 px wide JPEG of the viewport; session passes are off by default and pixelated to 160 px when enabled): " + shots.map((x) => x.when + "=" + x.sha256.slice(0, 12)).join(", ") + " (store/shots/)");
  const shotSkipped = (auth.screenshots || []).filter((x) => !x.ok && x.skipped);
  if (shotSkipped.length) push("  Screenshots not taken for this session pass (off by default for logged-in pages; opt-in: sessionScreenshots).");
  const shotFails = (auth.screenshots || []).filter((x) => !x.ok && !x.skipped);
  if (shotFails.length) push("  Screenshots NOT CAPTURED: " + shotFails.map((x) => x.when + " (" + String(x.error || "unknown").slice(0, 80) + ")").join(", "));
  if (auth.env && auth.env.userAgent) push("  User agent presented: " + auth.env.userAgent);
  if (dom.inlineSourceMaps && dom.inlineSourceMaps.length) push("  Inline sourceMappingURL references: " + dom.inlineSourceMaps.map((m) => (m.startsWith("data:") ? "(inline data: URI)" : ru(m))).join(", "));
  if (dom.errors && dom.errors.length) push("  In-page analyzer non-fatal errors: " + dom.errors.slice(0, 8).join(" | "));
  if (bundle.diagnostics && bundle.diagnostics.length) bundle.diagnostics.forEach((d) => push("  * " + d));
  if (auth.loadError) push("  Primary load error: " + auth.loadError);
  push("");

  // ---------------------------- Part II: security posture (19-32)
  require("./posture-section").renderPosture(section, push, facts.posture || null, bundle.findings || []);
  push("");

  // ---------------------------- Appendices (unnumbered)
  if (o.diff) {
    section("APPENDIX A - CHANGES SINCE THE BASELINE SCAN" + (o.diff.baseline.pinned ? " (pinned baseline)" : " (previous scan of this target)"));
    require("../model/diff").diffLines(o.diff).forEach((l) => push("  " + l));
  }
  {
    const findingsList = bundle.findings || [];
    section("APPENDIX B - FINDINGS WITH EVIDENCE REFERENCES (" + findingsList.length + ")");
    findingsList.forEach((f) => push("  [" + String(f.severity).toUpperCase() + "/" + f.confidence + "] " + f.title + "  " + EV.cite(f.id)));
    section("APPENDIX C - EVIDENCE INDEX (" + EV.index.length + ")");
    EV.index.forEach((e) => push("  E" + e.n + "  [" + (e.pass || "scan") + "] " + e.what + (e.note ? "  (" + e.note + ")" : "")));
  }
  GS.renderGlossary(section, push);
  push("");
  footer();
  push(line("="));
  push("END OF REPORT - " + (net.length) + " requests | " + hosts.size + " hosts | " +
    apiEndpoints.length + " API endpoints | " + fails.length + " confirmed + " + susp.length + " suspected secret findings");
  push("All findings are evidence-based observations from this scan. Nothing is fabricated.");
  push(line("="));

  return model;
}

function renderTxt(model) {
  const out = model.header.slice();
  for (const sec of model.sections) {
    out.push("");
    out.push(sec.title);
    out.push(line("-"));
    out.push(...sec.lines);
  }
  out.push(...model.footer);
  return out.join("\n") + "\n";
}

function buildReport(bundle, opts) { return renderTxt(buildReportModel(bundle, opts)); }

module.exports = { buildReport, buildReportModel, renderTxt, regDomain, classifyThirdParty, payStages, payClassify, tokensOf };
