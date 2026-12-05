"use strict";

// Machine-readable and summary outputs built from the bundle:
//   renderMarkdown  short Markdown summary (scores, paywall verdict, top findings)
//   renderSarif     SARIF 2.1.0 (one rule per finding rule, results with levels)
//   renderHar       HAR 1.2 per pass, values redacted (no bodies)
// Everything is built from already-redacted evidence; the writer still runs
// the leak guard over every file.

const { buildEvidenceIndex } = require("./evidence-index");
const { redactUrl } = require("../redact/mask");

const mdEsc = (s) => String(s == null ? "" : s).replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/[<>]/g, (c) => (c === "<" ? "&lt;" : "&gt;"));

function renderMarkdown(bundle, opts) {
  const o = opts || {};
  const f = bundle.facts || {};
  const ev = require("./evidence-index").reportEvidenceIndex(bundle);
  const L = [];
  const G = f.gate || null;
  const LB = require("./gate-section").LABEL;
  L.push("# Paywall map - " + mdEsc((G && G.site) || bundle.scan.target));
  L.push("");
  if (G) {
    L.push("## The answer"); L.push("");
    for (const c of G.answer || []) L.push("- **" + mdEsc(c.question) + "** " + mdEsc(LB[c.status] || c.status) + ": " + mdEsc(String(c.answer).replace(/^Not determined:\s*/, "")) + " " + ev.cite("answer:" + c.key).replace(/^\[no evidence: NOT DETERMINED\]$/, ""));
    const g = (G.gates || [])[0];
    if (g) {
      L.push(""); L.push("## How the gate works, step by step"); L.push(""); L.push("| Stage | Seen? | What happened |"); L.push("|---|---|---|");
      for (const s of g.lifecycle || []) L.push("| " + s.n + ". " + mdEsc(s.title) + " | " + mdEsc(s.status) + " | " + mdEsc(s.plain) + " |");
    }
    L.push(""); L.push("**Next step:** " + mdEsc((G.next && G.next.plain) || "Nothing more to check.")); L.push("");
    L.push("## Expert detail"); L.push("");
  }
  L.push("- **Page:** " + mdEsc(bundle.scan.target));
  L.push("- **Started:** " + mdEsc(bundle.scan.startedAt) + "  **Profile:** " + mdEsc(bundle.scan.profile) + "  **States:** " + (bundle.passes || []).map((p) => mdEsc(p.label)).join(", "));
  if (bundle.scan.cancelled) L.push("- **SCAN CANCELLED - partial results**");
  if (f.posture) {
    L.push("- **Header grade (legacy Observatory table):** " + mdEsc(f.posture.grade.grade) + (f.posture.grade.score != null ? " (" + f.posture.grade.score + ")" : ""));
    L.push("- **Risk rating (all findings):** " + mdEsc(f.posture.risk.rating) + " (" + f.posture.risk.points + " points)");
  }
  const counts = {}; for (const x of bundle.findings || []) counts[x.severity] = (counts[x.severity] || 0) + 1;
  L.push("- **Findings:** " + ["critical", "high", "medium", "low", "info"].map((s) => s + " " + (counts[s] || 0)).join(", "));
  if (f.paywall && f.paywall.claims) {
    L.push(""); L.push("## Paywall verdict"); L.push(""); L.push("| Claim | Status | Value |"); L.push("|---|---|---|");
    for (const c of f.paywall.claims) L.push("| " + mdEsc(c.id + " " + c.title) + " | " + mdEsc(c.status) + " | " + mdEsc(c.value || c.reason || "NOT DETERMINED") + " |");
  }
  const top = (bundle.findings || []).filter((x) => x.confidence !== "unknown").slice(0, o.top || 25);
  L.push(""); L.push("## Top findings"); L.push(""); L.push("| Severity | Confidence | Finding | Evidence |"); L.push("|---|---|---|---|");
  for (const x of top) L.push("| " + x.severity + " | " + x.confidence + " | " + mdEsc(x.title) + " | " + ev.cite(x.id) + " |");
  const unk = (bundle.findings || []).filter((x) => x.confidence === "unknown");
  if (unk.length) { L.push(""); L.push("## NOT DETERMINED (" + unk.length + ")"); L.push(""); for (const x of unk.slice(0, 20)) L.push("- " + mdEsc(x.title)); }
  if (o.diffSummary) { L.push(""); L.push("## Changes since the baseline scan"); L.push(""); for (const l of o.diffSummary) L.push("- " + mdEsc(l)); }
  if (f.posture && f.posture.notTested) { L.push(""); L.push("## Not tested (observe-only by design)"); L.push(""); for (const t of f.posture.notTested) L.push("- " + mdEsc(t)); }
  L.push(""); L.push("_Every finding cites evidence (E-numbers refer to the evidence index in report.html / report.txt). Nothing is fabricated; secrets are masked._");
  return L.join("\n") + "\n";
}

const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };
function renderSarif(bundle, toolVersion) {
  const ev = buildEvidenceIndex(bundle);
  const rules = new Map();
  for (const f of bundle.findings || []) if (!rules.has(f.rule)) rules.set(f.rule, { id: f.rule, name: f.rule.replace(/[^A-Za-z0-9]+/g, "_"), shortDescription: { text: f.rule }, properties: { category: f.category, tags: [f.category] } });
  const ruleIds = Array.from(rules.keys());
  const results = (bundle.findings || []).map((f) => {
    const loc = (f.evidence || []).find((e) => e && e.t === "req");
    const idx = ev.byFinding.get(f.id) || [];
    const firstReq = loc ? (() => { for (const p of bundle.passes || []) { if (p.label !== loc.pass) continue; const r = (p.evidence.requests || []).find((x) => x.requestId === loc.id); if (r) return r; } return null; })() : null;
    return {
      ruleId: f.rule, ruleIndex: ruleIds.indexOf(f.rule), level: f.confidence === "unknown" ? "none" : LEVEL[f.severity] || "note",
      kind: f.confidence === "unknown" ? "notApplicable" : "fail",
      message: { text: f.title + (f.detail ? " - " + f.detail : "") },
      locations: firstReq ? [{ physicalLocation: { artifactLocation: { uri: redactUrl(firstReq.url) } } }] : [{ physicalLocation: { artifactLocation: { uri: redactUrl(bundle.scan.target || "") } } }],
      partialFingerprints: { "reverseScanner/v1": f.id },
      properties: { severity: f.severity, confidence: f.confidence, category: f.category, tags: f.tags || [], refs: f.refs || [], evidence: idx.map((n) => "E" + n), passes: f.passes || [] },
    };
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "reverse-scanner", version: String(toolVersion || (bundle.tool && bundle.tool.version) || "0"), informationUri: "https://github.com/danieldegedo-art/reverse-scanner", rules: Array.from(rules.values()) } },
      invocations: [{ executionSuccessful: !bundle.scan.cancelled, startTimeUtc: bundle.scan.startedAt || undefined, endTimeUtc: bundle.scan.finishedAt || undefined }],
      properties: { target: redactUrl(bundle.scan.target || ""), profile: bundle.scan.profile, observeOnly: true, evidenceIndex: ev.index.map((e) => ({ id: "E" + e.n, what: e.what })) },
      results,
    }],
  };
}

const HAR_HEADER_LIMIT = 80;
function harHeaders(h) { return Object.keys(h || {}).slice(0, HAR_HEADER_LIMIT).map((k) => ({ name: k, value: String(h[k]).slice(0, 2000) })); }
// HAR 1.2 timings from CDP ResourceTiming (ms offsets from requestTime);
// -1 = not applicable, as the spec requires. Without timing: wait = total.
function harTimings(r, total) {
  const t = r.timing;
  if (!t || typeof t.requestTime !== "number") return { send: 0, wait: total, receive: 0 };
  const span = (a, b) => (typeof t[a] === "number" && typeof t[b] === "number" && t[a] >= 0 && t[b] >= 0 ? Math.max(0, t[b] - t[a]) : -1);
  const dns = span("dnsStart", "dnsEnd"), connect = span("connectStart", "connectEnd"), ssl = span("sslStart", "sslEnd");
  const send = Math.max(0, span("sendStart", "sendEnd"));
  const wait = Math.max(0, typeof t.receiveHeadersEnd === "number" && typeof t.sendEnd === "number" ? t.receiveHeadersEnd - t.sendEnd : 0);
  const receive = Math.max(0, total - (typeof t.receiveHeadersEnd === "number" ? t.receiveHeadersEnd : 0));
  return { blocked: -1, dns, connect, ssl, send, wait, receive };
}

function renderHar(pass, bundle) {
  const t0 = Date.parse(bundle.scan.startedAt || "") || 0;
  const entries = (pass.evidence.requests || []).filter((r) => /^https?:/.test(r.url || "")).map((r) => {
    let qs = []; try { const u = new URL(r.url); qs = Array.from(u.searchParams.entries()).slice(0, 40).map(([name, value]) => ({ name, value })); } catch (e) {}
    const started = r.tStart || t0;
    const time = r.tStart && r.tEnd ? Math.max(0, r.tEnd - r.tStart) : 0;
    return {
      startedDateTime: new Date(started).toISOString(), time,
      request: { method: r.method || "GET", url: redactUrl(r.url), httpVersion: r.protocol || "unknown", cookies: (r.cookiesSent || []).map((n) => ({ name: n, value: "[REDACTED]" })), headers: harHeaders(r.reqHeaders), queryString: qs, headersSize: -1, bodySize: r.postDataLength != null ? r.postDataLength : -1, postData: r.postKeys && r.postKeys.length ? { mimeType: r.postBodyType || "", params: r.postKeys.map((k) => ({ name: k, value: "[REDACTED]" })) } : undefined },
      response: { status: r.status || 0, statusText: r.statusText || "", httpVersion: r.protocol || "unknown", cookies: [], headers: harHeaders(r.respHeaders), content: { size: r.bodySize || 0, mimeType: r.mimeType || "", comment: r.bodyCaptured ? "body captured (" + (r.bodySha256 ? "sha256 " + r.bodySha256 : "keyed hash only") + "); not included" : String(r.bodyStatus || "body not captured") }, redirectURL: "", headersSize: -1, bodySize: r.sizeBytes != null ? r.sizeBytes : -1 },
      cache: {}, timings: harTimings(r, time),
      serverIPAddress: r.remoteIPAddress || undefined, _resourceType: r.resourceType, _fromCache: !!r.fromCache, _initiator: r.initiator ? r.initiator.type : undefined,
    };
  });
  return { log: { version: "1.2", creator: { name: "reverse-scanner", version: String((bundle.tool && bundle.tool.version) || "0") }, pages: [{ startedDateTime: new Date(t0).toISOString(), id: pass.label, title: redactUrl(pass.evidence.requestedUrl || bundle.scan.target || ""), pageTimings: {} }], entries: entries.map((e) => Object.assign(e, { pageref: pass.label })), comment: "Values redacted (secrets, tokens, cookie values, post values); response bodies are not included." } };
}

module.exports = { renderMarkdown, renderSarif, renderHar };
