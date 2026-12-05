"use strict";

// The all-in-one results file (results.html): one self-contained page that
// holds everything a scan found, to download and open anywhere:
//
//   the answer (labelled), the paywall flow page by page per state, every
//   paywall endpoint with its status (called / named only in code /
//   payment provider), payment services, coverage numbers, how the gate
//   works step by step, what could not be checked, the next step, the full
//   text report (with the evidence index), and the machine-readable data
//   embedded as JSON (id "rs-data").
//
// No script runs in it (strict CSP; the JSON block is data only), no
// external resource is loaded. It is built from the same value-free facts
// as every other output and written through the leak guard.

const crypto = require("crypto");
const { esc } = require("./html");
const { flowPlain, coveragePlain } = require("../analyzers/gate/flow");

const LABEL = { CONFIRMED: "Confirmed", INFERRED: "Likely", UNKNOWN: "Not determined", CONTRADICTED: "Contradicted" };
const STYLE = `:root{--fg:#111827;--mut:#6b7280;--line:#e5e7eb;--bg:#fff;--acc:#1d4ed8;--ok:#047857;--warn:#b45309;--no:#6b7280}
*{box-sizing:border-box}body{margin:0 auto;max-width:1100px;padding:28px 22px 60px;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;color:var(--fg);background:var(--bg)}
h1{font-size:24px;margin:0 0 4px}h2{font-size:19px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--line)}h3{font-size:16px;margin:20px 0 6px}
.meta{color:var(--mut);font-size:13px}.note{background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;padding:10px 14px;margin:16px 0}
dl.card dt{font-weight:600;margin-top:14px}dl.card dd{margin:4px 0 0 0}
.chip{display:inline-block;font-size:12px;font-weight:700;border-radius:999px;padding:1px 9px;margin-right:6px;vertical-align:1px}
.c-confirmed{background:#d1fae5;color:var(--ok)}.c-inferred{background:#fef3c7;color:var(--warn)}.c-unknown{background:#f3f4f6;color:var(--no)}
ol.flow{padding-left:22px}ol.flow li{margin:6px 0}.reqs{color:#374151;font-size:13px;margin-top:2px}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}th,td{border-bottom:1px solid var(--line);padding:5px 6px;text-align:left;vertical-align:top}th{background:#f9fafb;position:sticky;top:0}
td.mono,code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;overflow-wrap:anywhere}td.nw{white-space:nowrap}
.called{color:var(--ok);font-weight:600}.codeonly{color:var(--warn);font-weight:600}.vendor{color:var(--acc);font-weight:600}
ul.cov li{margin:5px 0}details{margin:12px 0;border:1px solid var(--line);border-radius:8px;padding:8px 12px}summary{cursor:pointer;font-weight:600}
pre{white-space:pre-wrap;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin:8px 0 0}
.stage{margin:3px 0}.stage b{display:inline-block;min-width:150px}.mut{color:var(--mut)}
@media print{details{border:none}details>*{display:block}th{position:static}}`;

const sha = (s) => "'sha256-" + crypto.createHash("sha256").update(s).digest("base64") + "'";
const chip = (status) => "<span class=\"chip c-" + esc(String(status || "UNKNOWN").toLowerCase()) + "\">" + esc(LABEL[status] || status) + "</span>";
const fmtStatus = (sbs) => Object.entries(sbs || {}).map(([k, v]) => k + " " + (v || []).filter((x) => x != null).join("/")).join(", ");

// The data embedded at the end: value-free facts only.
function resultsData(bundle) {
  const f = bundle.facts || {};
  const G = f.gate || null;
  const scan = bundle.scan || {};
  return {
    schema: "rs.results/1",
    site: G ? G.site : null, target: scan.target || null, startedAt: scan.startedAt || null, finishedAt: scan.finishedAt || null,
    tool: bundle.tool || null, authorization: scan.authorization ? { host: scan.authorization.host, at: scan.authorization.at, scope: scan.authorization.scope || null } : null,
    states: G ? G.states : [], answer: G ? G.answer : [], gates: G ? G.gates : [], risk: G ? G.risk : [], unchecked: G ? G.unchecked : [], checks: G ? G.checks : [], next: G ? G.next : null,
    flow: G ? G.flow : null,
    operations: (f.api && f.api.operations) || [], apiStats: (f.api && f.api.stats) || null,
    pricing: f.pricing || null,
    findings: (bundle.findings || []).map((x) => ({ id: x.id, rule: x.rule, severity: x.severity, confidence: x.confidence, title: x.title })),
  };
}

function renderResults(bundle, opts) {
  const o = opts || {};
  const G = (bundle.facts && bundle.facts.gate) || null;
  const F = G && G.flow;
  const scan = bundle.scan || {};
  const site = (G && G.site) || (() => { try { return new URL(scan.target).hostname; } catch (e) { return "the site"; } })();
  const data = JSON.stringify(resultsData(bundle)).replace(/</g, "\\u003c").replace(/[\u2028\u2029]/g, (c) => (c === "\u2028" ? "\\u2028" : "\\u2029"));
  const csp = "default-src 'none'; style-src " + sha(STYLE) + "; script-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'";
  const out = [];
  const P = (s) => out.push(s);
  P("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
  P("<meta http-equiv=\"Content-Security-Policy\" content=\"" + esc(csp) + "\">");
  P("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\">");
  P("<title>" + esc("Paywall map - " + site) + "</title><style>" + STYLE + "</style></head><body>");
  P("<h1>Paywall map: " + esc(site) + "</h1>");
  const names = {};
  for (const s of (G && G.states) || []) names[s.label] = s.name || s.label;
  P("<div class=\"meta\">Page: <code>" + esc(scan.target || "") + "</code><br>Scanned: " + esc(String(scan.finishedAt || scan.startedAt || "").replace("T", " ").replace(/\.\d+Z$/, " UTC")) +
    "<br>Looked at it as: " + esc(((G && G.states) || []).map((x) => (x.kind === "guest" ? "a guest" : "your saved login \"" + (x.name || x.label) + "\"")).join(", ") || "-") +
    (scan.authorization ? "<br>Authorization: you confirmed you may test " + esc((scan.authorization.scope && scan.authorization.scope.registrableDomain) || scan.authorization.host) + " (" + esc(String(scan.authorization.at || "").slice(0, 10)) + ")" : "") +
    "<br>Tool: reverse-scanner " + esc((bundle.tool && bundle.tool.version) || "?") + "</div>");
  P("<div class=\"note\">This one file holds everything the scan found: the answer, the paywall flow page by page, every paywall endpoint with its status, the coverage numbers, the full report with its evidence index, and the data (embedded at the end, readable by other tools). No login value, cookie value or personal data is in it. Nothing was bought, and no request found only in the site's code was ever sent.</div>");

  if (!G) {
    P("<h2>The answer</h2><p>Not determined: the gate analysis did not run for this scan.</p>");
  } else {
    // The answer.
    P("<h2>The answer</h2><dl class=\"card\">");
    for (const c of G.answer || []) P("<dt>" + esc(c.question) + "</dt><dd>" + chip(c.status) + esc(String(c.answer).replace(/^Not determined:\s*/, "")) + "</dd>");
    P("</dl><p class=\"meta\">Confirmed = two independent signs, at least one seen directly. Likely = one sign, or indirect signs. Not determined = the reason is given.</p>");

    // The paywall flow.
    P("<h2>The paywall flow</h2>");
    if (F && !F.error) {
      for (const s of F.states || []) {
        P("<h3>" + esc(s.kind === "guest" ? "As a guest" : "With your saved login \"" + (names[s.label] || s.label) + "\"") + "</h3><ol class=\"flow\">");
        const e = s.entry;
        const reqs = (calls) => (calls && calls.length ? "<div class=\"reqs\">Paywall requests: " + calls.map((c) => "<code>" + esc(c.method + " " + (c.vendor ? c.host : "") + c.template) + "</code> <span class=\"mut\">(" + esc(c.area) + ", " + esc(c.status == null ? "no answer" : String(c.status)) + ")</span>").join(", ") + "</div>" : "");
        P("<li>Opened <code>" + esc(e.url || "") + "</code>" + (e.finalUrl && e.finalUrl !== e.url ? " &rarr; ended on <code>" + esc(e.finalUrl) + "</code>" + (e.finalCls && e.finalCls !== "other" ? " <span class=\"mut\">(" + esc(e.finalCls) + " page)</span>" : "") : "") + (e.redirects && e.redirects.length ? " <span class=\"mut\">via " + e.redirects.map((r) => esc(r.status + " " + r.url)).join(" &rarr; ") + "</span>" : e.movedInPage ? " <span class=\"mut\">(the page moved itself)</span>" : "") + " <span class=\"mut\">[" + esc(e.status == null ? "-" : e.status) + "]</span>" + reqs(e.calls) + "</li>");
        for (const x of s.steps || []) P("<li><code>" + esc(x.url) + "</code> <span class=\"mut\">(" + esc(x.cls) + " page, linked from " + esc(x.from) + ")</span>" + (x.redirected && x.finalUrl ? " &rarr; <code>" + esc(x.finalUrl) + "</code>" : "") + " <span class=\"mut\">[" + esc(x.error ? "error: " + x.error : x.status == null ? "-" : x.status) + "]</span>" + reqs(x.calls) + "</li>");
        P("</ol>");
        for (const off of s.offsite || []) P("<p>The flow continues at <code>" + esc(off.host) + "</code>" + (off.payment ? " (a payment provider's hosted " + esc(off.cls === "billing" ? "billing page" : "checkout") + ")" : "") + ": " + (off.via === "redirect" ? "a page sent the browser there; nothing was entered." : "recorded, not opened.") + "</p>");
        if (s.linked == null) P("<p class=\"mut\">The upgrade path was not followed further in this scan.</p>");
      }
    } else P("<p>Not determined" + (F && F.error ? ": " + esc(F.error) : "") + ".</p>");
    if (F && (F.services || []).length) P("<p>Payment services: " + F.services.map((s) => esc(s.name) + " <span class=\"mut\">(" + esc(s.hosts.join(", ")) + ")</span>").join("; ") + "</p>");

    // Every paywall endpoint.
    const eps = (F && F.endpoints) || [];
    P("<h2>All paywall endpoints (" + eps.length + (F && F.endpointsTotal > eps.length ? " of " + F.endpointsTotal : "") + ")</h2>");
    P("<p class=\"meta\"><span class=\"called\">called</span> = made by the site's pages during the scan; <span class=\"codeonly\">code only</span> = named in the site's own code, never called by the tool; <span class=\"vendor\">payment provider</span> = a call to a payment service (integration facts only).</p>");
    if (eps.length) {
      P("<table><thead><tr><th>Status</th><th>Method</th><th>Address</th><th>Area</th><th>Answers (by state)</th><th>Seen on</th><th>Why it counts</th></tr></thead><tbody>");
      for (const e of eps) P("<tr><td class=\"" + (e.vendor ? "vendor" : e.seen === "called" ? "called" : "codeonly") + "\">" + (e.vendor ? "payment provider" : e.seen === "called" ? "called" : "code only") + "</td><td class=\"mono\">" + esc(e.method) + "</td><td class=\"mono\">" + esc(e.host + e.template) + "</td><td>" + esc(e.area) + "</td><td class=\"mono\">" + esc(fmtStatus(e.statusByState)) + "</td><td class=\"nw\">" + (e.pages || []).map(esc).join("<br>") + "</td><td>" + esc(e.why) + (e.fields && e.fields.length > 4 ? "<br><span class=\"mut\">also: " + esc(e.fields.slice(4, 12).join(", ")) + "</span>" : "") + "</td></tr>");
      P("</tbody></table>");
    } else P("<p>No paywall endpoint was seen" + (F ? "" : " (no flow analysis)") + ".</p>");
    if (F && (F.codePages || []).length) P("<p>App pages named in the site's code (listed, never opened): " + F.codePages.map((p) => "<code>" + esc(p.host + p.path) + "</code>").join(", ") + "</p>");

    // Coverage.
    P("<h2>How much we covered</h2><ul class=\"cov\">");
    for (const l of coveragePlain(F)) P("<li>" + esc(l) + "</li>");
    P("</ul>");
    if (F && F.coverage && (F.coverage.capsHit || []).length) P("<details><summary>Limits that were reached (" + F.coverage.capsHit.length + ")</summary><pre>" + esc(F.coverage.capsHit.map((h) => h.pass + ": " + h.name + " (limit " + h.limit + ", " + h.dropped + " not kept)").join("\n")) + "</pre></details>");

    // Gates.
    P("<h2>How the gate works, step by step</h2>");
    if (!(G.gates || []).length) P("<p>No gate was found on this page.</p>");
    for (const g of G.gates || []) {
      P("<h3>" + esc(g.id + ": " + g.typeName + " - " + g.verdict.name) + " " + chip(g.verdict.label) + "</h3>");
      if (g.verdict.plain) P("<p>" + esc(g.verdict.plain) + "</p>");
      if (g.verdict.reason) P("<p class=\"mut\">Why not more certain: " + esc(g.verdict.reason) + "</p>");
      for (const st of g.lifecycle || []) P("<div class=\"stage\"><b>" + esc(st.n + ". " + st.title) + "</b> " + esc(st.plain) + "</div>");
    }
    for (const r of G.risk || []) P("<p>Not the paywall: " + esc(r.plain) + " " + chip(r.label) + "</p>");

    // Could not check, next step.
    P("<h2>What couldn't be checked</h2>");
    P((G.unchecked || []).length ? "<ul>" + G.unchecked.map((u) => "<li>" + esc(u.plain) + "</li>").join("") + "</ul>" : "<p>Everything planned was checked.</p>");
    P("<h2>Next step</h2><p>" + esc((G.next && G.next.plain) || "Nothing more to check.") + "</p>");
    P("<details><summary>The paywall flow in plain words (text)</summary><pre>" + esc(flowPlain(F, names).join("\n")) + "</pre></details>");
  }

  // The full report and the data.
  P("<h2>Full report and evidence</h2>");
  P("<details><summary>The full text report (every section, the evidence index and the glossary)</summary><pre>" + esc(o.reportText || "") + "</pre></details>");
  P("<details><summary>The data in this file (for other tools)</summary><p>The scan's value-free data is embedded at the end of this file as JSON (element id <code>rs-data</code>, schema <code>rs.results/1</code>, " + Math.round(data.length / 1024) + " KB): the answer, the gates, the paywall flow, every endpoint contract, pricing and the findings list.</p></details>");
  P("<script type=\"application/json\" id=\"rs-data\">" + data + "</script>");
  P("</body></html>");
  return out.join("\n");
}

// File name for a download: <site>-paywall-map-<YYYY-MM-DD>.html
function resultsFileName(bundle) {
  const G = (bundle && bundle.facts && bundle.facts.gate) || null;
  let host = G && G.site;
  if (!host) { try { host = new URL(bundle.scan.target).hostname; } catch (e) { host = "site"; } }
  const d = String((bundle && bundle.scan && (bundle.scan.finishedAt || bundle.scan.startedAt)) || new Date().toISOString()).slice(0, 10);
  return String(host).replace(/[^a-z0-9.-]/gi, "_") + "-paywall-map-" + d + ".html";
}

module.exports = { renderResults, resultsData, resultsFileName, STYLE };
