"use strict";

// Offline HTML report: the same report model as the .txt (so formats agree),
// every string HTML-escaped, collapsible sections, and a filterable findings
// table. The page carries its own CSP: default-src 'none' plus SHA-256
// hashes for the single inline style and script - nothing else can run or
// load, even if a value slipped through escaping.

const crypto = require("crypto");
const { reportEvidenceIndex } = require("./evidence-index");

const esc = (s) => String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const sha = (s) => "'sha256-" + crypto.createHash("sha256").update(s, "utf-8").digest("base64") + "'";

const STYLE = `:root{color-scheme:light dark;--bg:#fff;--fg:#1d1d1f;--mut:#6e6e73;--line:#d2d2d7;--crit:#b00020;--high:#d9480f;--med:#b7791f;--low:#2b6cb0;--info:#4a5568}
@media (prefers-color-scheme:dark){:root{--bg:#121214;--fg:#e8e8ea;--mut:#9a9aa0;--line:#38383d}}
body{background:var(--bg);color:var(--fg);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;margin:0 auto;max-width:1100px;padding:16px}
h1{font-size:20px;margin:0 0 4px}pre{white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;margin:6px 0}
details{border:1px solid var(--line);border-radius:6px;margin:8px 0;padding:6px 10px}summary{cursor:pointer;font-weight:600}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top}
.sev{font-weight:700;text-transform:uppercase;font-size:11px}.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}.info{color:var(--info)}
.mut{color:var(--mut)}input,select{font:inherit;padding:3px 6px;margin-right:6px}
.plain{font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;white-space:pre-wrap}
.answer{border-color:#1d4ed8}.answer>summary{font-size:16px}a.ev{text-decoration:none}a.ev:hover{text-decoration:underline}
details.expert{border-style:dashed}details.expert>summary{font-size:15px}`;

const SCRIPT = `(function(){function op(){var t=location.hash&&document.getElementById(location.hash.slice(1));for(var n=t;n;n=n.parentElement)if(n.tagName==="DETAILS")n.open=true;if(t)t.scrollIntoView();}window.addEventListener("hashchange",op);op();var q=document.getElementById("q"),s=document.getElementById("s"),c=document.getElementById("c");function f(){var t=(q.value||"").toLowerCase(),sv=s.value,cf=c.value;var rows=document.querySelectorAll("#findings tbody tr");for(var i=0;i<rows.length;i++){var r=rows[i];var ok=(!t||r.textContent.toLowerCase().indexOf(t)!==-1)&&(!sv||r.getAttribute("data-sev")===sv)&&(!cf||r.getAttribute("data-conf")===cf);r.style.display=ok?"":"none";}}q.addEventListener("input",f);s.addEventListener("change",f);c.addEventListener("change",f);})();`;

function renderHtml(model, bundle, opts) {
  const o = opts || {};
  const ev = reportEvidenceIndex(bundle);
  const csp = "default-src 'none'; style-src " + sha(STYLE) + "; script-src " + sha(SCRIPT) + "; img-src 'none'; base-uri 'none'; form-action 'none'";
  const out = [];
  out.push("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
  out.push("<meta http-equiv=\"Content-Security-Policy\" content=\"" + esc(csp) + "\">");
  out.push("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\">");
  out.push("<title>" + esc(model.title || "Paywall map") + "</title><style>" + STYLE + "</style></head><body>");
  // Evidence references become links to the evidence index rows.
  const link = (t) => esc(t).replace(/\[(E\d+(?:,E\d+)*)\]/g, (m, ns) => "[" + ns.split(",").map((n) => "<a class=\"ev\" href=\"#" + n + "\">" + n + "</a>").join(",") + "]");
  out.push("<h1>" + esc(model.title) + "</h1>");
  const headerLines = model.header.join("\n").split("\n").filter((l) => !/^=+$/.test(l) && l.trim() !== model.title).map((l) => l.replace(/^(\s*[A-Z][^:]{0,30}:)\s{2,}/, "$1 "));
  out.push("<pre class=\"plain\">" + esc(headerLines.join("\n")) + "</pre>");
  const plain = model.sections.filter((x) => x.kind === "answer");
  const expert = model.sections.filter((x) => x.kind === "expert");
  const glossary = model.sections.filter((x) => x.kind === "glossary");
  for (const s of plain) out.push("<details open class=\"answer\"><summary>" + esc(s.title) + "</summary><pre class=\"plain\">" + link(s.lines.join("\n")) + "</pre></details>");
  // Expert detail: findings, technical sections, changes, evidence index.
  out.push("<details class=\"expert\" id=\"expert\"><summary>Expert detail (technical; every term is explained in the glossary below)</summary>");
  out.push("<details><summary>Findings (" + (bundle.findings || []).length + ")</summary>");
  out.push("<p><input id=\"q\" placeholder=\"filter text\" aria-label=\"filter\"><select id=\"s\" aria-label=\"severity\"><option value=\"\">all severities</option>" + ["critical", "high", "medium", "low", "info"].map((x) => "<option>" + x + "</option>").join("") + "</select><select id=\"c\" aria-label=\"confidence\"><option value=\"\">all confidence</option>" + ["confirmed", "inferred", "unverified", "unknown"].map((x) => "<option>" + x + "</option>").join("") + "</select></p>");
  out.push("<table id=\"findings\"><thead><tr><th>Severity</th><th>Confidence</th><th>Category</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>");
  for (const f of bundle.findings || []) out.push("<tr data-sev=\"" + esc(f.severity) + "\" data-conf=\"" + esc(f.confidence) + "\"><td class=\"sev " + esc(f.severity) + "\">" + esc(f.severity) + "</td><td>" + esc(f.confidence) + "</td><td>" + esc(f.category) + "</td><td>" + esc(f.title) + (f.detail ? "<br><span class=\"mut\">" + esc(f.detail) + "</span>" : "") + "</td><td>" + link(ev.cite(f.id)) + "</td></tr>");
  out.push("</tbody></table></details>");
  for (const s of expert) out.push("<details><summary>" + esc(s.title) + "</summary><pre>" + link(s.lines.join("\n")) + "</pre></details>");
  if (o.diff) out.push("<details><summary>Changes since the baseline scan</summary><pre>" + esc(o.diffText || JSON.stringify(o.diff, null, 1)) + "</pre></details>");
  out.push("<details id=\"evidence\"><summary>Evidence index (" + ev.index.length + ")</summary><table><thead><tr><th>#</th><th>Pass</th><th>Evidence</th></tr></thead><tbody>");
  for (const e of ev.index) out.push("<tr id=\"E" + e.n + "\"><td>E" + e.n + "</td><td>" + esc(e.pass || "scan") + "</td><td>" + esc(e.what) + (e.note ? " <span class=\"mut\">(" + esc(e.note) + ")</span>" : "") + "</td></tr>");
  out.push("</tbody></table></details>");
  out.push("</details>");
  for (const s of glossary) out.push("<details><summary>" + esc(s.title) + "</summary><pre class=\"plain\">" + esc(s.lines.join("\n")) + "</pre></details>");
  out.push("<pre class=\"mut\">" + esc(model.footer.join("\n")) + "</pre>");
  out.push("<script>" + SCRIPT + "</script></body></html>");
  return out.join("\n");
}

module.exports = { renderHtml, esc, STYLE, SCRIPT };
