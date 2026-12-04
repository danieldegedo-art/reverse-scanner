"use strict";

// Scan-to-scan diff (pure): baseline bundle vs current bundle of the same
// target. Compares endpoint path templates, scripts and their served-byte
// hashes, security headers and CSP, cookies (names + attributes) and
// findings (new / resolved / persisting). Changes on a payment page are
// tagged for PCI DSS 11.6.1 (change / tamper detection of security-impacting
// headers and payment-page scripts).

const { redactUrl } = require("../redact/mask");

const SEC_HEADERS = ["content-security-policy", "content-security-policy-report-only", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy"];

// Path template through the one canonical normalizer (src/model/ids.js).
// Both sides of a diff are templated at diff time, so baselines written by an
// older version compare correctly.
function template(u) {
  const { templatePath } = require("./ids");
  try { const x = new URL(u); return x.host + templatePath(x.pathname); } catch (e) { return String(u); }
}

function primary(b) { return (b.passes || [])[0] || null; }
function mainDoc(p) { return p ? (p.evidence.requests || []).find((r) => r.isDocument) || null : null; }

function endpoints(b) {
  const s = new Set();
  for (const p of b.passes || []) for (const r of p.evidence.requests || []) if (/^(xhr|fetch|document)$/.test(r.resourceType || "")) s.add((r.method || "GET") + " " + template(r.url));
  return s;
}
function scripts(b) {
  const m = new Map();
  const inv = b.facts && b.facts.posture && b.facts.posture.baseline && b.facts.posture.baseline.scripts;
  if (inv) for (const s of inv) m.set(template(s.url), s.sri384 || s.sha256 || null);
  else for (const p of b.passes || []) for (const r of p.evidence.requests || []) if (r.resourceType === "script") m.set(template(r.url), r.bodySri384 || null);
  return m;
}
function headers(b) {
  const base = b.facts && b.facts.posture && b.facts.posture.baseline && b.facts.posture.baseline.headers;
  if (base) return base;
  const d = mainDoc(primary(b)); const out = {};
  for (const k of SEC_HEADERS) out[k] = d && d.respHeaders ? d.respHeaders[k] || null : null;
  return out;
}
function cookies(b) {
  const m = new Map();
  const jar = (primary(b) && primary(b).evidence.storage && primary(b).evidence.storage.cookies) || [];
  for (const c of jar) m.set(c.name + "@" + c.domain, { secure: !!c.secure, httpOnly: !!c.httpOnly, sameSite: c.sameSite || null, hostOnly: !!c.hostOnly });
  return m;
}

function diffBundles(base, cur, opts) {
  const out = { baseline: { id: base.scan.id, startedAt: base.scan.startedAt }, current: { id: cur.scan.id, startedAt: cur.scan.startedAt }, endpoints: {}, scripts: {}, headers: [], cookies: {}, findings: {}, pci1161: [] };
  const e0 = endpoints(base), e1 = endpoints(cur);
  const addedAll = Array.from(e1).filter((x) => !e0.has(x)), removedAll = Array.from(e0).filter((x) => !e1.has(x));
  // Lists are capped at 100; the totals are always stated (never a silent cut).
  out.endpoints = { added: addedAll.slice(0, 100), removed: removedAll.slice(0, 100), addedTotal: addedAll.length, removedTotal: removedAll.length };
  const s0 = scripts(base), s1 = scripts(cur);
  out.scripts = { added: [], removed: [], changed: [] };
  for (const [k, h] of s1) { if (!s0.has(k)) out.scripts.added.push(k); else if (h && s0.get(k) && h !== s0.get(k)) out.scripts.changed.push({ script: k, before: s0.get(k).slice(0, 24), after: h.slice(0, 24) }); }
  for (const k of s0.keys()) if (!s1.has(k)) out.scripts.removed.push(k);
  const h0 = headers(base), h1 = headers(cur);
  for (const k of SEC_HEADERS) if ((h0[k] || null) !== (h1[k] || null)) out.headers.push({ header: k, before: h0[k] ? String(h0[k]).slice(0, 300) : null, after: h1[k] ? String(h1[k]).slice(0, 300) : null });
  const c0 = cookies(base), c1 = cookies(cur);
  out.cookies = { added: [], removed: [], changed: [] };
  for (const [k, a] of c1) { if (!c0.has(k)) out.cookies.added.push(k); else { const b = c0.get(k); const ch = Object.keys(a).filter((x) => a[x] !== b[x]); if (ch.length) out.cookies.changed.push({ cookie: k, attributes: ch.map((x) => x + ": " + b[x] + " -> " + a[x]) }); } }
  for (const k of c0.keys()) if (!c1.has(k)) out.cookies.removed.push(k);
  const f0 = new Map((base.findings || []).map((f) => [f.id, f])), f1 = new Map((cur.findings || []).map((f) => [f.id, f]));
  const brief = (f) => ({ id: f.id, severity: f.severity, confidence: f.confidence, title: f.title });
  out.findings = { new: Array.from(f1.values()).filter((f) => !f0.has(f.id)).map(brief), resolved: Array.from(f0.values()).filter((f) => !f1.has(f.id)).map(brief), persisting: Array.from(f1.keys()).filter((id) => f0.has(id)).length };
  // Semantic backend diff (knowledge graph): new / removed / relabeled nodes.
  if (base.graph && cur.graph) { const { diffGraphs } = require("./bkg"); out.graph = diffGraphs(base.graph, cur.graph); }
  else out.graph = { unavailable: !base.graph ? "baseline has no knowledge graph (older scan)" : "current scan has no knowledge graph" };
  // Change radar: the semantic events (operations, fields, auth, services,
  // vendors, technologies, plans, releases) and the release cadence.
  out.radar = require("./radar").changeRadar(base, cur, { history: opts && opts.history });
  const pay = !!(cur.facts && cur.facts.posture && cur.facts.posture.pageClass && cur.facts.posture.pageClass.payment.length);
  out.paymentPage = pay;
  if (pay) {
    for (const s of out.scripts.added) out.pci1161.push("payment page: NEW script " + s);
    for (const s of out.scripts.changed) out.pci1161.push("payment page: script content changed " + s.script);
    for (const h of out.headers) out.pci1161.push("payment page: security header changed " + h.header);
  }
  return out;
}

function diffLines(d) {
  if (!d) return [];
  const L = [];
  L.push("Baseline: scan " + d.baseline.id + " (" + d.baseline.startedAt + ")");
  L.push("Findings: " + d.findings.new.length + " new, " + d.findings.resolved.length + " resolved, " + d.findings.persisting + " persisting");
  d.findings.new.slice(0, 15).forEach((f) => L.push("  NEW [" + f.severity + "/" + f.confidence + "] " + f.title));
  d.findings.resolved.slice(0, 15).forEach((f) => L.push("  RESOLVED [" + f.severity + "] " + f.title));
  const at = d.endpoints.addedTotal != null ? d.endpoints.addedTotal : d.endpoints.added.length, rt = d.endpoints.removedTotal != null ? d.endpoints.removedTotal : d.endpoints.removed.length;
  L.push("Endpoints (path templates): +" + at + " / -" + rt + (at > d.endpoints.added.length || rt > d.endpoints.removed.length ? " (lists capped at 100 in diff.json)" : ""));
  if (d.saltRotated) L.push("NOTE: the fingerprint salt was rotated since the baseline: secret-finding IDs are not comparable (all show as new/resolved).");
  d.endpoints.added.slice(0, 10).forEach((e) => L.push("  + " + redactUrl(e)));
  d.endpoints.removed.slice(0, 10).forEach((e) => L.push("  - " + redactUrl(e)));
  if (d.graph && d.graph.nodes) {
    const g = d.graph.nodes;
    const byType = (arr) => Object.entries(arr.reduce((m, n) => { m[n.type] = (m[n.type] || 0) + 1; return m; }, {})).map(([k, v]) => k + " " + v).join(", ");
    L.push("Backend graph: +" + g.added.length + " node(s)" + (g.added.length ? " (" + byType(g.added) + ")" : "") + " / -" + g.removed.length + (g.removed.length ? " (" + byType(g.removed) + ")" : "") + " / " + g.relabeled.length + " relabeled");
    g.added.filter((n) => /^(Endpoint|Schema|Service|Channel|Technology|Vendor)$/.test(n.type)).slice(0, 8).forEach((n) => L.push("  + " + redactUrl(n.id)));
    g.removed.filter((n) => /^(Endpoint|Schema|Service|Channel|Technology|Vendor)$/.test(n.type)).slice(0, 8).forEach((n) => L.push("  - " + redactUrl(n.id)));
  } else if (d.graph && d.graph.unavailable) L.push("Backend graph: not compared (" + d.graph.unavailable + ")");
  if (d.radar) L.push(...require("./radar").radarLines(d.radar));
  L.push("Scripts: +" + d.scripts.added.length + " / -" + d.scripts.removed.length + " / changed content " + d.scripts.changed.length);
  d.scripts.changed.slice(0, 10).forEach((s) => L.push("  ~ " + s.script + " (" + s.before + "... -> " + s.after + "...)"));
  L.push("Security headers changed: " + (d.headers.map((h) => h.header).join(", ") || "none"));
  L.push("Cookies: +" + d.cookies.added.length + " / -" + d.cookies.removed.length + " / attributes changed " + d.cookies.changed.length);
  d.cookies.changed.slice(0, 8).forEach((c) => L.push("  ~ " + c.cookie + ": " + c.attributes.join(", ")));
  if (d.pci1161.length) { L.push("PCI DSS 11.6.1 (payment page changes):"); d.pci1161.slice(0, 20).forEach((x) => L.push("  * " + x)); }
  return L;
}

module.exports = { diffBundles, diffLines, template, SEC_HEADERS };
