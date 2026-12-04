"use strict";

// Change radar (v3 M9): a semantic diff of two decodes of the same target.
// Pure. It turns the knowledge-graph and API-contract differences into
// events a person can act on: a new service, a removed operation, a field
// that disappeared from a response, an authentication requirement that
// changed, a new vendor, a price that moved, a new frontend release.
//
// Value-free: subjects are operation keys (templated), field paths whose
// every segment passes publish.mayPublishIdentifier, node keys, and counts.
// Absence is weak evidence: an operation that was not called this time may
// simply not have been exercised, so removals are INFERRED unless the code
// no longer references it either.

const crypto = require("crypto");
const { flattenShape } = require("../protocols/shapes");
const { mayPublishIdentifier } = require("../redact/publish");
const { registrableDomain } = require("../shared/psl");

const SEVERITY = { major: 3, notice: 2, info: 1 };

function opsOf(b) {
  const ops = (b && b.facts && b.facts.api && b.facts.api.operations) || [];
  return new Map(ops.filter((o) => !o.outOfScope).map((o) => [o.key, o]));
}
function nodesOf(b, type) { return ((b && b.graph && b.graph.nodes) || []).filter((n) => n.type === type); }

// Field paths of a response shape, keeping only publishable segments.
function fieldsOf(shape) {
  const out = new Map();
  if (!shape) return out;
  for (const f of flattenShape(shape, { max: 600 })) {
    const segs = String(f.path).replace(/^\$\.?/, "").split(/\.|\[\]|\{\}/).filter(Boolean);
    if (!segs.length || !segs.every((s) => mayPublishIdentifier(s) || /^\[key:/.test(s))) continue;
    out.set(f.path, f.type);
  }
  return out;
}
const enforcementOf = (o) => { const e = (o.auth || []).find((a) => a.scheme === "enforcement"); return e ? e.enforcement : null; };

// Frontend release fingerprint: the first-party scripts' content hashes.
function releaseFingerprint(b) {
  const target = b && b.scan && b.scan.target;
  let reg = null;
  try { reg = registrableDomain(new URL(target).hostname); } catch (e) {}
  const inv = b && b.facts && b.facts.posture && b.facts.posture.baseline && b.facts.posture.baseline.scripts;
  const items = [];
  const push = (url, h) => {
    if (!h) return;
    let host = null; try { host = new URL(url).hostname; } catch (e) { return; }
    if (reg && registrableDomain(host) !== reg) return;
    let p = ""; try { p = new URL(url).pathname; } catch (e) {}
    items.push(host + p + "=" + h);
  };
  if (inv) for (const s of inv) push(s.url, s.sri384 || s.sha256);
  else for (const p of (b && b.passes) || []) for (const r of p.evidence.requests || []) if (r.resourceType === "script") push(r.url, r.bodySri384);
  if (!items.length) return null;
  const uniq = Array.from(new Set(items)).sort();
  return { fingerprint: crypto.createHash("sha256").update(uniq.join("\n")).digest("hex").slice(0, 16), scripts: uniq.length };
}

// history: [{ startedAt, release: { fingerprint } }] oldest first (from
// summary.json files), the current scan last. Cadence is a lower bound: a
// release is only visible when a scan happens to straddle it.
function releaseCadence(history) {
  const h = (history || []).filter((x) => x && x.startedAt && x.release && x.release.fingerprint).sort((a, b) => Date.parse(a.startedAt) - Date.parse(b.startedAt));
  if (h.length < 2) return { scans: h.length, releasesSeen: 0, status: "UNKNOWN", text: "NOT DETERMINED: needs at least two scans of this target." };
  const changes = [];
  for (let i = 1; i < h.length; i++) if (h[i].release.fingerprint !== h[i - 1].release.fingerprint) changes.push(Date.parse(h[i].startedAt));
  const spanDays = (Date.parse(h[h.length - 1].startedAt) - Date.parse(h[0].startedAt)) / 864e5;
  const gaps = [];
  for (let i = 1; i < changes.length; i++) gaps.push((changes[i] - changes[i - 1]) / 864e5);
  gaps.sort((a, b) => a - b);
  const median = gaps.length ? gaps[Math.floor(gaps.length / 2)] : null;
  return {
    scans: h.length, spanDays: Math.round(spanDays * 10) / 10, releasesSeen: changes.length, medianDaysBetween: median == null ? null : Math.round(median * 10) / 10,
    status: changes.length ? "INFERRED" : "UNKNOWN",
    text: changes.length
      ? changes.length + " frontend release(s) seen across " + h.length + " scans over " + (Math.round(spanDays * 10) / 10) + " days" + (median != null ? " (median " + (Math.round(median * 10) / 10) + " days apart)" : "") + "; the real cadence is at least this frequent (releases between scans are invisible)."
      : "No frontend release seen across " + h.length + " scans over " + (Math.round(spanDays * 10) / 10) + " days.",
  };
}

function changeRadar(base, cur, opts) {
  const o = opts || {};
  const E = [];
  const add = (kind, severity, subject, detail, status) => E.push({ kind, severity, subject, detail: detail || null, status: status || "CONFIRMED" });

  // API operations and their contracts.
  const o0 = opsOf(base), o1 = opsOf(cur);
  if (o0.size || o1.size) {
    for (const [k, op] of o1) {
      const prev = o0.get(k);
      if (!prev) { if (!op.codeOnly) add("operation-added", "notice", k, "first observed in this scan", "CONFIRMED"); else add("operation-referenced", "info", k, "newly referenced in code (never called)", "INFERRED"); continue; }
      if (prev.codeOnly && !op.codeOnly) add("operation-activated", "notice", k, "was only referenced in code; now called by the page", "CONFIRMED");
      // Response fields, per status observed in both scans.
      for (const st of Object.keys(op.responses || {})) {
        const a = prev.responses && prev.responses[st], c = op.responses[st];
        if (!a || !c || !a.shape || !c.shape) continue;
        const f0 = fieldsOf(a.shape), f1 = fieldsOf(c.shape);
        const added = Array.from(f1.keys()).filter((p) => !f0.has(p)), removed = Array.from(f0.keys()).filter((p) => !f1.has(p));
        const retyped = Array.from(f1.keys()).filter((p) => f0.has(p) && f0.get(p) !== f1.get(p) && !/union|null/.test(f0.get(p) + f1.get(p)));
        if (added.length) add("fields-added", "notice", k + " -> " + st, added.slice(0, 12).join(", ") + (added.length > 12 ? " (+" + (added.length - 12) + ")" : ""), "CONFIRMED");
        if (removed.length) add("fields-removed", "major", k + " -> " + st, removed.slice(0, 12).join(", ") + (removed.length > 12 ? " (+" + (removed.length - 12) + ")" : "") + " (absent from every sample this time; may be conditional)", "INFERRED");
        if (retyped.length) add("fields-retyped", "major", k + " -> " + st, retyped.slice(0, 8).map((p) => p + ": " + f0.get(p) + " -> " + f1.get(p)).join(", "), "CONFIRMED");
      }
      const e0 = enforcementOf(prev), e1 = enforcementOf(op);
      if (e0 && e1 && e0.label === "CONFIRMED" && e1.label === "CONFIRMED" && e0.required !== e1.required) add("auth-changed", "major", k, e1.required ? "now requires authentication (a guest is denied)" : "no longer requires authentication (a guest is allowed)", "CONFIRMED");
      const s0 = Object.keys(prev.responses || {}).filter((s) => /^5/.test(s)).length, s1 = Object.keys(op.responses || {}).filter((s) => /^5/.test(s)).length;
      if (!s0 && s1) add("errors-appeared", "notice", k, "server errors (5xx) observed this time", "CONFIRMED");
    }
    for (const [k, op] of o0) {
      if (o1.has(k)) continue;
      if (op.codeOnly) { add("operation-unreferenced", "info", k, "no longer referenced in the code that was loaded", "INFERRED"); continue; }
      const stillInCode = Array.from(o1.values()).some((x) => x.codeOnly && x.method === op.method && x.template === op.template);
      add("operation-removed", stillInCode ? "notice" : "major", k, stillInCode ? "not called this time, still referenced in code (likely not exercised)" : "not called this time and not referenced in the loaded code (removed, or not exercised)", "INFERRED");
    }
  }

  // Graph-level changes: services, vendors, technologies, channels, flags, plans.
  const keyed = (b, type) => new Map(nodesOf(b, type).filter((n) => n.label !== "UNKNOWN").map((n) => [n.key, n]));
  const simple = [["Service", "service"], ["Vendor", "vendor"], ["Channel", "channel"], ["Flag", "flag"], ["Entity", "entity"]];
  for (const [type, word] of simple) {
    const a = keyed(base, type), c = keyed(cur, type);
    for (const [key, n] of c) if (!a.has(key)) add(word + "-added", type === "Service" || type === "Entity" ? "notice" : "info", (n.attrs && n.attrs.name) || key, null, n.label === "CONFIRMED" ? "CONFIRMED" : "INFERRED");
    for (const [key, n] of a) if (!c.has(key)) add(word + "-removed", type === "Service" ? "major" : "info", (n.attrs && n.attrs.name) || key, "not observed this time", "INFERRED");
  }
  {
    const a = keyed(base, "Technology"), c = keyed(cur, "Technology");
    for (const [key, n] of c) {
      const p = a.get(key);
      if (!p) add("technology-added", "info", key, n.attrs && n.attrs.version ? "version " + n.attrs.version : null, n.label === "CONFIRMED" ? "CONFIRMED" : "INFERRED");
      else if (p.attrs && n.attrs && p.attrs.version && n.attrs.version && p.attrs.version !== n.attrs.version) add("technology-upgraded", "notice", key, p.attrs.version + " -> " + n.attrs.version, n.label === "CONFIRMED" && p.label === "CONFIRMED" ? "CONFIRMED" : "INFERRED");
    }
    for (const [key] of a) if (!c.has(key)) add("technology-removed", "info", key, "not detected this time", "INFERRED");
  }
  {
    const a = keyed(base, "Plan"), c = keyed(cur, "Plan");
    const price = (n) => n.attrs && n.attrs.amountMinor != null ? n.attrs.amountMinor + " " + (n.attrs.currency || "") + (n.attrs.interval ? "/" + n.attrs.interval : "") : null;
    for (const [key, n] of c) {
      const p = a.get(key);
      if (!p) { add("plan-added", "notice", key, price(n), n.label === "CONFIRMED" ? "CONFIRMED" : "INFERRED"); continue; }
      if (price(p) && price(n) && price(p) !== price(n)) add("price-changed", "major", key, price(p) + " -> " + price(n) + " (a price test if it alternates between scans)", "CONFIRMED");
    }
    for (const [key] of a) if (!c.has(key)) add("plan-removed", "notice", key, "not offered this time", "INFERRED");
  }

  // Frontend release.
  const r0 = releaseFingerprint(base), r1 = releaseFingerprint(cur);
  if (r0 && r1 && r0.fingerprint !== r1.fingerprint) add("release", "notice", "frontend", "first-party script content changed (" + r0.scripts + " -> " + r1.scripts + " scripts)", "CONFIRMED");

  E.sort((x, y) => (SEVERITY[y.severity] - SEVERITY[x.severity]) || x.kind.localeCompare(y.kind) || x.subject.localeCompare(y.subject));
  const counts = E.reduce((m, e) => { m[e.severity] = (m[e.severity] || 0) + 1; return m; }, {});
  const cadence = o.history ? releaseCadence(o.history.concat(r1 && cur.scan ? [{ startedAt: cur.scan.startedAt, release: r1 }] : [])) : null;
  return { schema: "rs.radar/1", total: E.length, counts, events: E.slice(0, 300), truncated: E.length > 300, release: { baseline: r0, current: r1 }, cadence };
}

function radarLines(r) {
  if (!r) return [];
  const L = ["Change radar: " + r.total + " semantic change(s)" + (r.total ? " (" + ["major", "notice", "info"].filter((s) => r.counts[s]).map((s) => r.counts[s] + " " + s).join(", ") + ")" : "")];
  for (const e of r.events.slice(0, 25)) L.push("  [" + e.severity.toUpperCase() + (e.status !== "CONFIRMED" ? "/" + e.status : "") + "] " + e.kind + ": " + e.subject + (e.detail ? " - " + e.detail : ""));
  if (r.events.length > 25) L.push("  ... " + (r.total - 25) + " more in diff.json");
  if (r.cadence) L.push("Release cadence [" + r.cadence.status + "]: " + r.cadence.text);
  return L;
}

module.exports = { changeRadar, radarLines, releaseFingerprint, releaseCadence, fieldsOf };
