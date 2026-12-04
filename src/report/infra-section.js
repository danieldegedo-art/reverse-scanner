"use strict";

// Report section 7A: infrastructure, edge, providers, tech stack and service
// boundaries (v3 M7), from facts.infra. Labels follow the engine rules
// (CONFIRMED needs two independent signal classes); service membership is
// always INFERRED. Nothing here is a value: vendors, POP codes, cities,
// header names, signature ids and counts only.

const TITLE = "7A. INFRASTRUCTURE, EDGE, PROVIDERS & TECH STACK (decoded headers, published ranges, behaviour)";
const pct = (x) => Math.round((x || 0) * 100) + "%";

function popText(p) { return p.vendor + " " + p.code + (p.city ? " (" + p.city + (p.country ? ", " + p.country : "") + ")" : "") + (p.role && p.role !== "edge" ? " [" + p.role + "]" : ""); }

function renderInfra(section, push, I) {
  section(TITLE);
  if (!I) { push("  NOT DETERMINED (the infrastructure analyzer did not run)."); return; }
  const hosts = I.hosts || [];
  if (!hosts.length) { push("  NOT DETERMINED: no HTTP(S) requests were captured."); return; }

  push("  Edge / CDN and hosting per host (first-party first):");
  for (const h of hosts.slice(0, 14)) {
    const parts = [];
    if (h.edge.length) parts.push("edge=" + h.edge.map((e) => e.vendor + " " + pct(e.share)).join(", "));
    if (h.pops.length) parts.push("POP " + h.pops.slice(0, 3).map(popText).join(", "));
    if (h.gateways.length) parts.push("gateway=" + h.gateways.map((g) => g.gateway).join(", "));
    const cache = Object.entries(h.cache || {});
    if (cache.length) parts.push("cache " + cache.map(([k, n]) => k + " " + n).join("/"));
    const p = h.provider;
    if (p) parts.push("provider " + (p.label === "UNKNOWN" ? "UNKNOWN (" + p.reason + ")" : p.label + " " + p.name + (p.service ? " " + p.service : "") + (p.region ? " " + p.region : "") + (p.city ? " (" + p.city + ")" : "")));
    push("    * " + h.host + (h.firstParty ? " [1P] " : " [3P] ") + h.requests + " req" + (parts.length ? "  " + parts.join("; ") : "  no edge / provider signals"));
    if (p && p.reason && p.label !== "UNKNOWN") push("        note: " + p.reason);
    const tm = Object.entries(h.timing || {}).map(([k, v]) => k + " p50=" + v.p50 + " (n=" + v.n + ")");
    if (tm.length) push("        latency headers: " + tm.join(", "));
    if (h.serverTiming.length) push("        Server-Timing: " + h.serverTiming.map((m) => m.name + (m.p50 != null ? " p50=" + m.p50 + "ms" : "") + " x" + m.n).join(", "));
    if (h.traces.length) push("        tracing: " + h.traces.map((t) => t.h + "(" + t.shape + (t.sampled ? ", sampled " + t.sampled + "/" + t.n : "") + (t.months ? ", " + Object.keys(t.months).join("/") : "") + (t.vendors ? ", " + t.vendors.join("+") : "") + (t.environment ? ", env=" + t.environment : "") + ")").join(", "));
    if (h.etag.length) push("        ETag format: " + h.etag.map((e) => e.family + " x" + e.n).join(", ") + (h.etagMtimeMonths ? "  file mtimes " + Object.entries(h.etagMtimeMonths).map(([m, n]) => m + " x" + n).join(", ") : ""));
  }
  if (hosts.length > 14) push("    ... and " + (hosts.length - 14) + " more host(s)");
  const ds = I.datasets && I.datasets.ipranges;
  // Dataset age is printed only when an attribution rests on it (keeps the
  // report independent of the day it is generated otherwise).
  const ranged = hosts.some((h) => h.provider && (h.provider.signals || []).some((x) => x.cls === "ip-range"));
  if (ds && !ranged) push("  Provider data: no server address fell inside a vendored provider range" + (ds.available ? "" : " (range table NOT AVAILABLE: " + ds.note + ")") + ".");
  else if (ds) push("  Provider data: " + (ds.available ? ds.sources + " published range source(s), fetched " + ds.oldestFetch + (ds.ageDays != null ? " (" + ds.ageDays + " days before this scan" + (ds.stale ? ", STALE: attributions downgraded one level" : "") + ")" : "") : "NOT AVAILABLE (" + ds.note + ")") + ". CONFIRMED needs the address in a published range plus a second class (hostname, edge header or certificate).");

  push("  Tech stack (rs.techrules/1; CONFIRMED needs two independent signal classes, one of them network-observed):");
  const stack = I.stack || [];
  if (!stack.length) push("    NOT DETERMINED: no technology reached INFERRED.");
  for (const t of stack.slice(0, 30)) {
    const cls = Object.entries(t.classes || {}).map(([k, c]) => k + ":" + c.signals.slice(0, 2).join("|")).join("  ");
    push("    * [" + t.label + "] " + t.tech + (t.versions && t.versions.length ? " " + t.versions.join("/") : "") + (t.layer ? "  (" + t.layer + ")" : "") + (cls ? "  " + cls : "") + (t.impliedBy ? "  implied by " + t.impliedBy.join(", ") : "") + (t.contradicts ? "  conflicts with " + t.contradicts.join(", ") : ""));
  }
  if (stack.length > 30) push("    ... and " + (stack.length - 30) + " more");
  const sc = I.stackCounts || {};
  if (sc.candidate) push("    (" + sc.candidate + " single weak signal(s) not listed: UNKNOWN)");
  if (sc.excludedSecurity) push("    (" + sc.excludedSecurity + " security / bot-management vendor(s) are reported with the security posture)");
  const body = I.body || {};
  const bl = [];
  if (Object.keys(body.dateStyles || {}).length) bl.push("date styles " + Object.entries(body.dateStyles).map(([k, n]) => k + " x" + n).join(", "));
  if (Object.keys(body.errorEnvelopes || {}).length) bl.push("error envelopes " + Object.entries(body.errorEnvelopes).map(([k, n]) => k + " x" + n).join(", "));
  if (Object.keys(body.errorPages || {}).length) bl.push("default error pages " + Object.entries(body.errorPages).map(([k, n]) => k + " x" + n).join(", "));
  if (bl.length) push("  Behavioural signals: " + bl.join("; "));

  push("  Service boundaries (endpoint clustering, average linkage at tau=" + ((I.stats && I.stats.tau) || 0.55) + "; membership INFERRED):");
  const svcs = I.services || [];
  if (!svcs.length) push("    NOT DETERMINED: no first-party API endpoints were observed.");
  for (const s of svcs.slice(0, 20)) {
    const edge = s.layers.edge.map((e) => e.name + (e.shared ? " (shared)" : "")).join(", ");
    const gw = s.layers.gateway.map((g) => g.name + (g.shared ? " (shared)" : "")).join(", ");
    const rt = s.layers.origin.map((r) => r.tech + " " + r.label).join(", ");
    push("    " + s.id + " " + s.name + "  (" + s.endpointCount + " endpoint(s); " + (s.stable ? "stable" : "boundary uncertain") + " " + s.survived + ")");
    push("        origin: " + (rt || "NOT DETERMINED") + (s.provider ? "; hosting " + s.provider.label + " " + s.provider.name + (s.provider.region ? " " + s.provider.region : "") : ""));
    if (gw) push("        gateway: " + gw);
    if (edge) push("        edge: " + edge + (s.layers.pops.length ? "  POP " + s.layers.pops.slice(0, 3).map(popText).join(", ") : ""));
  }
  if (svcs.length > 20) push("    ... and " + (svcs.length - 20) + " more");
  if (I.stats && I.stats.notClustered) push("    " + I.stats.notClustered + " endpoint(s) over the clustering cap were not clustered.");
  push("  Observe-only: decoded from responses the page itself received; ids, tokens and trace ids are never kept (shapes only).");
}

module.exports = { renderInfra, TITLE };
