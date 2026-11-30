"use strict";

// Report blocks for the M7 JS static analysis and the enriched secret
// findings. Everything printed is redacted / value-free at source.

const { redactUrl } = require("../redact/mask");
const ru = (u) => redactUrl(u);
const pad = (s, n) => { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); };

// Section 7 addendum: endpoints referenced in code (static, not observed).
function renderStaticEndpoints(push, st) {
  if (!st) return;
  push("");
  push("  Endpoints referenced in JavaScript (static analysis of " + st.sources + " script source(s); NOT requested by the scanner):");
  const eps = st.endpoints || [];
  if (!eps.length) { push(st.sources ? "    none found in " + st.sources + " analyzed source(s)" : "    NOT DETERMINED: no script source was analyzed"); return; }
  const notObs = eps.filter((e) => !e.observed);
  push("    " + eps.length + " distinct, " + notObs.length + " never observed on the network in this scan" + (eps.some((e) => e.thirdParty) ? ", " + eps.filter((e) => e.thirdParty).length + " third-party" : ""));
  eps.slice(0, 40).forEach((e) => push("    * " + pad(e.method || "?", 6) + e.url + (e.tags.length ? "  [" + e.tags.join(", ") + "]" : "") + (e.observed ? "  (observed)" : "  (static only)") + (e.thirdParty ? "  [3P]" : "")));
  if (eps.length > 40) push("    ... and " + (eps.length - 40) + " more (bundle.json facts.static.endpoints).");
  const g = st.graphql || {};
  if ((g.ops || []).length || (g.operationNames || []).length || g.persisted) {
    push("  GraphQL operations in client code: " + (g.ops || []).length + " document(s), " + (g.operationNames || []).length + " operationName(s), " + (g.persisted || 0) + " persisted-query hash(es)" + (g.introspection ? ", introspection query present" : ""));
    (g.ops || []).slice(0, 20).forEach((o) => push("    * " + o.type + " " + o.name + (o.root ? " { " + o.root + " }" : "") + (o.entitlement ? "  [entitlement / purchase]" : "")));
  }
}

// Section 11 addendum.
function renderStaticScripts(push, st, chunks) {
  if (!st) return;
  push("");
  push("  Third-party libraries and known vulnerabilities (retire.js DB " + (st.retireDb && st.retireDb.loaded ? "fetched " + st.retireDb.fetched + ", " + st.retireDb.libraries + " libraries" : "NOT LOADED") + "):");
  const libs = st.libraries || [];
  if (!libs.length) push("    no library versions identified");
  libs.slice(0, 40).forEach((l) => push("    * " + pad(l.name + " " + l.version, 30) + "via " + l.via.join(", ") + (l.vulns.length ? "  -> " + l.vulns.length + " known vulnerabilit" + (l.vulns.length === 1 ? "y" : "ies") + ": " + Array.from(new Set(l.vulns.flatMap((v) => v.cve))).slice(0, 4).join(", ") + " (max " + l.vulns.map((v) => v.severity).sort((a, b) => ["critical", "high", "medium", "low"].indexOf(a) - ["critical", "high", "medium", "low"].indexOf(b))[0] + ")" : "")));
  const mf = st.manifests || [];
  if (mf.length) {
    push("  Bundle / build manifests (parsed, not fetched unless the lazy-chunk opt-in is on):");
    mf.slice(0, 10).forEach((m) => push("    * " + (m.kinds || []).join(", ") + " in " + ru(m.from) + ": " + (m.chunkCount != null ? m.chunkCount : (m.chunks || []).length) + " lazy chunk reference(s)" + (m.buildId ? ", buildId " + m.buildId : "") + ((m.routes || []).length ? ", " + m.routes.length + " route(s)" : "") + ((m.manifests || []).length ? ", manifests: " + m.manifests.join(", ") : "")));
  }
  const ci = chunks && chunks.info;
  if (ci) push("  Lazy chunks (opt-in): " + (ci.error ? "FAILED: " + ci.error : ci.fetched + " fetched, " + ci.failed + " failed of " + ci.candidates + " referenced (skipped: third-party " + ci.skipped.thirdParty + ", already loaded " + ci.skipped.alreadyLoaded + ", non-static " + ci.skipped.badExtension + ", over cap " + ci.skipped.overCap + ")" + (ci.aborted ? " - stopped: " + ci.aborted : "")));
  push("  JS static analysis (one tokenizer pass per script; values redacted):");
  const before = push.count ? push.count() : null;
  const c = st.config || {};
  if ((c.publicEnv || []).length) push("    Public build-time env keys: " + c.publicEnv.slice(0, 20).join(", ") + (c.publicEnv.length > 20 ? " (+" + (c.publicEnv.length - 20) + ")" : "") + (c.dangerous.length ? "   SECRET-LIKE NAMES: " + c.dangerous.map((d) => d.key).join(", ") : ""));
  (c.values || []).slice(0, 10).forEach((v) => push("      " + v.key + " = " + v.value));
  if ((c.keys || []).length) push("    Config / state globals assigned: " + c.keys.join(", "));
  if ((st.flags || []).length) push("    Feature flags (" + st.flags.length + "): " + st.flags.slice(0, 15).map((f) => f.name + (f.paywall ? "*" : "")).join(", ") + "   (* paywall / meter / limit related)");
  if ((st.routes || []).length) push("    Client routes (" + st.routes.length + "): " + st.routes.slice(0, 20).join("  "));
  if ((st.admin || []).length) push("    Admin / internal surface (referenced, not requested): " + st.admin.slice(0, 10).map((a) => a.url).join("  "));
  const inf = st.infra || {};
  if ((inf.internal || []).length || (inf.ips || []).length) push("    Internal / non-production hosts: " + (inf.internal || []).map((x) => x.host).concat((inf.ips || []).map((x) => x.ip)).slice(0, 12).join(", "));
  if ((inf.hosts || []).length) push("    Hostnames referenced in code: " + inf.hosts.length + " (" + inf.hosts.slice(0, 12).join(", ") + (inf.hosts.length > 12 ? ", ..." : "") + ")");
  if ((st.buckets || []).length) push("    Cloud storage buckets (names only, never probed): " + st.buckets.slice(0, 12).map((b) => b.provider + ":" + b.name).join(", "));
  if ((st.emails || []).length) push("    E-mail addresses (masked): " + st.emails.slice(0, 10).join(", "));
  if ((st.debug || []).length) push("    Debug indicators: " + st.debug.slice(0, 6).map((d) => d.what).join("; "));
  const gk = Object.keys((st.gating || {}).counts || {});
  if (gk.length) {
    push("    Client-side access checks (paywall-relevant; evidence only): " + gk.map((k) => k + " x" + st.gating.counts[k]).join(", "));
    st.gating.samples.slice(0, 8).forEach((s) => push("      * [" + s.kind + "] " + s.expr));
  }
  if ((st.comments || []).length) {
    push("    Developer comments (" + st.comments.length + ", secret-scrubbed):");
    st.comments.slice(0, 10).forEach((cm) => push("      * [" + cm.tag + "] " + cm.text));
  }
  if ((st.obfuscated || []).length) push("    Obfuscated scripts (reported only): " + st.obfuscated.slice(0, 5).map(ru).join(", "));
  if (before != null && push.count() === before) push("    nothing notable (no public env keys, flags, routes, internal hosts, buckets, comments, debug or access checks found)");
}

// Section 12 addendum: what the maps reveal.
function renderSourceMapInventory(push, st) {
  const maps = (st && st.sourceMaps) || [];
  if (!maps.length) return;
  push("  Source-map inventory (paths only):");
  for (const m of maps.slice(0, 10)) {
    const inv = m.inventory || {};
    push("    * " + (m.inline ? m.url : ru(m.url)) + ": " + inv.files + " source path(s), " + (inv.firstPartyFiles || 0) + " first-party, sourcesContent for " + (m.withContent || 0) + (m.partial ? " (" + m.partial + ")" : ""));
    const td = Object.entries(inv.topDirs || {}); if (td.length) push("        first-party tree: " + td.slice(0, 10).map(([d, n]) => d + "/ (" + n + ")").join(", ") + "  extensions: " + Object.entries(inv.exts || {}).map(([e, n]) => e + "=" + n).join(", "));
    if ((inv.frameworks || []).length) push("        frameworks: " + inv.frameworks.join(", "));
    if ((inv.monorepo || []).length) push("        monorepo packages: " + inv.monorepo.slice(0, 10).join(", "));
    if ((inv.devPaths || []).length) push("        developer paths: " + inv.devPaths.join(", ") + " (usernames masked)");
    if ((inv.packages || []).length) push("        third-party packages: " + inv.packages.length + " (" + inv.packages.filter((p) => p.version).length + " with exact versions): " + inv.packages.slice(0, 12).map((p) => p.name + (p.version ? "@" + p.version : "")).join(", ") + (inv.packages.length > 12 ? ", ..." : ""));
    (inv.vulnerable || []).slice(0, 8).forEach((v) => push("        VULNERABLE: " + v.name + "@" + v.version + " (" + v.severity + ") " + (v.cve || []).join(", ") + (v.below ? " fixed in " + v.below : "")));
  }
}

// Section 16 helpers: per-finding provenance / score lines, and totals.
function secretExtraLines(f) {
  const L = [];
  if (f.provenance) L.push("        origin   : " + f.provenance);
  if (f.score != null) L.push("        score    : " + f.score + (f.mode ? "   mode: " + f.mode : "") + ((f.checks || []).length ? "   checks: " + f.checks.join(", ") : ""));
  const tags = (f.tags || []).filter((t) => t !== "publicByDesign");
  if (tags.length) L.push("        tags     : " + tags.join(", "));
  if (f.decodedVia) L.push("        decoded  : recovered via " + f.decodedVia + " (obfuscated in client code)");
  if (f.aws && f.aws.account) L.push("        AWS acct : " + f.aws.account + (f.aws.honeytoken ? "  LIKELY HONEYTOKEN (" + f.aws.honeytoken + ")" : f.aws.honeytokenListLoaded ? "  (not a known canary account)" : ""));
  const j = f.jwt;
  if (j && j.ok) {
    L.push("        JWT      : " + j.kind + " alg=" + (j.alg || "?") + (j.kid ? " kid=" + j.kid : "") + (j.issHost ? " iss=" + j.issHost : "") + (j.exp ? " exp=" + j.exp + (j.expired ? " (expired)" : "") : " (no exp)") + (j.lifetimeSec != null ? " lifetime=" + Math.round(j.lifetimeSec / 3600) + "h" : ""));
    if ((j.claims || []).length) L.push("        claims   : " + j.claims.slice(0, 15).map((c) => c.name + ":" + c.type).join(", ") + (Object.keys(j.values || {}).length ? "   values: " + Object.entries(j.values).map(([k, v]) => k + "=" + (Array.isArray(v) ? v.join("|") : v)).join(", ") : ""));
    if ((j.flags || []).length) L.push("        JWT flags: " + j.flags.join("; "));
  }
  return L;
}

function renderSecretTotals(push, stats) {
  if (!stats) return;
  const by = Object.entries(stats.suppressedBy || {}).sort((a, b) => b[1] - a[1]);
  push("  Suppressed candidates (score < 0.50: placeholders, examples, low entropy, shapes; counted, never shown): " + (stats.suppressed || 0) + (by.length ? " (" + by.slice(0, 6).map(([k, v]) => k + " " + v).join(", ") + ")" : ""));
  if (stats.droppedThirdPartyPublic) push("  Public keys inside third-party scripts dropped as out of scope: " + stats.droppedThirdPartyPublic);
  if (stats.partialSources) push("  Sources only partially scanned (time budget): " + stats.partialSources);
  if (stats.obfuscatorSources) push("  Obfuscated sources (string arrays, not decoded): " + stats.obfuscatorSources);
}

module.exports = { renderStaticEndpoints, renderStaticScripts, renderSourceMapInventory, secretExtraLines, renderSecretTotals };
