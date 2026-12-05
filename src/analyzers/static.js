"use strict";

// JS static analysis (pure): aggregates the per-script extractor results the
// body worker produced (scripts, inline scripts, source maps, opt-in lazy
// chunks) into facts.static, and emits findings for known-vulnerable
// libraries, secret-named public env keys, exposed original sources,
// developer paths, internal infrastructure, admin surface, client-side access
// checks, debug builds, GraphQL introspection and obfuscation.
// Everything listed was found in code the browser received; nothing was
// requested to find it (except opt-in lazy chunks, which are listed).

const { makeFinding } = require("../model/finding");
const { makeFirstParty, parseUrl } = require("./derive");
const retire = require("./js/retire");

const A = "static@1";
const SEV = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const topSev = (vs) => vs.map((v) => (SEV[v.severity] != null ? v.severity : "medium")).sort((a, b) => SEV[a] - SEV[b])[0] || "medium";

// Code paths are often relative to an API base path (axios baseURL, "/api"):
// a code path matches an observed one when it is a suffix after whole segments.
function observedByBase(observed, codePath) {
  if (!codePath || codePath === "/") return false;
  const cp = codePath.startsWith("/") ? codePath : "/" + codePath;
  for (const o of observed) if (o.length > cp.length && o.endsWith(cp) && o[o.length - cp.length - 1] !== undefined && o.slice(0, o.length - cp.length).endsWith("")) { const pre = o.slice(0, o.length - cp.length); if (/^(\/[A-Za-z0-9_.-]+){1,3}$/.test(pre)) return true; }
  return false;
}

function collect(bundle, fp) {
  const items = [], seen = new Set();
  for (const p of bundle.passes) {
    for (const r of p.evidence.requests || []) {
      if (r.static) {
        const k = (r.bodySha256 || "") + "|" + r.url;
        if (!seen.has(k)) { seen.add(k); const u = parseUrl(r.url); items.push({ kind: "script", pass: p.label, url: r.url, firstParty: u ? fp(u.hostname) : false, static: r.static, ref: { t: "req", pass: p.label, id: r.requestId } }); }
      }
      if (r.inlineMap && r.inlineMap.static) items.push({ kind: "inline source map", pass: p.label, url: r.url, firstParty: true, static: r.inlineMap.static, ref: { t: "req", pass: p.label, id: r.requestId } });
    }
    for (const x of p.evidence.inlineStatic || []) items.push({ kind: "inline script", pass: p.label, url: x.source, firstParty: true, static: x.static, ref: { t: "evt", pass: p.label, id: x.evt } });
  }
  for (const m of (bundle.sourceMaps && bundle.sourceMaps.results) || []) if (m.static) items.push({ kind: "source map", pass: null, url: m.url, firstParty: true, static: m.static, ref: { t: "map", id: m.url } });
  for (const c of (bundle.chunks && bundle.chunks.fetched) || []) if (c.static) items.push({ kind: "lazy chunk (opt-in)", pass: null, url: c.url, firstParty: true, static: c.static, ref: { t: "map", id: c.url } });
  return items;
}

function run(view) {
  const bundle = view.bundle;
  const fp = makeFirstParty(bundle.scan.target, require("../shared/codehosts").ownHostsOf(bundle));
  const items = collect(bundle, fp);
  const observed = new Set();
  const { templatePath } = require("../model/ids");
  const norm = (p) => templatePath(String(p).replace(/\{EXPR\}/g, "{int}")).replace(/\{[a-z0-9_]+\}/g, "{x}");
  for (const p of bundle.passes) for (const r of p.evidence.requests || []) { const u = parseUrl(r.url); if (u) observed.add(norm(u.pathname)); }
  const S = { sources: items.length, firstPartySources: items.filter((i) => i.firstParty).length, endpoints: [], graphql: { ops: [], operationNames: [], persisted: 0, introspection: false }, routes: [], admin: [], config: { publicEnv: [], dangerous: [], values: [], keys: [] },
    flags: [], validation: [], protobuf: { files: [], messages: [], services: [] }, infra: { hosts: [], internal: [], ips: [] }, buckets: [], emails: [], comments: [], debug: [], gating: { counts: {}, samples: [] }, libraries: [], manifests: [], sourceMaps: [], obfuscated: [], retireDb: retire.dbInfo() };
  const epMap = new Map();
  const add = (arr, v, cap, key) => { const k = key ? key(v) : JSON.stringify(v); if (!arr.some((x) => (key ? key(x) : JSON.stringify(x)) === k) && arr.length < cap) arr.push(v); };
  for (const it of items) {
    const st = it.static || {};
    for (const e of st.endpoints || []) {
      const k = (e.method || "") + " " + e.url;
      const prev = epMap.get(k);
      if (prev) { prev.sources++; continue; }
      let path = e.url; try { path = new URL(e.url, "https://x.invalid").pathname; } catch (x) {}
      const host = (() => { try { return /^(https?:)?\/\//.test(e.url) ? new URL(e.url, "https://x.invalid").hostname : null; } catch (x) { return null; } })();
      epMap.set(k, { method: e.method, url: e.url, tags: e.tags || [], call: !!e.call, sources: 1, from: it.kind, thirdParty: host ? !fp(host) : false, observed: observed.has(norm(path)) || observedByBase(observed, norm(path)) });
    }
    const g = st.graphql || {};
    for (const o of g.ops || []) add(S.graphql.ops, o, 150, (x) => x.type + x.name);
    for (const n of g.operationNames || []) add(S.graphql.operationNames, n, 150);
    S.graphql.persisted += g.persisted || 0; if (g.introspection) S.graphql.introspection = true;
    for (const r of st.routes || []) add(S.routes, r, 300);
    for (const a of st.admin || []) add(S.admin, a, 80, (x) => x.url);
    const c = st.config || {};
    for (const k of c.publicEnv || []) add(S.config.publicEnv, k, 200);
    for (const k of c.dangerous || []) add(S.config.dangerous, { key: k, from: it.url, ref: it.ref }, 50, (x) => x.key);
    for (const v of c.values || []) add(S.config.values, v, 80, (x) => x.key);
    for (const k of c.keys || []) add(S.config.keys, k, 40);
    for (const f of st.flags || []) add(S.flags, f, 200, (x) => x.name);
    for (const v of st.validation || []) add(S.validation, v, 300, (x) => x.lib + "|" + x.field + "|" + JSON.stringify(x.rules));
    if (st.protobuf) {
      for (const f of st.protobuf.files || []) add(S.protobuf.files, f, 200, (x) => x.file);
      for (const m of st.protobuf.messages || []) add(S.protobuf.messages, m, 1500, (x) => x.name);
      for (const v of st.protobuf.services || []) add(S.protobuf.services, v, 200, (x) => x.name);
    }
    const inf = st.infra || {};
    for (const h of inf.hosts || []) add(S.infra.hosts, h, 300);
    for (const h of inf.internal || []) add(S.infra.internal, { host: h, from: it.url, ref: it.ref }, 60, (x) => x.host);
    for (const h of inf.ips || []) add(S.infra.ips, { ip: h, from: it.url, ref: it.ref }, 60, (x) => x.ip);
    for (const b of st.buckets || []) add(S.buckets, b, 80, (x) => x.provider + x.name);
    for (const e of st.emails || []) add(S.emails, e, 60);
    for (const cm of st.comments || []) add(S.comments, Object.assign({ from: it.kind }, cm), 80, (x) => x.text);
    for (const d of st.debug || []) add(S.debug, { what: d, from: it.url, ref: it.ref }, 40, (x) => x.what.replace(/: \d+.*$/, ""));
    for (const [k, n] of Object.entries((st.gating || {}).counts || {})) S.gating.counts[k] = (S.gating.counts[k] || 0) + n;
    for (const sm of (st.gating || {}).samples || []) if (S.gating.samples.length < 40) S.gating.samples.push(Object.assign({ from: it.url, ref: it.ref }, sm));
    for (const l of st.libs || []) add(S.libraries, { name: l.name, version: l.version, via: [l.via], vulns: [], url: it.url, ref: it.ref }, 200, (x) => x.name + "@" + x.version);
    for (const l of st.retire || []) {
      const ex = S.libraries.find((x) => x.name === l.name && x.version === l.version);
      if (ex) { ex.vulns = l.vulns || []; if (!ex.via.includes(l.via)) ex.via.push(l.via); ex.retire = true; }
      else S.libraries.push({ name: l.name, version: l.version, via: [l.via], vulns: l.vulns || [], url: it.url, ref: it.ref, retire: true });
    }
    if (st.manifest) add(S.manifests, Object.assign({ from: it.url }, st.manifest), 40, (x) => x.from + (x.kinds || []).join());
    if (st.obfuscator) add(S.obfuscated, it.url, 40);
    const pv = st.privacy || {};
    for (const k of Object.keys(pv)) if (pv[k]) { S.privacy = S.privacy || {}; S.privacy[k] = (S.privacy[k] || []); if (S.privacy[k].length < 10) S.privacy[k].push({ url: it.url, firstParty: it.firstParty }); }
  }
  // Page-world library version probes (retire.js func paths, dotted reads only).
  for (const p of bundle.passes) for (const lp of p.evidence.libProbe || []) {
    const ex = S.libraries.find((x) => x.name === lp.lib && x.version === lp.version);
    if (ex) { if (!ex.via.includes("page probe")) ex.via.push("page probe"); }
    else S.libraries.push({ name: lp.lib, version: lp.version, via: ["page probe (" + lp.path + ")"], vulns: retire.vulnsFor(lp.lib, lp.version), url: null, ref: { t: "evt", pass: p.label, id: "rs.libProbe" }, retire: true });
  }
  // Source maps: inventories.
  for (const m of (bundle.sourceMaps && bundle.sourceMaps.results) || []) if (m.inventory) S.sourceMaps.push({ url: m.url, sourceCount: m.sourceCount, withContent: m.withContent || 0, inline: !!m.inline, partial: m.partial || null, inventory: m.inventory });
  // Every endpoint named in the code is kept (a hard ceiling only against
  // pathological bundles, and then the count of the rest is recorded).
  const allEps = Array.from(epMap.values()).sort((a, b) => (b.call - a.call) || a.url.localeCompare(b.url));
  S.endpoints = allEps.slice(0, 5000);
  S.endpointsTotal = allEps.length; S.endpointsDropped = Math.max(0, allEps.length - S.endpoints.length);

  // ---- findings ----
  const F = [];
  for (const l of S.libraries.filter((x) => x.vulns && x.vulns.length)) {
    const cves = Array.from(new Set(l.vulns.flatMap((v) => v.cve))).slice(0, 6);
    F.push(makeFinding({ analyzer: A, rule: "static.vulnerable-library", category: "scripts", severity: topSev(l.vulns), confidence: "confirmed",
      title: "Known-vulnerable library " + l.name + " " + l.version + " (" + l.vulns.length + " advisor" + (l.vulns.length === 1 ? "y" : "ies") + (cves.length ? ": " + cves.join(", ") : "") + ")",
      detail: "Detected via " + l.via.join(", ") + (l.url ? " in " + l.url : "") + ". retire.js database fetched " + (S.retireDb.fetched || "?") + ". Advisories: " + l.vulns.slice(0, 4).map((v) => (v.summary || v.ghsa || "").slice(0, 80) + (v.below ? " (fixed in " + v.below + ")" : "")).join("; "),
      evidence: [l.ref], refs: cves, fingerprint: "lib|" + l.name + "@" + l.version, data: { library: l.name, version: l.version, vulns: l.vulns } }));
  }
  for (const d of S.config.dangerous) F.push(makeFinding({ analyzer: A, rule: "static.public-env-secret-name", category: "secrets", severity: "high", confidence: "confirmed",
    title: "Browser-exposed build-time env key with a secret-like name: " + d.key, detail: "Public env prefixes (NEXT_PUBLIC_, VITE_, REACT_APP_, ...) are inlined into client bundles; a key named like a secret usually means a secret was shipped. Values are not shown; check the secret findings.", evidence: [d.ref], fingerprint: "env|" + d.key }));
  const exposed = S.sourceMaps.filter((m) => m.withContent > 0);
  if (exposed.length) F.push(makeFinding({ analyzer: A, rule: "static.sourcemap-sources", category: "scripts", severity: "medium", confidence: "confirmed",
    title: "Original source code exposed via " + exposed.length + " source map(s) (" + exposed.reduce((a, m) => a + m.withContent, 0) + " file(s) with sourcesContent, " + exposed.reduce((a, m) => a + (m.inventory.firstPartyFiles || 0), 0) + " first-party)", evidence: exposed.slice(0, 3).map((m) => ({ t: "map", id: m.url })), fingerprint: "maps-exposed" }));
  const dev = Array.from(new Set(S.sourceMaps.flatMap((m) => m.inventory.devPaths || [])));
  if (dev.length) F.push(makeFinding({ analyzer: A, rule: "static.dev-paths", category: "scripts", severity: "low", confidence: "confirmed", title: "Developer machine paths in source maps: " + dev.slice(0, 4).join(", ") + " (usernames masked)", evidence: S.sourceMaps.slice(0, 2).map((m) => ({ t: "map", id: m.url })), fingerprint: "devpaths" }));
  if (S.infra.internal.length || S.infra.ips.length) F.push(makeFinding({ analyzer: A, rule: "static.internal-infra", category: "structure", severity: "low", confidence: "confirmed",
    title: "Internal / non-production infrastructure referenced in client code: " + S.infra.internal.map((x) => x.host).concat(S.infra.ips.map((x) => x.ip)).slice(0, 6).join(", "), evidence: S.infra.internal.concat(S.infra.ips).slice(0, 4).map((x) => x.ref), fingerprint: "infra|" + S.infra.internal.map((x) => x.host).concat(S.infra.ips.map((x) => x.ip)).slice(0, 10).join(",") }));
  if (S.admin.length) F.push(makeFinding({ analyzer: A, rule: "static.admin-surface", category: "structure", severity: "info", confidence: "confirmed", title: "Admin / internal routes referenced in client code: " + S.admin.slice(0, 6).map((a) => a.url).join(", ") + " (not requested)", evidence: items.slice(0, 1).map((i) => i.ref), fingerprint: "admin|" + S.admin.slice(0, 10).map((a) => a.url).join(",") }));
  const gk = Object.keys(S.gating.counts);
  if (gk.length) F.push(makeFinding({ analyzer: A, rule: "static.client-access-checks", category: "paywall", severity: "info", confidence: "confirmed",
    title: "Client-side access checks in JavaScript: " + gk.map((k) => k + " x" + S.gating.counts[k]).join(", ") + " - access is decided or mirrored in the browser (evidence only; nothing was tampered with)", evidence: S.gating.samples.slice(0, 3).map((s) => s.ref), fingerprint: "gating|" + gk.join(",") }));
  const dbg = S.debug.filter((d) => !/^console/.test(d.what) && !/inline source map/.test(d.what));
  if (dbg.length) F.push(makeFinding({ analyzer: A, rule: "static.debug-build", category: "scripts", severity: "low", confidence: "confirmed", title: "Debug / development indicators in production code: " + dbg.map((d) => d.what).slice(0, 5).join(", "), evidence: dbg.slice(0, 3).map((d) => d.ref), fingerprint: "debug|" + dbg.map((d) => d.what).join(",") }));
  if (S.graphql.introspection) F.push(makeFinding({ analyzer: A, rule: "static.graphql-introspection", category: "structure", severity: "info", confidence: "confirmed", title: "Client code contains a GraphQL introspection query (__schema)", evidence: items.slice(0, 1).map((i) => i.ref), fingerprint: "gql-introspection" }));
  if (S.obfuscated.length) F.push(makeFinding({ analyzer: A, rule: "static.obfuscator", category: "scripts", severity: "info", confidence: "inferred", title: "Obfuscated JavaScript (obfuscator.io-style string arrays) in " + S.obfuscated.length + " script(s) - only reported, never decoded", evidence: items.filter((i) => S.obfuscated.includes(i.url)).slice(0, 2).map((i) => i.ref), fingerprint: "obfuscator" }));
  return { findings: F, facts: { static: S } };
}

module.exports = { run, collect };
