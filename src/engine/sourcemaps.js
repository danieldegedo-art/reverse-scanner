"use strict";

// Source maps: inline (data:) maps were already analyzed by the body worker;
// external maps referenced by first-party JS/CSS (SourceMap/X-SourceMap
// headers beat comments; last comment wins) are fetched here - bounded, listed
// as tool-made requests, analyzed in the worker, results journaled at scan
// level. Third-party maps are listed but never fetched.

const { registrableDomain } = require("../shared/psl");
const { redactUrl } = require("../redact/mask");
const { toolFetch } = require("./toolfetch");

// Kept for callers that only need a bounded GET (cookie-less, same-site
// redirects only). New code calls toolFetch() directly.
function fetchText(url, ses, timeoutMs, maxBytes, extra) {
  const reg = (() => { try { return registrableDomain(new URL(url).hostname); } catch (e) { return null; } })();
  return toolFetch(Object.assign({ url, ses, timeoutMs, maxBytes, credentials: "omit", allowHost: (h) => registrableDomain(h) === reg }, extra || {}));
}

// emitScan(m, p) writes to the scan journal.
async function processSourceMaps(ctx, primary, emitScan, ses) {
  const caps = ctx.caps;
  const targetHost = (() => { try { return new URL(primary.targetUrl).hostname; } catch (e) { return ""; } })();
  const reqs = primary.evidence.requests || [];
  // The site's own hosts: its registrable domain plus its detected code hosts.
  const own = new Set((primary.extraHosts || []).map((h) => String(h).toLowerCase()));
  const ownHost = (h) => registrableDomain(h) === registrableDomain(targetHost) || own.has(String(h).toLowerCase());

  // 1) inline maps, analyzed at ingest
  for (const r of reqs) {
    if (!r.inlineMap) continue;
    emitScan("rs.sourcemap", { entry: { url: "(inline data: URI in " + r.url + ")", via: "js comment", inline: true, fetched: !r.inlineMap.error, status: null, bytes: r.inlineMap.bytes || 0, sourceCount: r.inlineMap.sourceCount, sampleSources: r.inlineMap.sampleSources || [], secretsFound: r.inlineMap.secretsFound || 0, error: r.inlineMap.error || null, inventory: r.inlineMap.inventory || null, static: r.inlineMap.static || null } });
  }

  // 2) external references: headers override comments for the same resource
  const byReq = new Map(), others = [];
  for (const ref of primary.raw.mapRefs) {
    if (ref.requestId == null) { others.push(ref); continue; }
    const prev = byReq.get(ref.requestId);
    if (!prev || (ref.header && !prev.header)) byReq.set(ref.requestId, ref);
  }
  const seen = new Set(), firstParty = [], skipped = [];
  for (const ref of Array.from(byReq.values()).concat(others)) {
    if (seen.has(ref.ref)) continue; seen.add(ref.ref);
    let u; try { u = new URL(ref.ref); } catch (e) { continue; }
    if (!/^https?:$/.test(u.protocol)) continue;
    if (!ownHost(u.hostname)) { skipped.push({ url: redactUrl(ref.ref), reason: "third-party (not fetched)" }); continue; }
    firstParty.push(ref);
  }
  const todo = firstParty.slice(0, caps.maxSourceMaps);
  // Concurrency 2, 15 s per map, and a total byte budget across all maps.
  let totalBytes = 0, overBudget = 0;
  const one = async (ref) => {
    const entry = { url: redactUrl(ref.ref), via: ref.via, inline: false, fetched: false, status: null, bytes: 0, sourceCount: null, sampleSources: [], secretsFound: 0, error: null };
    try {
      if (ctx.signal && ctx.signal.aborted) throw new Error("scan cancelled");
      if (totalBytes >= (caps.maxSourceMapTotalBytes || 75 * 1024 * 1024)) { overBudget++; throw new Error("total source-map budget reached (not fetched)"); }
      // Cookie-less by default; "fetch source maps with session" is an explicit opt-in.
      const credentials = ctx.optIns && ctx.optIns.sourceMapsWithSession ? "session" : "omit";
      const res = await toolFetch({ url: ref.ref, ses, timeoutMs: 15000, maxBytes: caps.maxSourceMapBytes, credentials, allowHost: ownHost, purpose: "source map referenced by " + ref.from + (credentials === "session" ? " (with session cookies, opt-in)" : " (cookie-less)"), emitScan });
      totalBytes += res.bytes;
      entry.credentials = credentials;
      entry.fetched = true; entry.status = res.status; entry.bytes = res.bytes;
      if (res.status >= 400) throw new Error("HTTP " + res.status);
      const label = "sourcemap:" + entry.url.split("/").slice(-1)[0];
      const r = await ctx.pool.run({ op: "sourcemap", text: res.body, label, storeRoot: ctx.storeRoot });
      if (!r) throw new Error("analysis failed");
      if (res.truncated) entry.partial = "map exceeds " + caps.maxSourceMapBytes + " bytes: sources recovered from the first 1 MB only";
      entry.sourceCount = r.sourceCount; entry.sampleSources = r.sampleSources || []; entry.secretsFound = (r.hits || []).length;
      entry.sha256 = r.sha256; entry.stored = !!r.stored; entry.withContent = r.withContent || 0;
      entry.inventory = r.inventory || null; entry.static = r.static && !r.static.error ? r.static : null;
      if (r.partial) entry.partial = r.partial;
      if (r.error && !r.inventory) throw new Error(r.error);
      if (r.hits && r.hits.length) emitScan("rs.secrets", { source: label, hits: r.hits });
    } catch (e) { entry.error = e.message; }
    emitScan("rs.sourcemap", { entry });
  };
  const queue = todo.slice();
  await Promise.all([0, 1].map(async () => { while (queue.length) await one(queue.shift()); }));
  emitScan("rs.sourcemap.info", { overCap: Math.max(0, firstParty.length - todo.length) + overBudget, skippedThirdParty: skipped, error: null, totalBytes, budget: caps.maxSourceMapTotalBytes || 75 * 1024 * 1024 });
}

module.exports = { processSourceMaps, fetchText };
