"use strict";

// Source maps: inline (data:) maps were already analyzed by the body worker;
// external maps referenced by first-party JS/CSS (SourceMap/X-SourceMap
// headers beat comments; last comment wins) are fetched here - bounded, listed
// as tool-made requests, analyzed in the worker, results journaled at scan
// level. Third-party maps are listed but never fetched.

const { net } = require("electron");
const { registrableDomain } = require("../shared/psl");
const { redactUrl } = require("../redact/mask");

function fetchText(url, ses, timeoutMs, maxBytes) {
  return new Promise((resolve, reject) => {
    let request;
    try { request = net.request({ url, session: ses, useSessionCookies: true }); } catch (e) { return reject(e); }
    const to = setTimeout(() => { try { request.abort(); } catch (e) {} reject(new Error("timeout")); }, timeoutMs || 10000);
    request.on("response", (response) => {
      const chunks = []; let size = 0, truncated = false;
      response.on("data", (c) => { size += c.length; if (size <= maxBytes) chunks.push(c); else truncated = true; });
      response.on("end", () => { clearTimeout(to); resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString("utf-8"), bytes: size, truncated }); });
      response.on("error", (e) => { clearTimeout(to); reject(e); });
    });
    request.on("error", (e) => { clearTimeout(to); reject(e); });
    request.end();
  });
}

// emitScan(m, p) writes to the scan journal.
async function processSourceMaps(ctx, primary, emitScan, ses) {
  const caps = ctx.caps;
  const targetHost = (() => { try { return new URL(primary.targetUrl).hostname; } catch (e) { return ""; } })();
  const reqs = primary.evidence.requests || [];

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
    if (registrableDomain(u.hostname) !== registrableDomain(targetHost)) { skipped.push({ url: redactUrl(ref.ref), reason: "third-party (not fetched)" }); continue; }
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
      const res = await fetchText(ref.ref, ses, 15000, caps.maxSourceMapBytes);
      totalBytes += res.bytes;
      emitScan("rs.active", { url: entry.url, purpose: "source map referenced by " + ref.from, status: res.status });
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
