"use strict";

// Opt-in (off by default): fetch lazy JS/CSS chunks and build manifests that
// the page's own bundles reference (webpack chunk maps, Next.js build
// manifest, Vite preloads, dynamic imports, Nuxt / Angular manifests).
// Passive only under all of these conditions (docs/research/04 section 5):
//  - URLs literally derived from a manifest or runtime map (no guessing)
//  - same site (registrable domain) or operator-declared first-party hosts
//  - GET only, static extensions only (.js .mjs .css .json .txt), cookie-less
//    (a dedicated empty in-memory partition); 401/403 recorded, never retried
//  - <= 150 files, 30 MB total, 2 MB each, <= 4 requests/s, concurrency 2,
//    depth 2; abort after 3 consecutive 429/5xx responses
//  - every fetched URL is listed in the report as a tool-made request

const { toolFetch } = require("./toolfetch");
const { registrableDomain } = require("../shared/psl");
const { redactUrl } = require("../redact/mask");

const CHUNK_PARTITION = "rs-chunks"; // in-memory, never holds cookies
const STATIC_EXT = /\.(m?js|css|json|txt)(\?|$)/i;

function resolveAll(entry) {
  const out = [];
  const base = (() => {
    if (!entry.publicPath || entry.publicPath === "auto") return entry.from;
    try { return new URL(entry.publicPath, entry.from).href; } catch (e) { return entry.from; }
  })();
  for (const c of entry.chunks || []) { try { out.push({ url: /^(https?:)?\/\//.test(c) || c.startsWith("/") ? new URL(c, entry.from).href : new URL(c, base).href, kind: "chunk" }); } catch (e) {} }
  for (const m of entry.manifests || []) { try { out.push({ url: new URL(m, entry.from).href, kind: "manifest" }); } catch (e) {} }
  return out;
}

async function fetchLazyChunks(ctx, opts, emitScan) {
  const caps = ctx.caps;
  const target = new URL(opts.targetUrl);
  const reg = registrableDomain(target.hostname);
  const extra = new Set((opts.extraHosts || []).map((h) => String(h).toLowerCase()));
  const loaded = new Set(opts.loadedUrls || []);
  const { session } = require("electron");
  const ses = session.fromPartition(CHUNK_PARTITION);
  try { await ses.clearStorageData(); } catch (e) {}
  const info = { candidates: 0, fetched: 0, failed: 0, skipped: { thirdParty: 0, alreadyLoaded: 0, badExtension: 0, overCap: 0 }, bytes: 0, aborted: null, depthReached: 0, byHost: {} };
  // Source maps referenced by the fetched code (raw URLs, memory only; the
  // runner hands them to the source-map step).
  const mapRefs = [];
  const queue = [], seen = new Set();
  const enqueue = (entries, depth) => {
    for (const e of entries) for (const c of resolveAll(e)) {
      if (seen.has(c.url)) continue; seen.add(c.url);
      info.candidates++;
      let u; try { u = new URL(c.url); } catch (x) { continue; }
      if (!/^https?:$/.test(u.protocol)) continue;
      if (registrableDomain(u.hostname) !== reg && !extra.has(u.hostname.toLowerCase())) { info.skipped.thirdParty++; continue; }
      if (!STATIC_EXT.test(u.pathname)) { info.skipped.badExtension++; continue; }
      if (loaded.has(c.url)) { info.skipped.alreadyLoaded++; continue; }
      queue.push({ url: c.url, kind: c.kind, depth, from: e.from });
    }
  };
  enqueue(opts.entries || [], 1);
  let consecutiveBad = 0, lastStart = 0;
  const gap = Math.ceil(1000 / (caps.lazyChunkRps || 4));
  const worker = async () => {
    while (queue.length && !info.aborted) {
      if (ctx.signal && ctx.signal.aborted) { info.aborted = "scan cancelled"; break; }
      if (info.fetched + info.failed >= (caps.lazyChunkMax || 150) || info.bytes >= (caps.lazyChunkTotalBytes || 30 * 1024 * 1024)) { info.skipped.overCap += queue.length; queue.length = 0; break; }
      const job = queue.shift();
      const wait = lastStart + gap - Date.now(); lastStart = Math.max(Date.now(), lastStart + gap);
      if (wait > 0) await new Promise((r) => setTimeout(r, wait));
      const rec = { url: redactUrl(job.url), kind: job.kind, depth: job.depth, status: null, bytes: 0, error: null };
      try {
        const res = await toolFetch({ url: job.url, ses, timeoutMs: 15000, maxBytes: caps.lazyChunkMaxBytes || 2 * 1024 * 1024, credentials: "omit", allowHost: (h) => registrableDomain(h) === reg || extra.has(h), purpose: "opt-in lazy " + job.kind + " referenced by " + redactUrl(job.from), emitScan });
        rec.status = res.status; rec.bytes = res.bytes; info.bytes += Math.min(res.bytes, caps.lazyChunkMaxBytes || 2 * 1024 * 1024);
        if (res.status === 429 || res.status >= 500) {
          consecutiveBad++;
          if (consecutiveBad >= 3) info.aborted = "3 consecutive 429/5xx responses";
          // Honour Retry-After (capped at 60 s); every later request waits too.
          if (res.retryAfterMs != null && !info.aborted) { const w = Math.min(res.retryAfterMs, 60000); info.backoffMs = (info.backoffMs || 0) + w; lastStart = Math.max(lastStart, Date.now() + w); if (w > 30000) info.aborted = "server asked to retry after " + Math.round(w / 1000) + " s"; }
          throw new Error("HTTP " + res.status);
        }
        consecutiveBad = 0;
        if (res.status >= 400) throw new Error("HTTP " + res.status + (res.status === 401 || res.status === 403 ? " (not retried with credentials)" : ""));
        if (res.truncated) rec.truncated = true;
        const mime = /\.css(\?|$)/i.test(job.url) ? "text/css" : /\.json(\?|$)/i.test(job.url) ? "application/json" : "application/javascript";
        const r = await ctx.pool.run({ op: "body", text: res.body, label: "lazy chunk " + rec.url, mime, url: job.url, kind: "body", storeRoot: ctx.storeRoot });
        if (r && !r.error) {
          rec.sha256 = r.sha256; rec.stored = !!r.stored; rec.hitCount = (r.hits || []).length;
          if (r.sourceMapRef && r.sourceMapRef !== "data:[inline]") { try { mapRefs.push({ requestId: null, ref: new URL(r.sourceMapRef, job.url).href, via: "lazy chunk comment", from: rec.url }); } catch (e) {} }
          if (r.static && !r.static.error) rec.static = Object.assign({}, r.static, { manifest: r.static.manifest ? { kinds: r.static.manifest.kinds, chunkCount: (r.static.manifest.chunks || []).length } : null });
          if (r.hits && r.hits.length) emitScan("rs.secrets", { source: "lazy chunk " + rec.url, hits: r.hits });
          if (r.memChunks && job.depth < (caps.lazyChunkDepth || 2)) { info.depthReached = Math.max(info.depthReached, job.depth + 1); enqueue([Object.assign({ from: job.url }, r.memChunks)], job.depth + 1); }
        }
        info.fetched++;
        try { const h = new URL(job.url).hostname; info.byHost[h] = (info.byHost[h] || 0) + 1; } catch (e) {}
      } catch (e) { rec.error = e.message; info.failed++; }
      emitScan("rs.chunk", rec);
    }
  };
  await Promise.all([worker(), worker()]);
  emitScan("rs.chunk.info", info);
  return Object.assign({}, info, { mapRefs });
}

module.exports = { fetchLazyChunks, resolveAll, CHUNK_PARTITION };
