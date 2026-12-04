"use strict";

// Scan history, pinned baselines and retention (I/O module).
//
//   <root>/scans/<stamp>_<host>_<rnd>/bundle.json   one directory per scan
//   <root>/baselines.json                           { host: scanId } pinned baselines
// Retention: keep the last 10 scans per target host (pinned baselines are
// never deleted) and at most 2 GB in total (scans + shared store); orphaned
// blobs / screenshots are collected afterwards.

const fs = require("fs");
const path = require("path");

const hostOf = (id) => { const m = /^\d{4}-\d{2}-\d{2}T[\d-]+_(.+)_[0-9a-f]{6}$/.exec(id); return m ? m[1] : null; };

function readJson(p) { try { return JSON.parse(fs.readFileSync(p, "utf-8")); } catch (e) { return null; } }
// Bundles of older versions are upgraded in memory for diffing.
function readBundle(p) { const b = readJson(p); return b ? require("../model/schema").migrate1to2(b) : null; }
function baselines(root) { return readJson(path.join(root, "baselines.json")) || {}; }
function setBaseline(root, host, id) {
  const b = baselines(root);
  if (id) b[host] = id; else delete b[host];
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(path.join(root, "baselines.json"), JSON.stringify(b, null, 2));
  return b;
}

function scanIds(root) { try { return fs.readdirSync(path.join(root, "scans")).filter((d) => hostOf(d)).sort(); } catch (e) { return []; } }

// Baseline for a new scan: the pinned one, else the previous scan of the
// same host (that has a bundle).
function findBaseline(root, host, currentId) {
  const pinned = baselines(root)[host];
  if (pinned && pinned !== currentId) { const b = readBundle(path.join(root, "scans", pinned, "bundle.json")); if (b) return { id: pinned, pinned: true, bundle: b }; }
  const ids = scanIds(root).filter((d) => hostOf(d) === String(host).replace(/[^a-z0-9.-]/gi, "_") && d !== currentId).reverse();
  for (const id of ids) { const b = readBundle(path.join(root, "scans", id, "bundle.json")); if (b && b.passes && b.passes.length) return { id, pinned: false, bundle: b }; }
  return null;
}

// summary.json of earlier scans of a host, oldest first (release cadence).
function summaries(root, host, excludeId) {
  const h = String(host).replace(/[^a-z0-9.-]/gi, "_");
  return scanIds(root).filter((d) => hostOf(d) === h && d !== excludeId).slice(-50).map((id) => readJson(path.join(root, "scans", id, "summary.json"))).filter((s) => s && s.startedAt);
}

function dirSize(d) {
  let n = 0;
  let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return 0; }
  for (const e of ents) { const p = path.join(d, e.name); if (e.isDirectory()) n += dirSize(p); else { try { n += fs.statSync(p).size; } catch (x) {} } }
  return n;
}
function rmScan(root, id) {
  const dir = path.join(root, "scans", id);
  if (!dir.startsWith(path.join(root, "scans") + path.sep) || !hostOf(id)) return false;
  fs.rmSync(dir, { recursive: true, force: true });
  return true;
}

// Blobs / screenshots referenced by the remaining bundles.
function referencedBlobs(root) {
  const keep = new Set();
  for (const id of scanIds(root)) {
    const b = readJson(path.join(root, "scans", id, "bundle.json")); if (!b) continue;
    for (const p of b.passes || []) {
      for (const r of p.evidence.requests || []) if (r.bodySha256) keep.add(r.bodySha256);
      for (const s of p.evidence.screenshots || []) if (s.sha256) keep.add(s.sha256);
      for (const s of (p.evidence.scripts && p.evidence.scripts.list) || []) if (s.sha256) keep.add(s.sha256);
    }
    for (const m of (b.sourceMaps && b.sourceMaps.results) || []) if (m.sha256) keep.add(m.sha256);
    for (const c of (b.chunks && b.chunks.fetched) || []) if (c.sha256) keep.add(c.sha256);
  }
  return keep;
}
function gcStore(root) {
  const keep = referencedBlobs(root);
  let removed = 0;
  const blobs = path.join(root, "store", "blobs");
  let shards = []; try { shards = fs.readdirSync(blobs); } catch (e) {}
  for (const sh of shards) { let files = []; try { files = fs.readdirSync(path.join(blobs, sh)); } catch (e) { continue; } for (const f of files) { const h = f.replace(/\.gz$/, ""); if (/^[0-9a-f]{64}$/.test(h) && !keep.has(h)) { try { fs.unlinkSync(path.join(blobs, sh, f)); removed++; } catch (e) {} } } }
  const shots = path.join(root, "store", "shots");
  let sf = []; try { sf = fs.readdirSync(shots); } catch (e) {}
  for (const f of sf) { const h = f.replace(/\.jpg$/, ""); if (/^[0-9a-f]{64}$/.test(h) && !keep.has(h)) { try { fs.unlinkSync(path.join(shots, f)); removed++; } catch (e) {} } }
  return removed;
}

function applyRetention(root, opts) {
  const o = Object.assign({ perTarget: 10, maxBytes: 2 * 1024 * 1024 * 1024, protect: [] }, opts || {});
  const pinned = new Set(Object.values(baselines(root)).concat(o.protect));
  const deleted = [];
  const byHost = new Map();
  for (const id of scanIds(root)) { const h = hostOf(id); if (!byHost.has(h)) byHost.set(h, []); byHost.get(h).push(id); }
  for (const ids of byHost.values()) {
    const removable = ids.filter((id) => !pinned.has(id));
    const excess = ids.length - o.perTarget;
    for (const id of removable.slice(0, Math.max(0, excess))) if (rmScan(root, id)) deleted.push(id);
  }
  let size = dirSize(path.join(root, "scans")) + dirSize(path.join(root, "store"));
  if (size > o.maxBytes) {
    for (const id of scanIds(root)) {
      if (size <= o.maxBytes) break;
      if (pinned.has(id)) continue;
      const s = dirSize(path.join(root, "scans", id));
      if (rmScan(root, id)) { deleted.push(id); size -= s; }
    }
  }
  const blobsRemoved = deleted.length ? gcStore(root) : 0;
  return { deleted, blobsRemoved, bytes: dirSize(path.join(root, "scans")) + dirSize(path.join(root, "store")) };
}

module.exports = { hostOf, baselines, setBaseline, findBaseline, applyRetention, gcStore, scanIds, dirSize, summaries };
