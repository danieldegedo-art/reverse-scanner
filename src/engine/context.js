"use strict";

// ScanContext: everything one scan needs, passed explicitly (no module-level
// state such as v1's global progress emitter).
//
//   ctx.progress(text, kind)   structured progress for the UI / smoke log
//   ctx.scanDir                per-scan directory (journals, bundle, report)
//   ctx.pool                   worker pool for raw-body work
//   ctx.scanJournal            scan-level journal (source maps, meta)
//   ctx.caps                   effective limits (all disclosed in the report)
//   ctx.signal                 AbortSignal for cancellation
//   ctx.activeRequests         requests the TOOL made itself (listed in the report)

const path = require("path");
const crypto = require("crypto");
const { createScanDir } = require("../store/scandir");
const { Journal } = require("../store/journal");
const { Pool } = require("../workers/pool");

const DEFAULT_CAPS = {
  navTimeoutMs: 30000, settleMaxMs: 12000, settleIdleMs: 1500, minDwellMs: 2000, longLivedMs: 5000,
  domscanTimeoutMs: 12000, bodyDrainMs: 10000, maxBodyBytes: 3 * 1024 * 1024,
  maxTotalBodyBytesPerPass: 40 * 1024 * 1024, maxBodiesPerPass: 400,
  maxSourceMaps: 30, maxSourceMapBytes: 15 * 1024 * 1024, maxSourceMapTotalBytes: 75 * 1024 * 1024, loginStorageTimeoutMs: 5000,
  // Opt-in lazy-chunk fetching bounds (docs/research/04 section 5).
  lazyChunkMax: 150, lazyChunkTotalBytes: 30 * 1024 * 1024, lazyChunkMaxBytes: 2 * 1024 * 1024, lazyChunkRps: 4, lazyChunkDepth: 2,
  journalMaxBytes: 64 * 1024 * 1024,
  // v3 M5 JS code intelligence: script bodies are captured up to this size
  // (the AST stage needs whole bundles); per-scan AST time budget.
  maxJsBodyBytes: 12 * 1024 * 1024, astBudgetMs: 25000,
};

function createScanContext(opts) {
  const o = opts || {};
  const startedAt = o.startedAt || new Date();
  const scanDir = createScanDir(o.rootDir, o.host, startedAt);
  const emit = typeof o.emit === "function" ? o.emit : () => {};
  const caps = Object.assign({}, DEFAULT_CAPS, o.caps || {});
  const controller = o.controller || new AbortController();
  const ctx = {
    id: scanDir.id,
    startedAt,
    scanDir,
    storeRoot: scanDir.storeRoot,
    caps,
    controller,
    signal: controller.signal,
    pool: (() => {
      // Every worker task carries the fingerprint salt (stable per install).
      // Two workers on a dual-core laptop (CPU count - 1, at most 2): CDP
      // handling is I/O-bound, body analysis is not.
      const pool = o.pool || new Pool({ size: Math.max(1, Math.min(2, require("os").cpus().length - 1)), timeoutMs: 30000 });
      const saltHex = o.salt ? Buffer.from(o.salt).toString("hex") : null;
      return { run: (task) => pool.run(saltHex ? Object.assign({ salt: saltHex }, task) : task), close: () => pool.close(), stats: pool.stats };
    })(),
    saltStable: !!o.saltStable,
    // Per-run key for content shingles (paywall text accounting). Memory only.
    contentKey: crypto.randomBytes(32).toString("hex"),
    // Per-run key for value fingerprints inside shapes (equality within this
    // scan only; never written, discarded with the scan).
    runKey: crypto.randomBytes(32).toString("hex"),
    scanJournal: new Journal(path.join(scanDir.dir, "scan.ndjson"), { maxBytes: caps.journalMaxBytes }),
    activeRequests: [],
    diagnostics: [],
    testMode: !!o.testMode,
    optIns: Object.assign({}, o.optIns || {}),
    progress(text, kind) { try { emit({ text, kind: kind || "info" }); } catch (e) {} },
    trace(label, m) { if (process.env.RS_DEBUG) this.progress("[trace " + label + "] " + m, "muted"); },
  };
  return ctx;
}

module.exports = { createScanContext, DEFAULT_CAPS };
