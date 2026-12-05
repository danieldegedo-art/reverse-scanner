"use strict";

// Scan profiles: pure data turned into an effective scan configuration. The
// effective configuration is stored in every bundle (scan.config), so a report
// always says exactly which limits were in force.
//
//   quick     ~1 min    one load per state, small caps, no screenshots
//   standard  3-4 min   two loads per state (meter observation), default caps
//   deep      <=15 min  five loads, long late-observation window, tall
//                       viewport (lazy content loads without any input),
//                       script sources, stylesheets, more source maps

const { DEFAULT_CAPS } = require("./context");

const PROFILES = {
  quick: {
    label: "Quick", etaMinutes: 1, loads: 1, betweenLoadsMs: 0,
    caps: { settleMaxMs: 8000, minDwellMs: 1500, maxBodyBytes: 1 * 1024 * 1024, maxTotalBodyBytesPerPass: 15 * 1024 * 1024, maxBodiesPerPass: 200,
      maxSourceMaps: 0, scriptInventory: "metadata", screenshots: false, cssInventory: false, viewportHeight: 900, passDeadlineMs: 60000,
      cdpTotalBuffer: 48e6, cdpResourceBuffer: 8e6, maxStreamBytes: 256 * 1024, maxStreamBytesPerPass: 2 * 1024 * 1024,
      maxJsBodyBytes: 4 * 1024 * 1024, astBudgetMs: 10000 },
  },
  standard: {
    label: "Standard", etaMinutes: 4, loads: 2, betweenLoadsMs: 3000,
    caps: { settleMaxMs: 12000, minDwellMs: 2000, maxSourceMaps: 30, scriptInventory: "metadata", screenshots: true, cssInventory: false, viewportHeight: 900, passDeadlineMs: 150000,
      cdpTotalBuffer: 100e6, cdpResourceBuffer: 12e6, maxStreamBytes: 512 * 1024, maxStreamBytesPerPass: 8 * 1024 * 1024 },
  },
  deep: {
    label: "Deep", etaMinutes: 15, loads: 5, betweenLoadsMs: 3000,
    caps: { settleMaxMs: 20000, minDwellMs: 15000, maxTotalBodyBytesPerPass: 80 * 1024 * 1024, maxBodiesPerPass: 800, maxSourceMaps: 30,
      scriptInventory: "source", screenshots: true, cssInventory: true, viewportHeight: 2400, passDeadlineMs: 360000,
      cdpTotalBuffer: 200e6, cdpResourceBuffer: 20e6, maxStreamBytes: 1024 * 1024, maxStreamBytesPerPass: 16 * 1024 * 1024,
      astBudgetMs: 90000 },
  },
};

// The one plan the app runs (zero configuration): the deepest safe capture
// (deep caps: bodies, script sources, stylesheets, source maps, AST budget,
// tall viewport) with adaptive loads instead of a fixed count - guests up to
// 12 loads, sessions up to 4 (src/engine/adaptive.js decides) - and a
// shorter dwell, since loads repeat until the wall shows. Guest pages get
// screenshots; session pages never do.
PROFILES.auto = {
  label: "Automatic", etaMinutes: 6, loads: 12, sessionLoads: 4, betweenLoadsMs: 2500, adaptive: true,
  // Read ALL of the site's own code: a separate code budget (code files are
  // read once per pass), every script source, every source map and lazily
  // loaded chunk of the site and its code hosts (cookie-less, polite rate).
  caps: Object.assign({}, PROFILES.deep.caps, { minDwellMs: 3000, settleMaxMs: 15000, passDeadlineMs: 600000,
    maxCodeBodiesPerPass: 4000, maxCodeBytesPerPass: 250 * 1024 * 1024, maxBodiesPerPass: 1500, maxTotalBodyBytesPerPass: 120 * 1024 * 1024,
    maxScriptSources: 4000, maxScriptSourceBytes: 250 * 1024 * 1024, maxSourceMaps: 400, maxSourceMapTotalBytes: 300 * 1024 * 1024,
    lazyChunkMax: 3000, lazyChunkTotalBytes: 250 * 1024 * 1024, lazyChunkMaxBytes: 8 * 1024 * 1024, lazyChunkRps: 5, lazyChunkDepth: 3, astBudgetMs: 240000 }),
};

// opts: { profile, loads, caps (overrides) } -> { profile, loads, betweenLoadsMs, caps }
function resolveProfile(opts) {
  const o = opts || {};
  const name = PROFILES[o.profile] ? o.profile : "standard";
  const p = PROFILES[name];
  const loads = Math.max(1, Math.min(p.adaptive ? 12 : 10, parseInt(o.loads, 10) || p.loads));
  const caps = Object.assign({}, DEFAULT_CAPS, p.caps, o.caps || {});
  return { profile: name, label: p.label, etaMinutes: p.etaMinutes, loads, sessionLoads: p.sessionLoads || loads, adaptive: !!p.adaptive, betweenLoadsMs: o.betweenLoadsMs != null ? o.betweenLoadsMs : p.betweenLoadsMs, caps };
}

function listProfiles() {
  return Object.entries(PROFILES).filter(([id]) => id !== "auto").map(([id, p]) => ({ id, label: p.label, etaMinutes: p.etaMinutes, loads: p.loads }));
}

module.exports = { PROFILES, resolveProfile, listProfiles };
