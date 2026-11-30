"use strict";

// Security-support window of the bundled Electron line (pure; shown in every
// report). Electron supports the latest three majors; a major leaves support
// when the third newer one ships. The 43.x line is the last one that runs on
// macOS 12 Monterey (Electron 44 requires macOS 13).
// Source: docs/research/v3/08-capture-engine-platform.md (verified 2026-11-29).

const SUPPORT_END = {
  43: "2027-01-05",
};

function engineSupport(electronVersion, now) {
  const major = parseInt(String(electronVersion || "").split(".")[0], 10);
  const end = SUPPORT_END[major] || null;
  const t = now instanceof Date ? now.getTime() : Date.now();
  if (!end) return { major: Number.isFinite(major) ? major : null, supportEnds: null, status: Number.isFinite(major) && major < 43 ? "end-of-life (unpatched)" : "unknown" };
  const ended = t > Date.parse(end + "T00:00:00Z");
  return { major, supportEnds: end, status: ended ? "end-of-life (unpatched since " + end + ")" : "supported until " + end };
}

module.exports = { engineSupport, SUPPORT_END };
