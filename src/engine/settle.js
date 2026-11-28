"use strict";

// Settle: wait until the page is quiet, identically for every pass.
// Quiet = no active network (as judged by the network collector, which
// ignores long-lived/streaming requests and post-load frame resources), idle
// for `idleMs`, at least `minDwellMs` after navigation, bounded by `maxMs`.

async function settle(opts) {
  const { activity, lastActivity, maxMs, idleMs, minDwellMs, longLivedMs, tickMs, signal } = opts;
  const start = Date.now();
  let status = "max-wait", last = { active: 0, longLived: 0, pending: 0 };
  while (Date.now() - start < maxMs) {
    if (signal && signal.aborted) { status = "cancelled"; break; }
    await new Promise((r) => setTimeout(r, tickMs || 250));
    const now = Date.now();
    last = activity(now, idleMs, longLivedMs);
    if (last.active === 0 && now - lastActivity() >= idleMs && now - start >= minDwellMs) { status = "idle"; break; }
  }
  return { status, waitedMs: Date.now() - start, pendingAtEnd: last.pending, longLived: last.longLived };
}

module.exports = { settle };
