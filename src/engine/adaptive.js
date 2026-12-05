"use strict";

// Adaptive load policy (pure; unit tested). After every load of a pass the
// policy reads a value-free summary of what the load showed and decides:
// load again, wait first (the site asked to slow down), switch to a sibling
// article (meter probe), or stop - always within a hard cap.
//
//   guest     at least 3 loads; until the wall appears and one more load
//             confirms it stays; while a view counter moves; a wall that
//             comes and goes is followed until the pattern is clear
//             (variance); no wall and no moving counter after 4 loads on an
//             article -> up to 8 sibling articles (the site may count
//             distinct articles); stops on a bot challenge
//   session   2 loads (more if the session itself meets a wall); stops at
//             once when the session looks logged out (expired) or is
//             challenged
//   path      one load of an upgrade-path page (one more only after a
//             429 / 5xx back-off); stops on a bot challenge
// Both back off on 429 / 5xx: wait Retry-After (at most 30 s) once, then
// stop. Every stop carries a plain reason for the report.

const RETRY_MAX_S = 30;

// summary = { wall, docStatus, retryAfterSec, challenged, loginVerdict,
//             counters: { key: number }, articleLike, url }
function createPolicy(opts) {
  const o = Object.assign({ kind: "guest", minLoads: 3, maxLoads: 12, sessionLoads: 2, siblingMax: 8, probeAfter: 4 }, opts || {});
  const hist = [];
  let retried = false, probing = false, siblingsUsed = 0;
  const siblings = (o.siblings || []).slice();
  const countersMoved = () => {
    const keys = new Set(hist.flatMap((h) => Object.keys(h.counters || {})));
    for (const k of keys) { const vals = hist.map((h) => (h.counters || {})[k]).filter((v) => typeof v === "number"); if (new Set(vals).size > 1) return true; }
    return false;
  };
  function after(i, s) {
    const sum = Object.assign({ wall: false, counters: {} }, s || {});
    hist.push(sum);
    const stop = (reason, plain) => ({ stop: true, reason, plain });
    if (sum.challenged) return stop("bot-challenge", "the site's bot protection showed a challenge (we never solve or get around it)");
    if (sum.docStatus === 429 || (sum.docStatus >= 500 && sum.docStatus < 600)) {
      if (!retried && (sum.retryAfterSec == null || sum.retryAfterSec <= RETRY_MAX_S)) { retried = true; return { stop: false, waitMs: Math.max(3000, (sum.retryAfterSec || 5) * 1000), reason: "backoff", plain: "the site answered " + sum.docStatus + "; waiting " + Math.max(3, sum.retryAfterSec || 5) + " s before one more try" }; }
      return stop("site-busy", "the site answered " + sum.docStatus + (sum.retryAfterSec ? " and asked us to wait " + sum.retryAfterSec + " s" : "") + "; we stopped loading to stay polite");
    }
    if (o.kind === "path") return stop("done", "page visited");
    if (i >= o.maxLoads) return stop("cap", "the load limit (" + o.maxLoads + ") was reached");
    if (o.kind === "session") {
      if (i === 1 && sum.loginVerdict === "logged-out") return stop("expired", "the saved login looked logged out");
      const walls = hist.map((h) => h.wall);
      if (i < o.sessionLoads) return { stop: false };
      if (walls[walls.length - 1] && !walls[0] && i < o.sessionLoads + 2) return { stop: false, reason: "session-wall", plain: "the session met a wall on load " + i };
      return stop("done", "enough loads for this session");
    }
    // Guest.
    const walls = hist.map((h) => h.wall);
    const first = walls.indexOf(true);
    const reopened = first >= 0 && walls.slice(first).some((w) => !w);
    if (reopened) {
      const opens = walls.filter((w) => !w).length, closes = walls.filter((w) => w).length;
      if ((opens >= 2 && closes >= 2) || i >= 6) return stop("variance", "the wall came and went between loads");
      return { stop: false, reason: "variance", plain: "the wall came and went; loading again to see the pattern" };
    }
    if (first >= 0) {
      // A wall: one more load confirms it stays (and shows the counter).
      if (i - first >= 2 || (first === 0 && i >= 2)) return stop("wall", first === 0 ? "the wall showed from the first load" : "the wall appeared on load " + (first + 1) + " and stayed");
      return probing && siblings.length ? { stop: false, nextUrl: siblings.shift(), reason: "probe" } : { stop: false, reason: "confirm-wall" };
    }
    if (probing) {
      if (siblingsUsed < o.siblingMax && siblings.length) { siblingsUsed++; return { stop: false, nextUrl: siblings.shift(), reason: "probe", plain: "visiting another article to count toward the free limit" }; }
      return stop("no-wall", "no wall within " + i + " loads, " + siblingsUsed + " of them other articles");
    }
    if (i < o.minLoads) return { stop: false };
    if (countersMoved()) return { stop: false, reason: "meter", plain: "a view counter is moving; loading again to find the limit" };
    if (i >= o.probeAfter && sum.articleLike && siblings.length && o.allowProbe !== false) {
      probing = true; siblingsUsed = 1;
      return { stop: false, nextUrl: siblings.shift(), reason: "probe", plain: "the counter did not move on reloads; visiting other articles of the site, as a reader would" };
    }
    if (i >= o.probeAfter) return stop("no-wall", "no wall and no moving counter within " + i + " loads");
    return { stop: false };
  }
  return { after, history: () => hist.slice(), kind: o.kind, setSiblings: (xs) => { siblings.length = 0; for (const x of (xs || []).slice(0, o.siblingMax)) siblings.push(x); }, siblingsLeft: () => siblings.length };
}

// Sibling article links for the meter probe: same host, same path shape as
// the target (same depth and first segment, e.g. /story/{x}), not the target
// itself, no destructive / state-changing link, allowed by robots.txt.
function siblingLinks(targetUrl, links, allows, max) {
  let t; try { t = new URL(targetUrl); } catch (e) { return []; }
  const { denyReason } = require("./robots");
  const segs = t.pathname.split("/").filter(Boolean);
  const out = [], seen = new Set([t.pathname]);
  for (const h of links || []) {
    let u; try { u = new URL(h, t); } catch (e) { continue; }
    if (u.host !== t.host || !/^https?:$/.test(u.protocol)) continue;
    const ss = u.pathname.split("/").filter(Boolean);
    if (ss.length !== segs.length || !ss.length || ss[0] !== segs[0] || seen.has(u.pathname)) continue;
    if (/\.(png|jpe?g|gif|svg|css|js|json|xml|pdf|zip)$/i.test(u.pathname)) continue;
    if (denyReason(u)) continue;
    if (allows && !allows(u.pathname + u.search)) continue;
    seen.add(u.pathname); u.hash = "";
    out.push(u.href);
    if (out.length >= (max || 8)) break;
  }
  return out;
}

module.exports = { createPolicy, siblingLinks, RETRY_MAX_S };
