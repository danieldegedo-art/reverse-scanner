"use strict";

// Pure robots.txt and crawl-link policy (no Electron). Used by the opt-in
// crawl (src/engine/crawl.js) and by unit tests.
//
// RFC 9309:
//  - groups by user-agent; longest matching rule wins, Allow wins a tie;
//  - "*" matches any sequence, a trailing "$" anchors the end;
//  - 2xx: parse; 4xx ("unavailable"): everything allowed;
//    5xx or unreachable ("unreachable"): COMPLETE DISALLOW (section 2.3.1.4).
// Matching is linear (greedy literal pieces, no regex), so a hostile rule such
// as "Disallow: /*a*a*a*a*b" cannot make it polynomial.

const { SENSITIVE_PARAM } = require("../redact/mask");

const CRAWL_UA_TOKENS = ["*"];

// Links the crawl never follows: logout / destructive / state-changing GET
// verbs and one-time links (magic links, resets, confirmations).
// Destructive words match anywhere (as in v2); state-changing verbs only as a
// whole path segment, a segment prefix ("add-item", "buy_now") or a query
// name, so article slugs such as "/how-to-add-a-theme" are still crawled.
const DENY = /(log-?out|sign-?out|logoff|delete|remove|destroy|cancel|unsubscribe|deactivate|disable|revoke|terminate|close-?account|purge|reset|wipe|\/drop\b|\/kill\b)/i;
const DENY_VERB = /(?:^|\/)(add|buy|purchase|checkout|confirm|verify|activate|accept|join|follow|unfollow|vote|like|claim|redeem|magic|approve|reject|archive|restore|order|pay|subscribe-now|one-?click)(?:[-_][^/]*)?(?:\/|$)/i;
const DENY_QUERY = /^(add|buy|action|do|op|cmd|confirm|vote|like|follow)$/i;

function parseRobots(text) {
  const groups = []; let cur = null, lastWasAgent = false;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim(); if (!line) continue;
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line); if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === "user-agent") { if (!cur || !lastWasAgent) { cur = { agents: [], rules: [] }; groups.push(cur); } cur.agents.push(v.toLowerCase()); lastWasAgent = true; continue; }
    lastWasAgent = false;
    if (!cur) continue;
    if ((k === "allow" || k === "disallow") && cur.rules.length < 2000) cur.rules.push({ allow: k === "allow", path: v.slice(0, 512) });
    if (k === "crawl-delay") cur.crawlDelay = parseFloat(v) || null;
  }
  return groups;
}

// Linear glob match of a robots rule path against a URL path (prefix match
// unless anchored with a trailing "$").
function ruleMatches(rule, p) {
  let pat = String(rule);
  const anchored = pat.endsWith("$");
  if (anchored) pat = pat.slice(0, -1);
  const pieces = pat.split("*");
  if (!p.startsWith(pieces[0])) return false;
  let pos = pieces[0].length;
  if (pieces.length === 1) return anchored ? pos === p.length : true;
  for (let i = 1; i < pieces.length - 1; i++) {
    const at = p.indexOf(pieces[i], pos);
    if (at < 0) return false;
    pos = at + pieces[i].length;
  }
  const last = pieces[pieces.length - 1];
  if (!anchored) return p.indexOf(last, pos) >= 0;
  return p.length - last.length >= pos && p.endsWith(last);
}

function robotsAllows(groups, p) {
  const g = groups.find((x) => x.agents.some((a) => a !== "*" && CRAWL_UA_TOKENS.includes(a))) || groups.find((x) => x.agents.includes("*"));
  if (!g) return { allowed: true, rule: null };
  let best = null;
  for (const r of g.rules) {
    if (!r.path) continue; // "Disallow:" (empty) allows everything; "Allow:" (empty) is a no-op
    if (ruleMatches(r.path, p) && (!best || r.path.length > best.path.length || (r.path.length === best.path.length && r.allow))) best = r;
  }
  return { allowed: !best || best.allow, rule: best ? (best.allow ? "Allow: " : "Disallow: ") + best.path : null, crawlDelay: g.crawlDelay || null };
}

// What a robots.txt fetch outcome means for the crawl (RFC 9309 2.3.1).
//   { mode: "parsed" | "allow-all" | "disallow-all", reason }
function robotsPolicy(status, body, error) {
  if (error || status == null) return { mode: "disallow-all", reason: "robots.txt unreachable (" + (error || "no response") + "): RFC 9309 complete disallow" };
  if (status >= 500) return { mode: "disallow-all", reason: "robots.txt HTTP " + status + ": RFC 9309 complete disallow" };
  if (status >= 400) return { mode: "allow-all", reason: "robots.txt HTTP " + status + " (unavailable): everything allowed" };
  if (status >= 200 && status < 300) {
    if (/^\s*</.test(String(body || ""))) return { mode: "allow-all", reason: "robots.txt is an HTML page (soft 404): everything allowed" };
    return { mode: "parsed", reason: null };
  }
  return { mode: "disallow-all", reason: "robots.txt HTTP " + status + " (unexpected): complete disallow" };
}

// Should the crawl skip this link? Returns a reason or null.
function denyReason(u) {
  if (DENY.test(u.pathname + u.search)) return "denylist";
  if (DENY_VERB.test(u.pathname)) return "denylist";
  for (const k of u.searchParams.keys()) if (SENSITIVE_PARAM.test(k) || DENY_QUERY.test(k)) return "denylist";
  return null;
}

module.exports = { parseRobots, robotsAllows, robotsPolicy, ruleMatches, denyReason, DENY, DENY_VERB, CRAWL_UA_TOKENS };
