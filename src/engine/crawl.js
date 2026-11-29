"use strict";

// Opt-in bounded crawl (off by default):
//  - breadth-first over links the pages themselves contain: 25 pages, depth 2
//  - same host as the authorized target (plus operator-declared first-party
//    hosts); robots.txt honoured (fetched cookie-less, listed); at least 2 s
//    between page loads; GET navigations to <a href> only - forms are never
//    submitted; logout / delete / cancel / unsubscribe-style links skipped
//  - pages deduplicated by path template (/items/1 and /items/2 = one page)
//  - the most interesting pages are re-scanned in the other session states
// Each crawled page is a full capture pass (quick limits) in the primary state.

const { session } = require("electron");
const { fetchText } = require("./sourcemaps");
const { redactUrl } = require("../redact/mask");
const { template } = require("../model/diff");

const DENY = /(log-?out|sign-?out|logoff|delete|remove|destroy|cancel|unsubscribe|deactivate|disable|revoke|terminate|close-?account|purge|reset|wipe|\/drop\b|\/kill\b)/i;
const ASSET = /\.(png|jpe?g|gif|webp|svg|ico|css|js|mjs|map|json|xml|txt|pdf|zip|gz|mp4|mp3|woff2?|ttf|eot|avi|mov|dmg|exe|apk)(\?|$)/i;
const CRAWL_UA_TOKENS = ["*"];

// robots.txt (RFC 9309): groups by user-agent, longest-match allow/disallow,
// "*" wildcards and "$" anchors.
function parseRobots(text) {
  const groups = []; let cur = null, lastWasAgent = false;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim(); if (!line) continue;
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line); if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === "user-agent") { if (!cur || !lastWasAgent) { cur = { agents: [], rules: [] }; groups.push(cur); } cur.agents.push(v.toLowerCase()); lastWasAgent = true; continue; }
    lastWasAgent = false;
    if (!cur) continue;
    if (k === "allow" || k === "disallow") cur.rules.push({ allow: k === "allow", path: v });
    if (k === "crawl-delay") cur.crawlDelay = parseFloat(v) || null;
  }
  return groups;
}
function robotsAllows(groups, path) {
  const g = groups.find((x) => x.agents.some((a) => a !== "*" && CRAWL_UA_TOKENS.includes(a))) || groups.find((x) => x.agents.includes("*"));
  if (!g) return { allowed: true, rule: null };
  let best = null;
  for (const r of g.rules) {
    if (!r.path) { if (!r.allow) continue; }
    const re = new RegExp("^" + r.path.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*").replace(/\\\$$/, "$"));
    if (r.path && re.test(path) && (!best || r.path.length > best.path.length || (r.path.length === best.path.length && r.allow))) best = r;
  }
  return { allowed: !best || best.allow, rule: best ? (best.allow ? "Allow: " : "Disallow: ") + best.path : null, crawlDelay: g.crawlDelay || null };
}

const LINKS_SOURCE = `(() => { const out = []; for (const a of document.querySelectorAll("a[href]")) { if (out.length >= 500) break; if (a.hasAttribute("download")) continue; const h = a.href; if (!/^https?:/i.test(h)) continue; out.push(h); } return out; })()
//# sourceURL=__rs_scanner__/links.js`;

// opts: { targetUrl, startLinks (raw hrefs from the primary pass), maxPages,
//   maxDepth, delayMs, extraHosts, runPage(url, label) -> { pass, raw } }
async function crawl(ctx, opts, emitScan) {
  const o = Object.assign({ maxPages: 25, maxDepth: 2, delayMs: 2000 }, opts || {});
  const target = new URL(o.targetUrl);
  const hosts = new Set([target.host.toLowerCase()].concat((o.extraHosts || []).map((h) => String(h).toLowerCase())));
  const info = { pages: [], skipped: { robots: 0, denylist: 0, offsite: 0, duplicateTemplate: 0, asset: 0, cap: 0, depth: 0 }, robots: null, limits: { maxPages: o.maxPages, maxDepth: o.maxDepth, delayMs: Math.max(2000, o.delayMs) } };
  // robots.txt (cookie-less, listed).
  let groups = [];
  try {
    const ses = session.fromPartition("rs-metadata");
    const r = await fetchText(target.origin + "/robots.txt", ses, 10000, 512 * 1024);
    emitScan("rs.active", { url: redactUrl(target.origin + "/robots.txt"), purpose: "opt-in crawl: robots.txt", status: r.status });
    groups = r.status >= 200 && r.status < 300 && !/^\s*</.test(r.body) ? parseRobots(r.body) : [];
    info.robots = { status: r.status, groups: groups.length, rules: groups.reduce((a, g) => a + g.rules.length, 0) };
  } catch (e) { info.robots = { error: e.message }; }
  const delay = Math.max(2000, o.delayMs, ((robotsAllows(groups, "/").crawlDelay || 0) * 1000));
  info.limits.delayMs = delay;
  const seenTemplates = new Set([template(target.href)]);
  const queue = [];
  const consider = (href, depth, from) => {
    let u; try { u = new URL(href); } catch (e) { return; }
    u.hash = "";
    if (!/^https?:$/.test(u.protocol) || !hosts.has(u.host.toLowerCase())) { info.skipped.offsite++; return; }
    if (ASSET.test(u.pathname)) { info.skipped.asset++; return; }
    if (DENY.test(u.pathname + u.search)) { info.skipped.denylist++; return; }
    const t = template(u.href);
    if (seenTemplates.has(t)) { info.skipped.duplicateTemplate++; return; }
    const rb = robotsAllows(groups, u.pathname + u.search);
    if (!rb.allowed) { info.skipped.robots++; return; }
    if (depth > o.maxDepth) { info.skipped.depth++; return; }
    seenTemplates.add(t);
    queue.push({ url: u.href, depth, from });
  };
  for (const h of o.startLinks || []) consider(h, 1, target.href);
  let n = 0, last = Date.now();
  while (queue.length) {
    if (ctx.signal && ctx.signal.aborted) { info.aborted = "scan cancelled"; break; }
    if (n >= o.maxPages) { info.skipped.cap += queue.length; break; }
    const job = queue.shift();
    const wait = last + delay - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    n++;
    const label = "crawl-" + n;
    ctx.progress("Crawl (opt-in) page " + n + "/" + o.maxPages + " depth " + job.depth + ": " + redactUrl(job.url), "info");
    emitScan("rs.active", { url: redactUrl(job.url), purpose: "opt-in crawl page " + n + " (depth " + job.depth + ", GET link)", status: null });
    let res = null;
    try { res = await o.runPage(job.url, label); } catch (e) { res = { error: e.message }; }
    last = Date.now();
    const ev = res && res.pass ? res.pass.evidence : null;
    info.pages.push({ n, label, url: redactUrl(job.url), template: redactUrl("https://" + template(job.url)).replace(/^https:\/\//, ""), depth: job.depth, status: ev ? ev.status : null, error: res && res.error ? res.error : null, interest: ev ? interestOf(ev) : 0 });
    // Links of the deepest pages are only counted (skipped.depth), never queued.
    if (ev && res.raw && res.raw.links) for (const h of res.raw.links) consider(h, job.depth + 1, job.url);
  }
  return info;
}

// How worth re-scanning in other states a page is: paywall / payment /
// account signals and API calls.
function interestOf(ev) {
  const d = ev.dom || {};
  const pw = d.paywall || {};
  const inputs = d.sensitiveInputs || [];
  return (pw.totalIndicators || 0) * 3 + (pw.overlayElements || 0) * 5 + inputs.filter((x) => /card|cvc/.test(x.kind)).length * 8 + inputs.filter((x) => x.kind === "password").length * 4 +
    (ev.requests || []).filter((r) => /^(xhr|fetch)$/.test(r.resourceType || "")).length + ((d.jsonld || []).some((j) => j.isAccessibleForFree === false || j.isAccessibleForFree === "False") ? 10 : 0);
}

module.exports = { crawl, parseRobots, robotsAllows, LINKS_SOURCE, DENY, interestOf };
