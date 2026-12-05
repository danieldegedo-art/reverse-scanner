"use strict";

// The paywall flow (pure): the upgrade path as the scan walked it, every
// paywall-related endpoint connected to it, the payment services the flow
// uses, and how much of the site the scan covered - with numbers, so the
// report can say what it saw and how much it may have missed.
//
//   states     per state (each saved login, the guest): the entry page, its
//              redirects, the page it ended on, then every upgrade-path page
//              visited (linked from where, status, where it ended up) with
//              the paywall requests each page made; where the flow continues
//              on another domain (a hosted checkout: recorded, never visited)
//   endpoints  every paywall-related endpoint: called (by whom, where, with
//              which status) or named only in the site's code (never called);
//              why it counts (its address, or the plan / billing fields its
//              answer carries); payment providers' endpoints as integration
//              facts only (method, address template, status)
//   services   payment providers seen (scripts, calls, hosted pages)
//   coverage   code files read of all found (by host), lazily loaded code and
//              source maps, upgrade pages visited of linked, endpoints called
//              / code-only, and an upper bound of what may be missed

const { sampleOf } = require("../api");
const { findOperation } = require("../../model/ids");
const { parseUrl } = require("../derive");
const { isNonDecisionPath, strongGatePath } = require("../gate-vocab");
const { clsOf } = require("../../engine/upgrade-walk");
const { registrableDomain } = require("../../shared/psl");
const { ownHostsOf } = require("../../shared/codehosts");
const { passRole } = require("../../model/evidence");
const { shapePaths } = require("./observe");

// Paywall areas of an endpoint address (first match wins).
const AREAS = [
  ["checkout", /(checkout|cart|payment[_-]?intent|setup[_-]?intent|purchase|place[_-]?order|orders?(\/|$))/i],
  ["payment method", /(payment[_-]?methods?|cards?(\/|$)|wallets?(\/|$)|paypal|apple[_-]?pay|google[_-]?pay)/i],
  ["subscription", /(subscri|membership|renew)/i],
  ["billing", /(billing|invoice|receipt|tax(\/|$|[_-])|vat(\/|$)|customer[_-]?portal|portal[_-]?session)/i],
  ["upgrade", /(upgrade|downgrade|unlock|change[_-]?plan|switch[_-]?plan)/i],
  ["plans and prices", /(pric(e|es|ing)|plans?(\/|$|[_-])|tiers?(\/|$)|products?(\/|$)|skus?(\/|$)|offers?(\/|$)|packages?(\/|$))/i],
  ["trial", /trial/i],
  ["credits", /(credits?|top[_-]?up|balance)/i],
  ["coupon", /(coupon|promo|discount|voucher|referral|gift)/i],
  ["usage limits", /(usage|quota|limits?(\/|$)|rate[_-]?limit|meter)/i],
  ["entitlement", /(entitle|paywall|eligib|access[_-]?check|capabilit|feature[_-]?access)/i],
  ["seats", /(seats?(\/|$)|licen[cs]e)/i],
];
// Context endpoints: they count only when their answer carries plan,
// billing or limit fields (outside feature-switch lists).
const CONTEXT = /(bootstrap|account|me(\/|$)|profile|users?(\/|$)|organi[sz]ations?|session|settings|app[_-]?start|init)/i;
// Code-only addresses: media and other files are not endpoints; addresses
// without a data-address shape are pages of the app (listed separately).
const ASSET = /\.(mp4|webm|mov|mp3|ogg|wav|png|jpe?g|gif|svg|webp|avif|ico|css|woff2?|ttf|otf|eot|map|pdf|zip|txt|md|wasm|js|mjs)$/i;
const DATA_ADDR = /(^|\/)(api|edge-api|graphql|gql|rpc|trpc|v\d+|_next\/data|ajax|rest|backend|svc|services?)(\/|$)|\.json$/i;

// Payment providers by host (integration facts only).
const PAY_VENDORS = [
  ["Stripe", /(^|\.)(stripe\.com|stripe\.network|stripecdn\.com)$/i],
  ["PayPal", /(^|\.)(paypal\.com|paypalobjects\.com|braintreegateway\.com|braintree-api\.com)$/i],
  ["Paddle", /(^|\.)paddle\.(com|io)$/i],
  ["Chargebee", /(^|\.)chargebee\.com$/i],
  ["Recurly", /(^|\.)recurly\.com$/i],
  ["Adyen", /(^|\.)adyen\.com$/i],
  ["Klarna", /(^|\.)klarna\.com$/i],
  ["Google Pay", /^pay\.google\.com$|(^|\.)payments\.google\.com$/i],
  ["Apple Pay", /(^|\.)applepay\.cdn-apple\.com$|^apple-pay-gateway/i],
  ["Lemon Squeezy", /(^|\.)lemonsqueezy\.com$/i],
  ["FastSpring", /(^|\.)fastspring\.com$/i],
  ["Zuora", /(^|\.)zuora\.com$/i],
  ["Shopify Checkout", /^checkout\.shopify\.com$/i],
];
const vendorOf = (host) => { const v = PAY_VENDORS.find(([, re]) => re.test(String(host || "").replace(/:\d+$/, ""))); return v ? v[0] : null; };
const areaOf = (template) => { const a = AREAS.find(([, re]) => re.test(String(template || ""))); return a ? a[0] : null; };
const isScript = (r) => r.resourceType === "script" || /javascript|ecmascript/i.test(String(r.mimeType || ""));

// Gate-relevant field names in an answer (feature-switch lists excluded).
function gateFieldsOf(op) {
  const out = new Set();
  for (const r of Object.values((op && op.responses) || {})) {
    for (const p of shapePaths(r.shape, "", [], 0)) {
      if (isNonDecisionPath(p)) continue;
      if (strongGatePath(p)) out.add(p.replace(/\.\[\]/g, "[]"));
      if (out.size >= 12) break;
    }
  }
  return Array.from(out);
}

// Why an endpoint belongs to the paywall flow, or null.
function relation(op, onPath) {
  const area = areaOf(op.template);
  if (area) return { area, why: "its address names " + area };
  const fields = op.codeOnly ? [] : gateFieldsOf(op);
  if (fields.length) return { area: CONTEXT.test(op.template) ? "account and plan data" : "carries plan fields", why: "its answer carries " + fields.slice(0, 4).join(", "), fields };
  if (onPath && !op.codeOnly && op.firstParty) return { area: "called on an upgrade page", why: "called while an upgrade-path page loaded" };
  return null;
}

function codeCoverage(bundle, isOwn) {
  const files = new Map();
  const readUrls = new Set();
  for (const p of bundle.passes || []) {
    for (const x of p.evidence.inlineStatic || []) { const m = / (https?:\/\/\S+)$/.exec(String(x.source || "")); if (m) readUrls.add(m[1].split("#")[0]); }
  }
  const reasonOf = (r) => { const s = String(r.bodyStatus || ""); return /cap|budget|share|limit/i.test(s) ? "a reading limit was reached" : /already read/i.test(s) ? null : "the file could not be read"; };
  for (const p of bundle.passes || []) {
    if (passRole(p, bundle).kind === "leak") continue;
    for (const r of p.evidence.requests || []) {
      if (!isScript(r)) continue;
      const u = parseUrl(r.url);
      if (!u || !isOwn(u.hostname)) continue;
      const k = u.origin + u.pathname;
      const read = !!(r.static || r.bodyCaptured || readUrls.has(r.url) || /already read/i.test(String(r.bodyStatus || "")));
      const cur = files.get(k);
      if (!cur) files.set(k, { host: u.hostname, read, why: read ? null : reasonOf(r) });
      else if (read && !cur.read) { cur.read = true; cur.why = null; }
    }
  }
  const byHost = new Map();
  const unread = {};
  for (const f of files.values()) {
    const h = byHost.get(f.host) || { host: f.host, found: 0, read: 0 };
    h.found++; if (f.read) h.read++;
    byHost.set(f.host, h);
    if (!f.read) unread[f.why || "the file could not be read"] = (unread[f.why || "the file could not be read"] || 0) + 1;
  }
  const loaded = { found: files.size, read: Array.from(files.values()).filter((f) => f.read).length };
  const ci = (bundle.chunks && bundle.chunks.info) || null;
  const lazy = ci ? {
    found: Math.max(0, (ci.candidates || 0) - ((ci.skipped && ci.skipped.alreadyLoaded) || 0) - ((ci.skipped && ci.skipped.thirdParty) || 0) - ((ci.skipped && ci.skipped.badExtension) || 0)),
    read: ci.fetched || 0, failed: ci.failed || 0, overCap: (ci.skipped && ci.skipped.overCap) || 0, notOwn: (ci.skipped && ci.skipped.thirdParty) || 0, ran: true,
  } : { found: 0, read: 0, failed: 0, overCap: 0, notOwn: 0, ran: false };
  if (lazy.overCap) unread["a reading limit was reached"] = (unread["a reading limit was reached"] || 0) + lazy.overCap;
  if (lazy.failed) unread["the file could not be read"] = (unread["the file could not be read"] || 0) + lazy.failed;
  const sm = bundle.sourceMaps || {};
  const mapsAll = sm.results || [];
  const maps = { referenced: mapsAll.length + (sm.overCap || 0), read: mapsAll.filter((m) => m.ok || m.status === 200).length, overCap: sm.overCap || 0, notOwn: (sm.skippedThirdParty || []).length };
  const found = loaded.found + lazy.found;
  const read = loaded.read + lazy.read;
  return { found, read, unread: found - read, unreadWhy: unread, loaded, lazy, maps, byHost: Array.from(byHost.values()).sort((a, b) => b.found - a.found).slice(0, 8) };
}

function buildFlow(bundle, facts) {
  const f = facts || {};
  const target = parseUrl(bundle.scan && bundle.scan.target);
  const site = target ? registrableDomain(target.hostname) : null;
  const ownHosts = new Set(ownHostsOf(bundle));
  const isOwn = (h) => { const x = String(h || "").replace(/:\d+$/, "").toLowerCase(); return (site && registrableDomain(x) === site) || ownHosts.has(x); };
  const ops = (f.api && f.api.operations) || [];
  const called = ops.filter((o) => !o.codeOnly);
  const walk = bundle.paywallPath || null;
  const pathLabels = new Set(walk ? (walk.states || []).flatMap((s) => (s.steps || []).map((x) => x.label)) : []);

  // Requests per pass, mapped to operations.
  const perPass = new Map();
  const services = new Map();
  for (const p of bundle.passes || []) {
    const role = passRole(p, bundle);
    if (role.kind === "leak") continue;
    const list = [];
    for (const r of p.evidence.requests || []) {
      const u = parseUrl(r.url);
      const vend = u ? vendorOf(u.hostname) : null;
      if (vend) {
        const sv = services.get(vend) || { name: vend, hosts: new Set(), scripts: 0, calls: 0, pages: 0, states: new Set(), passes: new Set() };
        sv.hosts.add(u.hostname); sv.states.add(role.state); sv.passes.add(p.label);
        if (isScript(r)) sv.scripts++; else if (r.resourceType === "document" || r.resourceType === "iframe") sv.pages++; else sv.calls++;
        services.set(vend, sv);
      }
      const s = sampleOf(p, r, bundle);
      if (!s) continue;
      const op = findOperation(called, s.method, s.host, s.path);
      list.push({ op, s, r });
    }
    perPass.set(p.label, list);
  }

  // The endpoint map.
  const byKey = new Map();
  for (const op of called) {
    const passesOf = Array.from(new Set((op.evidence || []).map((e) => e.pass)));
    const onPath = passesOf.some((l) => pathLabels.has(l));
    const vend = vendorOf(op.host);
    const rel = vend ? { area: "payment provider (" + vend + ")", why: "a call to " + vend } : relation(op, onPath);
    if (!rel) continue;
    if (!vend && !op.firstParty) continue;
    byKey.set(op.key, {
      key: op.key, method: op.method, host: op.host, template: op.template, firstParty: !!op.firstParty, vendor: vend,
      seen: "called", area: rel.area, why: rel.why, fields: rel.fields || [],
      count: op.count || 0, states: op.states || [], statusByState: op.statusByState || {},
      pages: [], evidence: (op.evidence || []).slice(0, 3),
    });
  }
  for (const [label, list] of perPass) for (const x of list) {
    const e = x.op && byKey.get(x.op.key);
    if (e && !e.pages.includes(label) && e.pages.length < 12) e.pages.push(label);
  }
  const codePages = [];
  for (const op of ops.filter((o) => o.codeOnly && o.firstParty !== false)) {
    const area = areaOf(op.template);
    if (!area || ASSET.test(op.template)) continue;
    if (!DATA_ADDR.test(op.template)) { if (codePages.length < 60) codePages.push({ host: op.host, path: op.template, area }); continue; }
    byKey.set(op.key, { key: op.key, method: op.method, host: op.host, template: op.template, firstParty: true, vendor: null, seen: "code-only", area, why: "named in the site's code (its address names " + area + "); never called by the tool", fields: [], count: 0, states: [], statusByState: {}, pages: [], evidence: [] });
  }
  const areaRank = new Map(AREAS.map(([a], i) => [a, i]));
  const endpoints = Array.from(byKey.values()).sort((a, b) => (a.seen === b.seen ? 0 : a.seen === "called" ? -1 : 1) || ((areaRank.has(a.area) ? areaRank.get(a.area) : 50) - (areaRank.has(b.area) ? areaRank.get(b.area) : 50)) || a.key.localeCompare(b.key));
  const MAX_EP = 400;

  // Steps with their paywall requests.
  const callsOf = (label) => {
    const list = perPass.get(label) || [];
    const out = [], seen = new Set();
    let other = 0;
    for (const x of list) {
      const e = x.op && byKey.get(x.op.key);
      if (!e) { other++; continue; }
      const k = e.key + "|" + (x.s.status || 0);
      if (seen.has(k)) continue;
      seen.add(k);
      if (out.length < 40) out.push({ key: e.key, method: e.method, host: e.host, template: e.template, status: x.s.status || null, area: e.area, vendor: e.vendor, ref: { t: "req", pass: label, id: x.r.requestId } });
    }
    return { calls: out, other };
  };
  const passByLabel = new Map((bundle.passes || []).map((p) => [p.label, p]));
  const states = [];
  const walkStates = walk ? walk.states || [] : [];
  const statePasses = (bundle.passes || []).filter((p) => /^(primary|compare|record)$/.test(passRole(p, bundle).kind));
  for (const p of statePasses) {
    const role = passRole(p, bundle);
    const w = walkStates.find((s) => s.label === p.label) || null;
    const pe = p.evidence;
    const entry = { label: p.label, url: pe.requestedUrl || (bundle.scan && bundle.scan.target) || null, status: pe.status || null, redirects: (pe.redirectChain || []).map((h) => ({ url: h.url, status: h.status })).slice(0, 10), finalUrl: pe.finalUrl || null, finalCls: w ? w.entry.finalCls : pe.finalUrl ? clsOf(pe.finalUrl) : null, movedInPage: !!(pe.clientRedirects && pe.clientRedirects.length) || (pe.spaNavigations || []).length > 0 };
    Object.assign(entry, callsOf(p.label));
    const steps = w ? (w.steps || []).map((x) => Object.assign({}, x, callsOf(x.label), { redirects: ((passByLabel.get(x.label) || { evidence: {} }).evidence.redirectChain || []).map((h) => ({ url: h.url, status: h.status })).slice(0, 10) })) : [];
    states.push({ label: p.label, kind: role.state, entry, steps, offsite: w ? w.offsite || [] : [], linked: w ? w.linked : null, visited: w ? w.visited : 0, skipped: w ? w.skipped : null, stop: w ? w.stop : null });
  }

  // Coverage.
  const code = codeCoverage(bundle, isOwn);
  const pages = walk ? {
    ran: !walk.error, error: walk.error || null, visited: walk.visited || 0, linked: walkStates.reduce((a, s) => a + (s.linked || 0), 0),
    notVisited: walkStates.reduce((m, s) => { for (const [k, v] of Object.entries(s.skipped || {})) m[k] = (m[k] || 0) + v; return m; }, {}),
    stopped: walk.stopped || null, caps: walk.caps || null,
  } : { ran: false, visited: 0, linked: 0, notVisited: {}, stopped: null, caps: null };
  const st = (f.static && f.static) || {};
  const apiStats = (f.api && f.api.stats) || {};
  const capsHit = [];
  for (const p of bundle.passes || []) for (const c of p.evidence.capLedger || []) if (/code|script|bodies|body size|endpoints|operations/i.test(c.name) && c.dropped) capsHit.push({ pass: p.label, name: c.name, limit: c.limit, dropped: c.dropped });
  const calledN = endpoints.filter((e) => e.seen === "called").length;
  const codeOnlyN = endpoints.filter((e) => e.seen === "code-only").length;
  const coverage = {
    code, pages,
    endpoints: { called: calledN, calledFirstParty: endpoints.filter((e) => e.seen === "called" && e.firstParty).length, codeOnly: codeOnlyN, droppedFromLists: (apiStats.codeOnlyDropped || 0) + (st.endpointsDropped || 0), allCalled: called.length, allCodeOnly: ops.length - called.length },
    // What may be missing: code that was not read can name more endpoints;
    // a limit that dropped list entries means "at least".
    possiblyMissed: { unreadCodeFiles: code.unread, unvisitedPages: (pages.notVisited.cap || 0) + (pages.notVisited.depth || 0), listsCapped: (apiStats.codeOnlyDropped || 0) + (st.endpointsDropped || 0) > 0 },
    capsHit: capsHit.slice(0, 20),
    complete: pages.ran && code.found > 0 && code.unread === 0 && !(pages.notVisited.cap || pages.notVisited.depth) && !((apiStats.codeOnlyDropped || 0) + (st.endpointsDropped || 0)) && !pages.stopped,
  };

  return {
    version: 1,
    states,
    endpoints: endpoints.slice(0, MAX_EP), endpointsTotal: endpoints.length,
    codePages,
    services: Array.from(services.values()).map((s) => ({ name: s.name, hosts: Array.from(s.hosts).slice(0, 8), scripts: s.scripts, calls: s.calls, pages: s.pages, states: Array.from(s.states), passes: Array.from(s.passes).slice(0, 12) })),
    offsite: Array.from(new Map(states.flatMap((s) => s.offsite).map((x) => [x.host + "|" + x.cls, x])).values()),
    coverage,
  };
}

// ------------------------------------------------------------ plain words
const CLS_PLAIN = { upgrade: "the upgrade page", plans: "a plans page", checkout: "a checkout page", billing: "a billing page", subscribe: "a subscription page", trial: "a trial page", credits: "a credits page", seats: "a seats page", login: "the login page", other: "another page" };
const STATUS_PLAIN = { 400: "a bad request", 401: "asked to log in", 402: "payment required", 403: "refused", 404: "not found", 409: "a conflict", 410: "gone", 429: "too many requests" };
const statusPlain = (n) => (n == null ? "no answer" : STATUS_PLAIN[n] || (n >= 500 ? "a server error" : n >= 400 ? "an error" : n >= 300 ? "a redirect" : "answered normally"));
const q = (x) => "\"" + String(x).replace(/"/g, "'") + "\"";
const n = (x) => Number(x || 0).toLocaleString("en-US");
const plural = (k, one, many) => (k === 1 ? one : many || one + "s");
const listText = (xs, k) => { const a = xs.slice(0, k || 4); const more = xs.length - a.length; const t = a.length <= 1 ? a.join("") : a.slice(0, -1).join(", ") + " and " + a[a.length - 1]; return more > 0 ? a.join(", ") + " and " + more + " more" : t; };
const whoState = (s, names) => (s.kind === "guest" ? "As a guest" : "With your saved login " + q((names && names[s.label]) || s.label));
const reqText = (c) => q(c.method + " " + (c.vendor ? c.host : "") + c.template) + " (" + c.area + ", " + statusPlain(c.status) + ")";

// The flow as plain lines (report section THE PAYWALL FLOW and the app card).
function flowPlain(flow, names) {
  const out = [];
  if (!flow || flow.error) { out.push("Not determined: the flow could not be built" + (flow && flow.error ? " (" + flow.error + ")" : "") + "."); return out; }
  for (const s of flow.states || []) {
    out.push(whoState(s, names) + ":");
    const e = s.entry;
    const moved = e.finalUrl && e.url && e.finalUrl.split("#")[0] !== e.url.split("#")[0];
    const how = (e.redirects || []).length ? "the site sent you on to" : e.movedInPage ? "the page moved itself to" : "it ended on";
    out.push("  1. Opened " + (e.url || "the page") + (moved ? "; " + how + " " + e.finalUrl + (e.finalCls && e.finalCls !== "other" ? " (" + (CLS_PLAIN[e.finalCls] || e.finalCls) + ")" : "") : "") + ": " + statusPlain(e.status) + "." + (e.finalCls === "login" ? " Login required: the site sends a visitor without an account to its login page." : ""));
    if ((e.calls || []).length) out.push("     Paywall requests: " + listText(e.calls.map(reqText), 6) + ".");
    (s.steps || []).forEach((x, i) => {
      out.push("  " + (i + 2) + ". " + x.url + " (" + (CLS_PLAIN[x.cls] || x.cls) + ", linked from " + (x.from === s.label ? "step 1" : "step " + (1 + (s.steps.findIndex((y) => y.label === x.from) + 1))) + ")" + (x.redirected && x.finalUrl ? " -> ended on " + x.finalUrl + (x.finalCls && x.finalCls !== "other" ? " (" + (CLS_PLAIN[x.finalCls] || x.finalCls) + ")" : "") : "") + ": " + (x.error ? "it could not be loaded" : statusPlain(x.status)) + (x.stop === "bot-challenge" ? "; the site's bot protection answered instead" : "") + ".");
      if ((x.calls || []).length) out.push("     Paywall requests: " + listText(x.calls.map(reqText), 6) + ".");
    });
    for (const o of s.offsite || []) out.push("  The flow continues at " + q(o.host) + (o.payment ? " (a payment provider's hosted " + (o.cls === "billing" ? "billing page" : "checkout") + ")" : "") + ", " + (o.via === "redirect" ? "where a page sent the browser" : "linked from the pages") + ". " + (o.via === "redirect" ? "Nothing was entered there." : "We recorded it and did not open it."));
    if (s.linked == null) out.push("  The upgrade path was not followed further in this scan (it is part of the automatic plan).");
    else if (!(s.steps || []).length) out.push("  The page linked no other upgrade, plan, pricing, billing or checkout page we could open" + (s.skipped && s.skipped.acts ? " (" + s.skipped.acts + " " + plural(s.skipped.acts, "link") + " that would buy, confirm or cancel were left alone)" : "") + ".");
    else if (s.skipped && s.skipped.acts) out.push("  " + s.skipped.acts + " " + plural(s.skipped.acts, "link") + " that would buy, confirm, start a trial or cancel " + plural(s.skipped.acts, "was", "were") + " left alone.");
  }
  const eps = flow.endpoints || [];
  const made = eps.filter((e) => e.seen === "called" && !e.vendor).length;
  const vend = eps.filter((e) => e.vendor).length;
  const code = eps.filter((e) => e.seen === "code-only").length;
  out.push("All paywall requests: " + made + " made by the site's pages" + (vend ? ", " + vend + " to payment providers (" + listText(Array.from(new Set(eps.filter((e) => e.vendor).map((e) => e.vendor))), 3) + ")" : "") + ", and " + code + " more named only in the site's code (listed, never sent)." + ((flow.endpointsTotal || 0) > eps.length ? " The list shows the first " + eps.length + " of " + flow.endpointsTotal + "." : ""));
  if ((flow.codePages || []).length) out.push("Pages named in the site's code: " + listText(flow.codePages.map((p) => q(p.path)), 6) + " (listed, not opened).");
  if ((flow.services || []).length) out.push("Payment services the flow uses: " + flow.services.map((s) => s.name + " (" + listText(s.hosts.map(q), 3) + ")").join("; ") + ".");
  return out;
}

// Coverage as plain lines: what was read and visited, of how much, and an
// upper bound of what may be missed.
function coveragePlain(flow) {
  const c = flow && flow.coverage;
  if (!c) return ["Not determined: no coverage numbers for this scan."];
  const out = [];
  const code = c.code;
  const hosts = (code.byHost || []).map((h) => q(h.host) + " " + n(h.read) + " of " + n(h.found));
  const why = Object.entries(code.unreadWhy || {}).map(([k, v]) => n(v) + " because " + k);
  out.push("The site's code: read " + n(code.read) + " of " + n(code.found) + " " + plural(code.found, "file") + "." +
    (code.loaded.found ? " Loaded by the pages: " + n(code.loaded.read) + " of " + n(code.loaded.found) + (hosts.length ? " (" + hosts.join("; ") + ")" : "") + "." : "") +
    (code.lazy && code.lazy.ran ? " Loaded later by the page: " + n(code.lazy.read) + " of " + n(code.lazy.found) + (code.lazy.notOwn ? " (" + n(code.lazy.notOwn) + " more from other companies, not read)" : "") + "." : "") +
    (code.unread ? " Not read: " + why.join(", ") + "." : ""));
  if (code.maps) out.push("Source maps: " + (code.maps.referenced ? n(code.maps.read) + " of " + n(code.maps.referenced) + " read." : "the site's code pointed to none."));
  const pg = c.pages;
  if (pg.ran) {
    const nv = pg.notVisited || {};
    const why2 = [];
    if (nv.cap) why2.push(n(nv.cap) + " over the page limit");
    if (nv.depth) why2.push(n(nv.depth) + " more than two links deep");
    if (nv.robots) why2.push(n(nv.robots) + " the site's robots.txt asks visitors to skip");
    if (nv.acts) why2.push(n(nv.acts) + " that would buy, confirm or cancel (never opened)");
    out.push("Upgrade, plan, pricing, billing and checkout pages: visited " + n(pg.visited) + " of " + n(pg.linked) + " linked" + (why2.length ? "; not opened: " + why2.join(", ") : "") + "." + (pg.stopped ? " The walk stopped early: " + (pg.stopped.plain || pg.stopped.reason) + "." : ""));
  } else out.push("Upgrade pages: " + (pg.error ? "the walk failed (" + pg.error + ")." : "not followed in this scan."));
  const ep = c.endpoints;
  out.push("Paywall requests: " + n(ep.called) + " made, " + n(ep.codeOnly) + " named only in the code" + (ep.droppedFromLists ? "; at least " + n(ep.droppedFromLists) + " more code addresses were over the list limit" : "") + ".");
  const pm = c.possiblyMissed;
  const miss = [];
  if (pm.unreadCodeFiles) miss.push("up to " + n(pm.unreadCodeFiles) + " code " + plural(pm.unreadCodeFiles, "file") + " we could not read may name more requests");
  if (pm.unvisitedPages) miss.push(n(pm.unvisitedPages) + " linked upgrade " + plural(pm.unvisitedPages, "page") + " we did not open may make more requests");
  if (pm.listsCapped) miss.push("some code addresses were over the list limit");
  if (!code.found) miss.push("not determined for the code: no code file of the site was seen");
  if (!pg.ran) miss.push("upgrade pages linked from this page were not followed in this scan");
  out.push("Possibly missed: " + (miss.length ? miss.join("; ") + "." : "nothing we know of: all of the site's code we found was read and every linked upgrade page was visited.") + " Steps that need a click (choosing a plan, opening the payment form) are only seen when you walk through the upgrade yourself.");
  return out;
}

module.exports = { buildFlow, flowPlain, coveragePlain, statusPlain, areaOf, vendorOf, relation, gateFieldsOf, codeCoverage, AREAS, CLS_PLAIN };
