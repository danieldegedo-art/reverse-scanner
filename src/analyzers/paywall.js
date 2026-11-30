"use strict";

// Paywall analysis (pure). Inputs: the bundle's pass evidence and the
// scan-level text overlap (counts of keyed shingles, see
// src/engine/content-overlap.js). Output: facts.paywall + findings.
//
// Verdict model - claims C1..C8, each with a value and a status:
//   CONFIRMED     direct, independent evidence for the value
//   INFERRED      consistent evidence, but indirect or single-sourced
//   UNKNOWN       the evidence needed was not captured (reason given)
//   CONTRADICTED  the page's own declarations disagree with what was observed
// Without a subscriber (logged-in session) reference, leak and enforcement
// claims are capped at INFERRED.

const { makeFinding } = require("../model/finding");
const { primaryOf, guestOf } = require("../model/evidence");
const { VENDORS } = require("./paywall-vendors");
const { ENTITLE_RE } = require("./content/text");
const { parseUrl, hostPath } = require("./derive");

const A = "paywall@1";
const pct = (n, d) => (d ? Math.round((100 * n) / d) : 0);
const COUNTERISH = /(meter|view|count|article|read|visit|pv|quota|remaining|left|limit)/i;
const SUBSCRIBE_TOKENS = new Set(["paywall", "paywalled", "paywalls", "pay-wall", "subscribe", "subscription", "subscriptions", "subscriber", "subscribers", "premium", "pricing", "upgrade", "price-card", "choose-plan", "subscribers-only", "subscriber-only", "premium-content", "tinypass", "zephr", "poool", "leakypaywall", "leaky-paywall", "metered", "meter", "gate", "gated", "locked", "unlock"]);
const MEMBER_TOKENS = new Set(["member", "members", "membership", "membersonly", "memberonly", "members-only", "member-only", "become-a-member"]);
const REG_TOKENS = new Set(["regwall", "registrationwall", "reg-wall", "register-wall", "registration-wall"]);
const DECISION_PATH = /(meter|entitle|access|decision|paywall|experience|offer|regwall|metering|quota|subscri|piano|zephr|poool)/i;

function docRec(pe, step) {
  const l = (pe.loads || []).find((x) => x.step === step);
  const id = l && l.document && l.document.requestId;
  return (id && (pe.requests || []).find((r) => r.requestId === id)) || (step === 1 ? (pe.requests || []).find((r) => r.isDocument) : null) || null;
}
const textOf = (pe, step) => (pe.text || []).find((t) => t.step === step) || null;
const mutOf = (pe, step) => (pe.mutationsByLoad || []).find((m) => (m.step || 1) === step) || null;
const steps = (pe) => Array.from(new Set((pe.loads || []).map((l) => l.step).concat((pe.text || []).map((t) => t.step)))).sort((a, b) => a - b);
const reqRef = (pass, r, note) => ({ t: "req", pass, id: r.requestId, note: note || null });
const evtRef = (pass, id, note) => ({ t: "evt", pass, id, note: note || null });
const hdr = (r, n) => (r && r.respHeaders ? r.respHeaders[n] : null);

// ---------------------------------------------------------------- vendors
function detectVendors(passes) {
  const found = new Map();
  const add = (v, cls, sample, pass, ref) => {
    const e = found.get(v.id) || { id: v.id, name: v.name, kind: v.kind, classes: {}, passes: new Set(), refs: [] };
    const c = e.classes[cls] || (e.classes[cls] = []);
    if (c.length < 4 && !c.includes(sample)) c.push(sample);
    e.passes.add(pass);
    if (ref && e.refs.length < 6) e.refs.push(ref);
    found.set(v.id, e);
  };
  for (const p of passes) {
    const e = p.evidence, L = p.label;
    for (const r of e.requests || []) {
      const u = parseUrl(r.url); if (!u) continue;
      for (const v of VENDORS) {
        if (v.hosts && v.hosts.test(u.hostname)) add(v, "network", "host " + u.hostname, L, reqRef(L, r));
        else if (v.endpoints && v.endpoints.test(u.pathname)) add(v, "network", "endpoint " + u.pathname.slice(0, 80), L, reqRef(L, r));
      }
      if (r.content && Array.isArray(r.content.vendorMarkers)) for (const id of r.content.vendorMarkers) { const v = VENDORS.find((x) => x.id === id); if (v) add(v, "html", "raw-HTML marker", L, reqRef(L, r, "vendor marker in HTML")); }
    }
    for (const vp of e.vendorProbe || []) {
      for (const g of vp.globals || []) for (const v of VENDORS) if ((v.globals || []).includes(g)) add(v, "global", "window." + g, L, evtRef(L, "rs.vendor#" + vp.step));
      for (const sel of Object.keys(vp.dom || {})) for (const v of VENDORS) if ((v.dom || []).includes(sel)) add(v, "dom", sel + " x" + vp.dom[sel], L, evtRef(L, "rs.vendor#" + vp.step));
    }
    const st = e.storage || {};
    const cookieNames = new Set(((st.cookies || []).map((c) => c.name)).concat(...(st.snapshots || []).map((s) => (s.cookies || []).map((c) => c.name))));
    for (const n of cookieNames) for (const v of VENDORS) if (v.cookies && v.cookies.test(n)) add(v, "cookie", "cookie " + n, L, { t: "cookie", pass: L, id: n });
    const keys = new Set(((st.keysWritten || []).map((k) => k.key)).concat(...(st.snapshots || []).map((s) => (s.items || []).map((i) => i.key))));
    for (const k of keys) for (const v of VENDORS) if (v.storage && v.storage.test(k)) add(v, "storage", "storage key " + String(k).slice(0, 60), L, evtRef(L, "storage:" + String(k).slice(0, 60)));
  }
  return Array.from(found.values()).map((e) => {
    const classes = Object.keys(e.classes);
    return { id: e.id, name: e.name, kind: e.kind, status: classes.length >= 2 ? "CONFIRMED" : "INFERRED", classes: e.classes, classCount: classes.length, passes: Array.from(e.passes), refs: e.refs };
  }).sort((a, b) => (a.status === b.status ? 0 : a.status === "CONFIRMED" ? -1 : 1) || b.classCount - a.classCount || a.id.localeCompare(b.id));
}

// ------------------------------------------------------------ wall per load
function wallAt(pe, step) {
  const l = (pe.loads || []).find((x) => x.step === step) || {};
  const t = textOf(pe, step);
  const mut = mutOf(pe, step);
  const words = t && t.ok ? t.words : null;
  const gated = words ? (words.HIDDEN_CSS || 0) + (words.CLIPPED || 0) + (words.OBSCURED || 0) : 0;
  const wallEvents = mut && mut.ok ? (mut.events || []).filter((e) => ((e.kind === "add" || e.kind === "attr") && (e.match || e.cover)) || e.kind === "dialog" || e.kind === "lock") : [];
  const signals = [];
  if (l.overlays) signals.push(l.overlays + " overlay element(s)");
  if (words && words.OBSCURED) signals.push(words.OBSCURED + " article word(s) covered by an overlay");
  if (words && gated >= 30 && gated / Math.max(1, words.all) >= 0.2) signals.push(gated + " of " + words.all + " article words hidden/clipped/obscured");
  if (l.blurred) signals.push(l.blurred + " blurred element(s)");
  if (wallEvents.length) signals.push(wallEvents.length + " wall mutation(s) (first: " + wallEvents[0].kind + " <" + (wallEvents[0].tag || "?") + ">" + (wallEvents[0].match ? " '" + wallEvents[0].match + "'" : "") + ")");
  if (mut && mut.locked) signals.push("page scroll locked");
  const t0 = mut && mut.t0 != null ? mut.t0 : null;
  const first = wallEvents[0];
  const removes = mut && mut.ok ? (mut.events || []).filter((e) => e.kind === "remove") : [];
  return {
    step, shown: signals.length > 0, signals, words, gated, reasons: t && t.reasons ? t.reasons : {},
    firstWallMs: first && t0 != null ? Math.max(0, first.t - t0) : null, firstWall: first ? { kind: first.kind, tag: first.tag, match: first.match || null, cover: first.cover || null } : null,
    lockMs: (() => { const e = mut && mut.ok ? (mut.events || []).find((x) => x.kind === "lock") : null; return e && t0 != null ? Math.max(0, e.t - t0) : null; })(),
    removedTextChars: removes.reduce((a, e) => a + (e.chars || 0), 0), removedFirstMs: removes[0] && t0 != null ? Math.max(0, removes[0].t - t0) : null,
    textOk: !!(t && t.ok), mutOk: !!(mut && mut.ok), domOk: !!l.ok, container: t && t.container ? t.container : null, visibleBeforeFirstGated: t ? t.visibleBeforeFirstGated : null,
  };
}

// -------------------------------------------------- structured data (C6)
function structuredData(pe) {
  const doc = docRec(pe, 1);
  const raw = (doc && doc.content && doc.content.jsonld) || [];
  const domLd = (pe.dom && pe.dom.jsonld) || [];
  const all = raw.length ? raw : domLd;
  const isFalse = (v) => v === false || /^false$/i.test(String(v));
  const isTrue = (v) => v === true || /^true$/i.test(String(v));
  const decl = all.filter((e) => "isAccessibleForFree" in e);
  const gatedDecl = decl.filter((e) => isFalse(e.isAccessibleForFree));
  const freeDecl = decl.filter((e) => isTrue(e.isAccessibleForFree));
  const selectors = [];
  for (const e of all) for (const hp of e.hasPart || []) if (hp.cssSelector) selectors.push(hp.cssSelector);
  const t1 = textOf(pe, 1);
  const matches = (t1 && t1.cssSelectorMatches) || [];
  const articleBodyWords = raw.reduce((a, e) => a + (e.articleBodyWords || 0), 0);
  const tier = doc && doc.content && doc.content.meta ? doc.content.meta.contentTier || null : null;
  return { source: raw.length ? "raw HTML" : domLd.length ? "DOM" : null, declared: decl.length, gated: gatedDecl.length, free: freeDecl.length, selectors, matches, articleBodyWords, contentTier: tier, types: Array.from(new Set(all.map((e) => e.type).filter(Boolean))).slice(0, 8) };
}

// ----------------------------------------------------------- meters & keys
function meterSeries(pe) {
  const out = { storage: [], cookies: [], apis: [] };
  const snaps = (pe.evidence.storage && pe.evidence.storage.snapshots) || [];
  const series = (arr, keyFn) => {
    const m = new Map();
    snaps.forEach((s) => (arr(s) || []).forEach((x) => { if (x.num == null && x.bool == null) return; const k = keyFn(x); const e = m.get(k) || { key: k, values: [], httpOnly: x.httpOnly }; e.values.push({ step: s.step, value: x.num != null ? x.num : x.bool }); m.set(k, e); }));
    return Array.from(m.values()).filter((e) => (e.values.length > 1 && new Set(e.values.map((v) => v.value)).size > 1) || ENTITLE_RE.test(e.key) || (COUNTERISH.test(e.key) && e.values.some((v) => typeof v.value === "number")))
      .map((e) => Object.assign(e, { changes: new Set(e.values.map((v) => v.value)).size > 1 }));
  };
  out.storage = series((s) => s.items, (x) => x.area + "[" + x.key + "]").slice(0, 20);
  out.cookies = series((s) => s.cookies, (x) => x.name).slice(0, 20);
  const setCookieNames = new Set();
  for (const r of pe.evidence.requests || []) { const sc = hdr(r, "set-cookie"); if (sc) String(sc).split(/\n/).forEach((line) => { const n = line.split("=")[0].trim(); if (n) setCookieNames.add(n); }); }
  out.cookies.forEach((c) => { c.serverSet = setCookieNames.has(c.key); });
  const byEp = new Map();
  for (const r of pe.evidence.requests || []) {
    const c = r.content; if (!c || c.kind !== "json" || !(c.keys || []).length) continue;
    const u = parseUrl(r.url); if (!u) continue;
    const ep = (r.method || "GET") + " " + hostPath(u);
    const e = byEp.get(ep) || { endpoint: ep, status: r.status, byKey: new Map(), refs: [] };
    for (const k of c.keys) { const s = e.byKey.get(k.path) || []; s.push({ step: r.step || 1, value: k.value }); e.byKey.set(k.path, s); }
    if (e.refs.length < 3) e.refs.push(reqRef(pe.label, r));
    byEp.set(ep, e);
  }
  for (const e of byEp.values()) for (const [path, vals] of e.byKey) out.apis.push({ endpoint: e.endpoint, status: e.status, path, values: vals, changes: new Set(vals.map((v) => v.value)).size > 1, numeric: vals.some((v) => typeof v.value === "number"), refs: e.refs });
  out.apis = out.apis.slice(0, 30);
  return out;
}

function decisionApis(pe) {
  const out = [];
  for (const r of pe.evidence.requests || []) {
    const u = parseUrl(r.url); if (!u || r.isDocument) continue;
    const vendor = VENDORS.find((v) => v.kind === "paywall" && v.endpoints && v.endpoints.test(u.pathname));
    const keyed = r.content && r.content.kind === "json" && (r.content.keys || []).length;
    if (!vendor && !keyed && !DECISION_PATH.test(u.pathname)) continue;
    if (/\.(js|css|png|jpe?g|gif|svg|woff2?)$/i.test(u.pathname)) continue;
    out.push({ endpoint: (r.method || "GET") + " " + hostPath(u), status: r.status, step: r.step || 1, vendor: vendor ? vendor.id : null, keys: ((r.content && r.content.keys) || []).slice(0, 8), postKeys: (r.postKeys || []).slice(0, 10), ref: reqRef(pe.label, r) });
    if (out.length >= 25) break;
  }
  return out;
}

function entitlementFlags(passes) {
  const out = [];
  const push = (x) => { if (out.length < 30 && !out.some((o) => o.where === x.where && o.path === x.path && o.pass === x.pass)) out.push(x); };
  for (const p of passes) {
    const L = p.label, e = p.evidence;
    for (const r of e.requests || []) {
      const c = r.content; if (!c) continue;
      for (const h of c.hydration || []) for (const k of h.keys || []) push({ pass: L, where: "hydration " + h.name, path: k.path, type: k.type, value: k.value, ref: reqRef(L, r) });
      if (c.kind === "json") { const u = parseUrl(r.url); for (const k of c.keys || []) push({ pass: L, where: "API " + (u ? hostPath(u) : "?"), path: k.path, type: k.type, value: k.value, ref: reqRef(L, r) }); }
    }
    const last = ((e.storage && e.storage.snapshots) || []).slice(-1)[0];
    if (last) {
      for (const i of last.items || []) if (ENTITLE_RE.test(i.key) && (i.num != null || i.bool != null)) push({ pass: L, where: i.area, path: i.key, type: i.bool != null ? "boolean" : "number", value: i.bool != null ? i.bool : i.num, ref: evtRef(L, "rs.storageSnapshot#" + last.step) });
      for (const c of last.cookies || []) if (!c.httpOnly && ENTITLE_RE.test(c.name) && (c.num != null || c.bool != null)) push({ pass: L, where: "cookie (readable by page scripts)", path: c.name, type: c.bool != null ? "boolean" : "number", value: c.bool != null ? c.bool : c.num, ref: { t: "cookie", pass: L, id: c.name } });
    }
  }
  return out;
}

function wallTypes(passes, vendors, walls) {
  const types = new Map();
  const add = (t, why) => { const e = types.get(t) || []; if (e.length < 4) e.push(why); types.set(t, e); };
  for (const p of passes) {
    const pw = (p.evidence.dom && p.evidence.dom.paywall) || {};
    for (const tok of Object.keys(pw.indicatorHits || {})) {
      if (REG_TOKENS.has(tok)) add("register", "DOM token '" + tok + "' (" + p.label + ")");
      else if (MEMBER_TOKENS.has(tok)) add("subscribe", "membership token '" + tok + "' (" + p.label + ")");
      else if (SUBSCRIBE_TOKENS.has(tok)) add("subscribe", "DOM token '" + tok + "' (" + p.label + ")");
    }
    for (const m of p.evidence.mutationsByLoad || []) for (const e of m.events || []) if (e.match) { if (REG_TOKENS.has(e.match)) add("register", "wall mutation '" + e.match + "'"); else if (SUBSCRIBE_TOKENS.has(e.match) || MEMBER_TOKENS.has(e.match)) add("subscribe", "wall mutation '" + e.match + "'"); }
    const au = (p.evidence.dom && p.evidence.dom.authUi && p.evidence.dom.authUi.counts) || {};
    if (walls.some((w) => w.label === p.label && w.loads.some((l) => l.shown)) && au.login && !au.subscribe && !types.has("subscribe")) add("register", "wall shown with login controls and no subscribe control (" + p.label + ")");
  }
  for (const v of vendors) {
    if (v.kind === "adwall") add("adblock", v.name + " (" + v.status + ")");
    if (v.id === "contentpass") add("consent-or-pay", v.name + " (" + v.status + ")");
    if (v.id === "swg" && (v.classes.global || []).some((g) => /Regwall/.test(g))) add("register", "Google Extended Access registration wall (window.GaaMeteringRegwall)");
  }
  return Array.from(types.entries()).map(([type, why]) => ({ type, why }));
}

function headerSignals(passes) {
  const out = [];
  for (const p of passes) {
    const d = docRec(p.evidence, 1); if (!d) continue;
    const L = p.label;
    if (d.status === 402) out.push({ pass: L, signal: "HTTP 402 Payment Required on the main document", ref: reqRef(L, d) });
    const xr = hdr(d, "x-robots-tag"); if (xr) out.push({ pass: L, signal: "X-Robots-Tag: " + String(xr).slice(0, 120), ref: reqRef(L, d) });
    const meta = (d.content && d.content.meta) || {};
    for (const n of ["robots", "googlebot"]) if (meta[n]) out.push({ pass: L, signal: "<meta name=" + n + "> " + meta[n], ref: reqRef(L, d) });
    if (meta.contentTier) out.push({ pass: L, signal: "content tier meta: " + meta.contentTier, ref: reqRef(L, d) });
    for (const h of ["x-middleware-rewrite", "x-middleware-redirect", "x-nextjs-cache", "x-matched-path", "x-nextjs-prerender", "x-vercel-cache"]) { const v = hdr(d, h); if (v) out.push({ pass: L, signal: h + ": " + String(v).slice(0, 100) + (h.startsWith("x-middleware") ? " (Next.js middleware decided this response)" : ""), ref: reqRef(L, d) }); }
  }
  return out.slice(0, 30);
}

function cacheVerdict(r) {
  const cc = String(hdr(r, "cache-control") || "").toLowerCase();
  const vary = String(hdr(r, "vary") || "").toLowerCase();
  const hit = [hdr(r, "x-cache"), hdr(r, "cf-cache-status"), hdr(r, "x-vercel-cache"), hdr(r, "x-nextjs-cache")].some((v) => v && /\bhit\b/i.test(String(v)));
  const age = parseInt(hdr(r, "age"), 10) || 0;
  const priv = /\b(private|no-store)\b/.test(cc);
  const maxAge = /max-age=(\d+)/.exec(cc), sMax = /s-maxage=(\d+)/.exec(cc);
  const shared = !priv && (/\bpublic\b/.test(cc) || (sMax && +sMax[1] > 0) || (maxAge && +maxAge[1] > 0 && !/no-cache/.test(cc)));
  const varyCookie = /\b(cookie|authorization|\*)\b/.test(vary);
  return { cacheControl: cc || null, vary: vary || null, sharedCacheable: !!shared, varyCookie, cdnHit: hit || age > 0, age };
}

// Channels of the guest pass that were NOT fully observed. A "no leak" or
// "server-side enforced" verdict rests on absence, so it needs complete
// coverage to be CONFIRMED.
function guestCoverageGaps(guest) {
  if (!guest) return ["no guest pass"];
  const e = guest.evidence || {};
  const gaps = [];
  const bs = e.bodyStats || {};
  if (bs.skippedCap) gaps.push(bs.skippedCap + " response bod" + (bs.skippedCap === 1 ? "y" : "ies") + " skipped by caps");
  if (bs.failed) gaps.push(bs.failed + " body fetch(es) failed");
  if (bs.truncated) gaps.push(bs.truncated + " bod" + (bs.truncated === 1 ? "y" : "ies") + " truncated");
  const reqs = e.requests || [];
  const notCaptured = reqs.filter((r) => /^(document|xhr|fetch|other)$/.test(r.resourceType || "") && r.status && r.status < 400 && !r.bodyCaptured && !/no body/.test(String(r.bodyStatus || ""))).length;
  if (notCaptured) gaps.push(notCaptured + " document/API response(s) without a captured body");
  const ws = (e.channels || []).filter((c) => ((c.received || 0) + (c.sent || 0)) > 0).length; // every channel is a WebSocket or EventSource
  if (ws) gaps.push(ws + " WebSocket/EventSource channel(s) (payload text is not measured)");
  if (e.passError) gaps.push("the guest pass ended early (" + e.passError + ")");
  const caps = (e.capLedger || []).filter((c) => c.dropped > 0 && /bod/i.test(c.name));
  if (caps.length && !bs.skippedCap) gaps.push(caps.map((c) => c.name).join(", ") + " caps hit");
  return gaps;
}

// ------------------------------------------------------------- main
function run(view) {
  const bundle = view.bundle;
  const passes = bundle.passes || [];
  const { isStatePass, isLeakPass, passRole } = require("../model/evidence");
  const statePasses = passes.filter((p) => isStatePass(p, bundle));
  const leakPasses = passes.filter((p) => isLeakPass(p, bundle));
  const guest = guestOf(bundle) || (primaryOf(bundle) && passRole(primaryOf(bundle), bundle).state === "guest" ? primaryOf(bundle) : null);
  const ov = (bundle.content && bundle.content.overlap) || null;
  const ovOf = (label) => (ov && ov.passes ? ov.passes.find((x) => x.label === label) : null);
  const ref = ov && ov.reference && ov.reference.usable && ov.reference.shingles >= 20 ? ov.reference : null;
  const Rn = ref ? ref.shingles : 0;
  const refPass = ref ? passes.find((p) => p.label === ref.label) : null;
  const findings = [];

  const vendors = detectVendors(statePasses);
  const walls = statePasses.map((p) => ({ label: p.label, loads: steps(p.evidence).map((s) => wallAt(p.evidence, s)) }));
  const wallsOf = (label) => (walls.find((w) => w.label === label) || { loads: [] }).loads;

  // ---- text accounting table (per state x load) ----
  const accounting = passes.map((p) => {
    const o = ovOf(p.label);
    return { label: p.label, loads: steps(p.evidence).map((s) => {
      const t = textOf(p.evidence, s); const d = docRec(p.evidence, s); const ol = o ? o.loads.find((x) => x.step === s) : null;
      return {
        step: s,
        rawHtmlWords: d && d.content && d.content.text ? d.content.text.words : null,
        rawHtmlStatus: d ? (d.content ? "ok" : d.bodyCaptured ? "not analyzed" : "body " + (d.bodyStatus || "not captured")) : "no main document",
        domWords: t && t.ok ? t.words.all : null, visibleWords: t && t.ok ? (t.words.VISIBLE || 0) : null, textStatus: t ? (t.ok ? "ok" : "failed: " + ((t.errors || [])[0] || "?")) : "not run",
        hiddenWords: t && t.ok ? (t.words.HIDDEN_CSS || 0) : null, clippedWords: t && t.ok ? (t.words.CLIPPED || 0) : null, obscuredWords: t && t.ok ? (t.words.OBSCURED || 0) : null, offscreenWords: t && t.ok ? (t.words.OFFSCREEN || 0) : null,
        reasons: t && t.reasons ? t.reasons : {}, container: t && t.container ? t.container : null,
        overlap: ol ? { visible: ol.visible.overlapRef, dom: ol.dom.overlapRef, rawHtml: ol.rawHtml ? ol.rawHtml.overlapRef : null, hydration: ol.hydration ? ol.hydration.overlapRef : null, jsonld: ol.jsonld ? ol.jsonld.overlapRef : null, noscript: ol.noscript ? ol.noscript.overlapRef : null,
          domNotVisible: ol.dom.notVisible, rawNotVisible: ol.rawHtml ? ol.rawHtml.notVisible : null, hydrationNotVisible: ol.hydration ? ol.hydration.notVisible : null, jsonldNotVisible: ol.jsonld ? ol.jsonld.notVisible : null,
          visibleShingles: ol.visible.shingles, domShingles: ol.dom.shingles, rawShingles: ol.rawHtml ? ol.rawHtml.shingles : null, hydrationShingles: ol.hydration ? ol.hydration.shingles : null } : null,
      };
    }) };
  });

  // ---- hydration blobs (guest + reference main documents) ----
  const hydration = [];
  for (const p of [guest, refPass].filter(Boolean)) {
    const d = docRec(p.evidence, 1);
    for (const h of (d && d.content && d.content.hydration) || []) hydration.push(Object.assign({ pass: p.label }, h, { keys: (h.keys || []).slice(0, 12) }));
  }

  // ---- enforcement & leak (C4, C5) ----
  const gW = guest ? wallsOf(guest.label) : [];
  const gWalled = gW.find((l) => l.shown) || null;
  const gStep = gWalled ? gWalled.step : (gW.length ? gW[gW.length - 1].step : 1);
  const gOv = guest ? ovOf(guest.label) : null;
  const gL = gOv ? gOv.loads.find((l) => l.step === gStep) : null;
  const channelsOf = (o, l) => {
    if (!l) return [];
    const ch = [["raw server HTML", l.rawHtml], ["post-JS DOM", l.dom], ["hydration/state blobs", l.hydration], ["JSON-LD articleBody", l.jsonld], ["<noscript>", l.noscript]].filter(([, x]) => x).map(([name, x]) => ({ name, overlapRef: x.overlapRef, shingles: x.shingles, notVisible: x.notVisible != null ? x.notVisible : null }));
    for (const a of (o && o.apis) || []) ch.push({ name: "API response", requestId: a.requestId, overlapRef: a.overlapRef, shingles: a.shingles, notVisible: a.notVisible });
    return ch;
  };
  const enforcement = { value: "unknown", status: "UNKNOWN", reason: null, leakRatio: null, leakChannel: null, visibleRatio: null, channels: [], step: gStep, refLabel: ref ? ref.label : null, refShingles: Rn };
  const guestTextOk = gW.some((l) => l.textOk);
  if (!guest) enforcement.reason = "no guest state was scanned";
  else if (!guestTextOk) enforcement.reason = "guest text blocks NOT CAPTURED";
  else if (ref && gL) {
    enforcement.channels = channelsOf(gOv, gL).map((c) => Object.assign(c, { ratio: c.overlapRef != null ? c.overlapRef / Rn : null }));
    const best = enforcement.channels.filter((c) => c.name !== "post-JS DOM" || true).sort((a, b) => (b.ratio || 0) - (a.ratio || 0))[0];
    const vis = gL.visible.overlapRef / Rn;
    enforcement.visibleRatio = vis;
    enforcement.leakRatio = best ? best.ratio : 0;
    enforcement.leakChannel = best && best.ratio > 0 ? best.name : null;
    if (vis >= 0.8) { enforcement.value = "no gating for the guest (the guest sees " + pct(gL.visible.overlapRef, Rn) + "% of the subscriber text)"; enforcement.status = "CONFIRMED"; }
    else if (enforcement.leakRatio >= 0.8) { enforcement.value = "client-side gated"; enforcement.status = "CONFIRMED"; }
    else if (enforcement.leakRatio >= 0.3) { enforcement.value = "partially client-side (" + pct(enforcement.leakRatio * Rn, Rn) + "% of the subscriber text reaches the guest)"; enforcement.status = "INFERRED"; }
    else {
      // Absence of a leak is only CONFIRMED when the guest pass saw every
      // channel completely (no body caps / failures, no unmeasured streams).
      const gaps = guestCoverageGaps(guest);
      enforcement.value = "server-side enforced";
      enforcement.status = gaps.length ? "INFERRED" : "CONFIRMED";
      enforcement.reason = "the guest received at most " + pct((enforcement.leakRatio || 0) * Rn, Rn) + "% of the subscriber text over every observed channel" + (gaps.length ? "; capped at INFERRED because these guest channels were not fully observed: " + gaps.join("; ") : "");
      enforcement.unobserved = gaps;
    }
  } else if (gL) {
    // No subscriber reference: within-guest accounting only (capped at INFERRED).
    enforcement.channels = channelsOf(gOv, gL);
    const hidden = Math.max(gL.dom.notVisible || 0, gL.rawHtml ? gL.rawHtml.notVisible || 0 : 0, (gL.hydration ? gL.hydration.notVisible || 0 : 0), (gL.jsonld ? gL.jsonld.notVisible || 0 : 0));
    const visN = gL.visible.shingles || 0;
    enforcement.hiddenDelivered = hidden;
    if (gWalled && hidden >= Math.max(20, 0.5 * visN)) { enforcement.value = "client-side gated"; enforcement.status = "INFERRED"; enforcement.reason = hidden + " text shingle(s) were delivered to the guest but not visible (vs " + visN + " visible); no subscriber reference to measure the full article"; }
    else if (gWalled) { enforcement.value = "server-side enforced"; enforcement.status = "INFERRED"; enforcement.reason = "the guest received little text beyond what is visible (" + hidden + " hidden shingle(s)); a subscriber session would confirm"; }
    else { enforcement.value = "no wall observed for the guest"; enforcement.status = "INFERRED"; enforcement.reason = "no subscriber reference"; }
  } else enforcement.reason = "no text overlap measurement for the guest";

  // ---- leak channels (opt-in passes) ----
  const leakChannels = leakPasses.map((p) => {
    const o = ovOf(p.label); const l = o && o.loads[0];
    const meta = ((bundle.content && bundle.content.leakChannels) || []).find((x) => x.label === p.label) || {};
    const t = textOf(p.evidence, 1);
    return { label: p.label, channel: meta.channel || p.label.replace(/^leak-/, ""), url: meta.url || p.evidence.requestedUrl, status: p.evidence.status, ok: !!p.evidence.reachable,
      rawShingles: l && l.rawHtml ? l.rawHtml.shingles : null, rawOverlapRef: l && l.rawHtml ? l.rawHtml.overlapRef : null, visibleShingles: l ? l.visible.shingles : null, visibleOverlapRef: l ? l.visible.overlapRef : null,
      domWords: t && t.ok ? t.words.all : null, visibleWords: t && t.ok ? t.words.VISIBLE || 0 : null, rawWords: (() => { const d = docRec(p.evidence, 1); return d && d.content && d.content.text ? d.content.text.words : null; })(),
      ratio: ref && l ? Math.max(l.rawHtml ? l.rawHtml.overlapRef || 0 : 0, l.visible.overlapRef || 0) / Rn : null };
  });
  const guestRaw = gL && gL.rawHtml ? gL.rawHtml.shingles : null;

  // ---- delivery (reference pass) ----
  const delivery = { value: null, status: "UNKNOWN", reason: null, documentRatio: null, apis: [], encrypted: null };
  if (ref && refPass) {
    const ro = ovOf(ref.label); const rl = ro && ro.loads[0];
    const d = docRec(refPass.evidence, 1);
    const docRatio = rl && rl.rawHtml ? (rl.rawHtml.overlapRef || 0) / Rn : null;
    delivery.documentRatio = docRatio;
    const cred = (r) => ({ cookies: (r.cookiesSent || []).slice(0, 12), authorizationHeader: !!(r.reqHeaders && (r.reqHeaders.authorization || r.reqHeaders["x-auth-token"])) });
    delivery.apis = ((ro && ro.apis) || []).filter((a) => a.overlapRef && a.overlapRef / Rn >= 0.2).slice(0, 5).map((a) => { const r = (refPass.evidence.requests || []).find((x) => x.requestId === a.requestId) || {}; const u = parseUrl(r.url); return { endpoint: (r.method || "GET") + " " + (u ? hostPath(u) : "?"), status: r.status, ratio: a.overlapRef / Rn, credentials: cred(r), ref: reqRef(ref.label, r) }; });
    if (docRatio != null && docRatio >= 0.5) { delivery.value = "server-rendered in the main HTML document (" + pct(rl.rawHtml.overlapRef, Rn) + "% of the subscriber text)"; delivery.status = "CONFIRMED"; delivery.credentials = d ? cred(d) : null; delivery.ref = d ? reqRef(ref.label, d) : null; }
    else if (delivery.apis.length) { delivery.value = "fetched by page scripts from " + delivery.apis[0].endpoint; delivery.status = "CONFIRMED"; delivery.credentials = delivery.apis[0].credentials; delivery.ref = delivery.apis[0].ref; }
    else { delivery.value = "not attributable to one response (assembled client-side or from an uncaptured body)"; delivery.status = "INFERRED"; }
  } else delivery.reason = "needs a logged-in subscriber session as reference";
  const gDoc = guest ? docRec(guest.evidence, 1) : null;
  const enc = gDoc && gDoc.content && gDoc.content.encrypted;
  if (enc && (enc.base64Runs || enc.ampCryptokeys || enc.ampEncryptedSections || enc.encryptedMarkers)) delivery.encrypted = Object.assign({ status: enc.ampCryptokeys || enc.ampEncryptedSections ? "CONFIRMED" : "INFERRED" }, enc);

  // ---- meters ----
  const meters = statePasses.map((p) => ({ label: p.label, series: meterSeries(p), decisionApis: decisionApis(p), walls: wallsOf(p.label).map((l) => ({ step: l.step, shown: l.shown })) }));
  const gm = guest ? meters.find((m) => m.label === guest.label) : null;
  const mechanic = { value: "unknown", status: "UNKNOWN", reason: null, counters: [] };
  if (gm && gW.length) {
    const shownSteps = gW.filter((l) => l.shown).map((l) => l.step);
    const serverMeter = gm.series.apis.filter((a) => a.changes && a.numeric);
    const clientMeter = gm.series.storage.filter((s) => s.changes);
    const cookieMeter = gm.series.cookies.filter((c) => c.changes);
    for (const a of serverMeter) mechanic.counters.push({ kind: "server-side meter (value served by " + a.endpoint + ")", key: a.path, values: a.values.map((v) => v.value) });
    for (const s of clientMeter) mechanic.counters.push({ kind: "client-side counter in browser storage", key: s.key, values: s.values.map((v) => v.value) });
    for (const c of cookieMeter) mechanic.counters.push({ kind: c.serverSet ? "counter cookie set by the server (held by the browser)" : "counter cookie written by page script", key: c.key, values: c.values.map((v) => v.value), httpOnly: !!c.httpOnly });
    if (!shownSteps.length) { mechanic.value = "no wall in " + gW.length + " guest load(s)" + (mechanic.counters.length ? " (meter counting observed)" : ""); mechanic.status = "INFERRED"; }
    else if (shownSteps[0] === 1) { mechanic.value = "hard wall (shown on the first guest view)"; mechanic.status = gW.length > 1 ? "CONFIRMED" : "INFERRED"; }
    else { mechanic.value = "metered (wall from guest view " + shownSteps[0] + ")"; mechanic.status = "CONFIRMED"; }
    if (mechanic.counters.length) mechanic.reason = mechanic.counters.length + " counter(s) changed across loads";
    else if (gW.length < 2) mechanic.reason = "one guest load only - a meter cannot be observed (use 2+ loads)";
  } else mechanic.reason = guest ? "guest loads NOT CAPTURED" : "no guest state";

  const sd = guest ? structuredData(guest.evidence) : null;
  const entitlements = entitlementFlags(statePasses);
  const wallKinds = wallTypes(statePasses, vendors, walls);
  const signals = headerSignals(statePasses);

  // ---- caching risk (C7) ----
  const caching = { value: null, status: "UNKNOWN", reason: null, responses: [] };
  const sessionPasses = statePasses.filter((p) => passRole(p, bundle).state === "session");
  if (!sessionPasses.length) caching.reason = "no session state - personalized/premium responses cannot be identified";
  else {
    const premium = [];
    if (ref && refPass) {
      const ro = ovOf(ref.label); const rl = ro && ro.loads[0];
      const d = docRec(refPass.evidence, 1);
      if (d && rl && rl.rawHtml && (rl.rawHtml.overlapRef || 0) / Rn >= 0.5) premium.push({ pass: ref.label, r: d, why: "main document carries the subscriber text" });
      for (const a of (ro && ro.apis) || []) if (a.overlapRef && a.overlapRef / Rn >= 0.2) { const r = refPass.evidence.requests.find((x) => x.requestId === a.requestId); if (r) premium.push({ pass: ref.label, r, why: "API response carries subscriber text" }); }
    }
    if (!premium.length && guest) {
      for (const sp of sessionPasses) { const d = docRec(sp.evidence, 1); const gd = docRec(guest.evidence, 1); const sw = (sp.evidence.loads[0] || {}).words || 0, gw = (guest.evidence.loads[0] || {}).words || 0; if (d && gd && sw > gw * 1.2 + 20) premium.push({ pass: sp.label, r: d, why: "session main document differs from the guest's (" + sw + " vs " + gw + " words)" }); }
    }
    caching.responses = premium.slice(0, 6).map((x) => { const u = parseUrl(x.r.url); return Object.assign({ pass: x.pass, endpoint: (x.r.method || "GET") + " " + (u ? hostPath(u) : "?"), status: x.r.status, why: x.why, ref: reqRef(x.pass, x.r) }, cacheVerdict(x.r)); });
    if (!caching.responses.length) { caching.status = "UNKNOWN"; caching.reason = "no response was identified as premium/personalized"; }
    else if (caching.responses.some((c) => c.sharedCacheable && c.cdnHit)) { caching.value = "premium response stored in a shared cache (CDN hit)"; caching.status = "CONFIRMED"; }
    else if (caching.responses.some((c) => c.sharedCacheable && !c.varyCookie)) { caching.value = "premium response is shared-cacheable without Vary: Cookie"; caching.status = "INFERRED"; }
    else if (caching.responses.some((c) => c.sharedCacheable)) { caching.value = "premium response is shared-cacheable (varies on cookies)"; caching.status = "INFERRED"; }
    else { caching.value = "not at risk (premium responses are private / no-store)"; caching.status = "CONFIRMED"; }
  }

  // ---- crawler cloaking (C8) ----
  const crawler = leakChannels.find((l) => l.channel === "crawler-ua");
  const cloaking = { value: null, status: "UNKNOWN", reason: null };
  if (!crawler) cloaking.reason = "crawler user-agent load not run (opt-in leak channel)";
  else if (!crawler.ok) cloaking.reason = "crawler user-agent load failed (HTTP " + (crawler.status || "?") + ")";
  else if (ref && gL) {
    const gRatio = Math.max(gL.rawHtml ? gL.rawHtml.overlapRef || 0 : 0, gL.visible.overlapRef || 0) / Rn;
    if (crawler.ratio >= 0.8 && gRatio < 0.5) { cloaking.value = "full subscriber text served to any client claiming to be Googlebot (" + pct(crawler.ratio * Rn, Rn) + "% vs guest " + pct(gRatio * Rn, Rn) + "%) - the claim was not verified by the site"; cloaking.status = "CONFIRMED"; }
    else if (crawler.ratio > gRatio + 0.2) { cloaking.value = "more subscriber text served to a crawler user agent (" + pct(crawler.ratio * Rn, Rn) + "% vs guest " + pct(gRatio * Rn, Rn) + "%)"; cloaking.status = "INFERRED"; }
    else { cloaking.value = "not observed (crawler user agent received the guest view)"; cloaking.status = "INFERRED"; }
  } else if (guestRaw != null && crawler.rawShingles != null) {
    if (crawler.rawShingles >= guestRaw * 1.5 + 20) { cloaking.value = "more text served to a crawler user agent (" + crawler.rawShingles + " vs guest " + guestRaw + " shingles)"; cloaking.status = "INFERRED"; cloaking.reason = "no subscriber reference"; }
    else { cloaking.value = "not observed (crawler user agent received the guest view)"; cloaking.status = "INFERRED"; }
  } else cloaking.reason = "guest raw HTML NOT CAPTURED";

  // ---- leak (C5) incl. leak channels ----
  const leak = { value: null, status: "UNKNOWN", reason: null, channels: [] };
  if (enforcement.status === "UNKNOWN") leak.reason = enforcement.reason;
  else if (ref) {
    for (const c of enforcement.channels) if (c.ratio != null && c.ratio >= 0.3 && c.name !== "post-JS DOM") leak.channels.push({ name: c.name, ratio: c.ratio });
    if (enforcement.value === "client-side gated" || /partially/.test(enforcement.value)) { const dom = enforcement.channels.find((c) => c.name === "post-JS DOM"); if (dom && dom.ratio >= 0.3 && !leak.channels.length) leak.channels.push({ name: "post-JS DOM (hidden by CSS)", ratio: dom.ratio }); }
    for (const l of leakChannels) if (l.ratio != null && l.ratio >= 0.3 && l.channel !== "crawler-ua") leak.channels.push({ name: "leak channel " + l.channel, ratio: l.ratio });
    const max = leak.channels.reduce((a, c) => Math.max(a, c.ratio), 0);
    if (/^no gating/.test(enforcement.value)) { leak.value = "not applicable (no gating observed for the guest)"; leak.status = "CONFIRMED"; }
    else if (max >= 0.8) { leak.value = pct(max * Rn, Rn) + "% of the subscriber text reaches a guest via " + leak.channels.filter((c) => c.ratio >= 0.8).map((c) => c.name).join(", "); leak.status = "CONFIRMED"; }
    else if (max >= 0.3) { leak.value = "partial: up to " + pct(max * Rn, Rn) + "% of the subscriber text reaches a guest via " + leak.channels.map((c) => c.name).join(", "); leak.status = "CONFIRMED"; }
    else {
      const gaps = guestCoverageGaps(guest);
      leak.value = "no leak observed (" + pct((enforcement.leakRatio || 0) * Rn, Rn) + "% max over " + (enforcement.channels.length + leakChannels.length) + " channel(s))";
      leak.status = gaps.length ? "INFERRED" : "CONFIRMED";
      if (gaps.length) leak.reason = "capped at INFERRED: not every guest channel was fully observed (" + gaps.join("; ") + ")";
    }
  } else {
    if (enforcement.value === "client-side gated") { leak.value = "text delivered to the guest but hidden (" + (enforcement.hiddenDelivered || 0) + " shingle(s))"; leak.status = "INFERRED"; leak.reason = "capped at INFERRED: no subscriber session as reference"; }
    else { leak.value = "no leak observed for the guest"; leak.status = "INFERRED"; leak.reason = "capped at INFERRED: no subscriber session as reference"; }
  }

  // ---- C1 paywall present ----
  const wallVendors = vendors.filter((v) => v.kind === "paywall" || v.kind === "adwall" || v.kind === "membership");
  const anyGuestWall = !!gWalled;
  const accessDiff = ref && gL ? gL.visible.overlapRef / Rn < 0.5 : null;
  const c1 = { value: null, status: "UNKNOWN", reason: null };
  if (!guest || !gW.some((l) => l.domOk || l.textOk)) c1.reason = "guest DOM / text NOT CAPTURED";
  else {
    const sup = [];
    if (anyGuestWall) sup.push("wall shown to the guest (" + gWalled.signals.join("; ") + ")");
    if (sd && sd.gated) sup.push("JSON-LD isAccessibleForFree=false");
    if (wallVendors.some((v) => v.status === "CONFIRMED")) sup.push("paywall vendor CONFIRMED");
    if (accessDiff) sup.push("guest sees " + pct(gL.visible.overlapRef, Rn) + "% of the subscriber text");
    c1.support = sup;
    if (sd && sd.gated && !anyGuestWall && accessDiff === false) { c1.value = "declared but not enforced (markup says gated; the guest saw the full text)"; c1.status = "CONTRADICTED"; }
    else if (anyGuestWall && sup.length >= 2) { c1.value = "yes"; c1.status = "CONFIRMED"; }
    else if (sup.length) { c1.value = "likely"; c1.status = "INFERRED"; }
    else { c1.value = "no paywall observed"; c1.status = "INFERRED"; c1.reason = gW.length + " guest load(s), no wall signal, no paywall markup or vendor"; }
  }

  // ---- C6 structured data consistency ----
  const c6 = { value: null, status: "UNKNOWN", reason: null };
  if (!sd) c6.reason = "no guest state";
  else if (!sd.source) {
    if (anyGuestWall || (wallVendors.length && c1.status !== "INFERRED")) { c6.value = "no paywall structured data although a wall is shown (Google's paywalled-content markup is missing)"; c6.status = "INFERRED"; }
    else { c6.value = "no JSON-LD access markup"; c6.status = "INFERRED"; }
  } else if (sd.gated) {
    const zero = sd.matches.filter((m) => !m.matches);
    if (!sd.selectors.length) { c6.value = "isAccessibleForFree=false without hasPart.cssSelector (Google requires the gated section to be marked)"; c6.status = "INFERRED"; }
    else if (zero.length && sd.matches.length) { c6.value = "hasPart.cssSelector matches no element: " + zero.map((m) => m.selector).join(", "); c6.status = "CONTRADICTED"; }
    else if (!sd.matches.length) { c6.value = "hasPart.cssSelector present; DOM match NOT CAPTURED"; c6.status = "INFERRED"; }
    else { c6.value = "consistent (isAccessibleForFree=false; hasPart.cssSelector matches " + sd.matches.map((m) => m.matches).reduce((a, b) => a + b, 0) + " element(s))"; c6.status = "CONFIRMED"; }
    if (sd.articleBodyWords && gL && gL.jsonld && gL.jsonld.shingles) c6.articleBody = { words: sd.articleBodyWords, visibleWordsGuest: gWalled && gWalled.words ? gWalled.words.VISIBLE || 0 : null, overlapRef: gL.jsonld.overlapRef, notVisible: gL.jsonld.notVisible };
  } else if (sd.free && anyGuestWall) { c6.value = "markup says isAccessibleForFree=true, but a wall is shown to the guest"; c6.status = "CONTRADICTED"; }
  else { c6.value = "markup declares free access (" + sd.free + " node(s))"; c6.status = "CONFIRMED"; }

  // ---- C2 vendor, C3 mechanic ----
  const c2 = wallVendors.length
    ? { value: wallVendors.map((v) => v.name + " [" + v.status + "]").join("; "), status: wallVendors.some((v) => v.status === "CONFIRMED") ? "CONFIRMED" : "INFERRED" }
    : statePasses.some((p) => (p.evidence.requests || []).length) ? { value: "no catalog vendor matched (custom or unknown implementation)", status: "INFERRED" } : { value: null, status: "UNKNOWN", reason: "no requests captured" };

  const claims = [
    Object.assign({ id: "C1", title: "Paywall present" }, c1),
    Object.assign({ id: "C2", title: "Vendor" }, c2),
    Object.assign({ id: "C3", title: "Mechanic" }, { value: mechanic.value + (wallKinds.length ? "; wall type: " + wallKinds.map((w) => w.type).join(", ") : ""), status: mechanic.status, reason: mechanic.reason }),
    Object.assign({ id: "C4", title: "Enforcement location" }, { value: enforcement.value, status: enforcement.status, reason: enforcement.reason }),
    Object.assign({ id: "C5", title: "Content leak to guests" }, leak),
    Object.assign({ id: "C6", title: "Structured-data consistency" }, c6),
    Object.assign({ id: "C7", title: "Caching risk on premium responses" }, { value: caching.value, status: caching.status, reason: caching.reason }),
    Object.assign({ id: "C8", title: "Crawler cloaking" }, cloaking),
  ];

  // ---- findings ----
  const fr = (claim, extra) => {
    const sevMap = { C5: claim.status === "CONFIRMED" && /reaches a guest/.test(claim.value || "") ? (/^partial/.test(claim.value) ? "medium" : "high") : claim.status === "INFERRED" && /hidden/.test(claim.value || "") ? "medium" : "info",
      C7: claim.status === "CONFIRMED" && /CDN hit/.test(claim.value || "") ? "medium" : claim.status === "INFERRED" ? "low" : "info",
      C8: claim.status === "CONFIRMED" ? "medium" : claim.status === "INFERRED" && /more/.test(claim.value || "") ? "low" : "info",
      C6: claim.status === "CONTRADICTED" ? "low" : claim.status === "INFERRED" && /requires|missing/.test(claim.value || "") ? "low" : "info" };
    const conf = { CONFIRMED: "confirmed", INFERRED: "inferred", CONTRADICTED: "confirmed", UNKNOWN: "unknown" }[claim.status];
    return makeFinding(Object.assign({
      analyzer: A, rule: "paywall.claim." + claim.id, category: "paywall", severity: sevMap[claim.id] || "info", confidence: conf,
      title: claim.id + " " + claim.title + ": " + (claim.value || "NOT DETERMINED") + (claim.status === "UNKNOWN" ? " (" + (claim.reason || "evidence not captured") + ")" : ""),
      detail: claim.reason || null, fingerprint: "claim|" + claim.id, data: { status: claim.status },
      tags: claim.status === "CONTRADICTED" ? ["contradicted"] : [],
    }, extra || {}));
  };
  const refsFor = (id) => {
    const r = [];
    if (guest) { const d = docRec(guest.evidence, 1); if (d) r.push(reqRef(guest.label, d, "guest main document")); r.push(evtRef(guest.label, "rs.text#" + gStep, "guest text blocks")); }
    if (id === "C2") for (const v of wallVendors) r.push(...v.refs.slice(0, 2));
    if (id === "C4" || id === "C5") { if (ref) r.push(evtRef("scan", "rs.textOverlap", "subscriber reference " + ref.label)); }
    if (id === "C7") for (const c of caching.responses) r.push(c.ref);
    if (id === "C8" && crawler) r.push(evtRef(crawler.label, "rs.text#1", "crawler user-agent load"));
    return r.filter(Boolean);
  };
  for (const c of claims) findings.push(fr(c, { evidence: c.status === "UNKNOWN" ? [] : refsFor(c.id), passes: guest ? [guest.label] : [] }));

  const clientCounters = mechanic.counters.filter((c) => /client-side|page script/.test(c.kind));
  if (clientCounters.length) findings.push(makeFinding({ analyzer: A, rule: "paywall.meter.client-side", category: "paywall", severity: "low", confidence: "confirmed",
    title: "Meter counter kept in the browser (" + clientCounters.map((c) => c.key + " " + c.values.join("->")).join("; ") + ") - clearing site data resets it", evidence: [evtRef(guest.label, "rs.storageSnapshot", "storage snapshots across loads")], fingerprint: "meter-client|" + clientCounters.map((c) => c.key).join(",") }));
  const readable = entitlements.filter((e) => /^is|subscri|entitle|premium|logged|access|tier|plan/i.test(String(e.path).split(".").pop()));
  if (readable.length) findings.push(makeFinding({ analyzer: A, rule: "paywall.entitlement.readable", category: "paywall", severity: "info", confidence: "confirmed",
    title: readable.length + " entitlement/access flag(s) readable by page scripts (e.g. " + readable.slice(0, 3).map((e) => e.path + "=" + e.value + " in " + e.where).join("; ") + ") - access decided or mirrored client-side (tampering NOT tested)", evidence: readable.slice(0, 4).map((e) => e.ref), fingerprint: "entitle|" + readable.map((e) => e.where + e.path).slice(0, 6).join(",") }));
  if (delivery.encrypted) findings.push(makeFinding({ analyzer: A, rule: "paywall.delivery.encrypted", category: "paywall", severity: "info", confidence: delivery.encrypted.status === "CONFIRMED" ? "confirmed" : "inferred",
    title: "Encrypted/obfuscated content delivery signals in the guest HTML (" + [enc.ampCryptokeys ? "AMP cryptokeys" : null, enc.ampEncryptedSections ? enc.ampEncryptedSections + " encrypted section(s)" : null, enc.base64Runs ? enc.base64Runs + " base64 run(s) >= 2 KB" : null, enc.encryptedMarkers ? enc.encryptedMarkers + " 'encrypted' marker(s)" : null].filter(Boolean).join(", ") + ")",
    evidence: [reqRef(guest.label, gDoc)], fingerprint: "encrypted" }));
  for (const v of vendors.filter((x) => x.kind !== "paywall" && x.kind !== "adwall" && x.kind !== "membership")) findings.push(makeFinding({ analyzer: A, rule: "paywall.vendor." + v.kind, category: "paywall", severity: "info", confidence: v.status === "CONFIRMED" ? "confirmed" : "inferred",
    title: v.kind + " vendor: " + v.name + " [" + v.status + ": " + Object.keys(v.classes).join(" + ") + "]", evidence: v.refs.slice(0, 3), fingerprint: "vendor|" + v.id }));

  return {
    findings,
    facts: { paywall: { claims, vendors: vendors.map((v) => Object.assign({}, v, { refs: undefined })), walls, accounting, hydration, enforcement, leak, leakChannels, leakAlternates: (bundle.content && bundle.content.alternates) || null, delivery, meters, mechanic, entitlements, wallKinds, signals, structuredData: sd, caching, cloaking, reference: ov ? ov.reference : null, overlapError: ov && ov.error ? ov.error : null } },
  };
}

module.exports = { run, detectVendors, wallAt, cacheVerdict, structuredData, guestCoverageGaps };
