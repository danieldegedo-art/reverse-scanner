"use strict";

// Gate observations (pure). Turns the bundle and the facts of earlier
// analyzers into one compact, value-free view per state, which the rules in
// ./rules.js decide on. Unit tests build these views directly.
//
// state view = {
//   label, kind: "guest"|"session", name, loggedIn, challenged, sessionApplied,
//   loads: [{ step, wall, wallSignals, firstWallMs, lockMs, removedChars,
//             visibleRatio, delivered: { ratio, channel }, hiddenShingles,
//             visibleShingles, doc: { ref, status, tStart, cache, variantHeaders,
//             setCookies }, assign: [{ name, fp }] }],
//   calls: [{ key, method, template, path, host, firstParty, status, cell,
//             errClasses, fields, postClasses, rateLimitHeaders, retryAfter,
//             step, tStart, tEnd, ref, prose, vendor }],
//   client: [{ where, path, classes, type, value, ref }],
//   ui: { ctas, links, locked, wallTokens, login, logout, subscribe },
// }

const { passRole, isStatePass, sessionAppliedTo } = require("../../model/evidence");
const { sampleOf } = require("../api");
const { findOperation } = require("../../model/ids");
const { parseUrl, hostPath } = require("../derive");
const { pathClasses, isNonDecisionPath } = require("../gate-vocab");
const { clsOf } = require("../../engine/upgrade-walk");
const { classify } = require("../../engine/paywall-path");
const { cellOf } = require("../authz");
const { VENDORS } = require("../paywall-vendors");
const { registrableDomain } = require("../../shared/psl");

// Pages that are the upgrade path itself (not content behind a wall).
const UPGRADE_PAGE = /(^|\/)(upgrade|pricing|plans|compare-plans|checkout|billing|subscribe|subscription|membership|go-pro)(\/|$)/i;
const EXP_COOKIE = /(^|[_-])(exp|experiment|variant|bucket|ab|abtest|ab_test|split|cohort|treatment|optimizely|growthbook|gbuuid|statsig|ld_)([_-]|$)|^_?(exp|ab|variant|bucket)/i;
const VARIANT_HEADER = /^(x-(variant|experiment|ab-test|ab|bucket|cohort|split|test-group)(-[a-z]+)?|x-geo(-[a-z]+)?|x-country(-code)?|cf-ipcountry|x-vercel-ip-country|cloudfront-viewer-country|x-akamai-edgescape|x-client-geo)$/i;
const RATELIMIT_HEADER = /^(ratelimit(-policy|-limit|-remaining|-reset)?|x-rate-?limit-[a-z-]+|x-quota-[a-z-]+|x-usage-[a-z-]+)$/i;

const ratio = (n, d) => (d ? n / d : null);
const reqRef = (pass, r, note) => ({ t: "req", pass, id: r.requestId, note: note || null });
const hdr = (r, n) => (r && r.respHeaders ? r.respHeaders[n] : null);

function docOf(pe, step) {
  const l = (pe.loads || []).find((x) => x.step === step);
  const id = l && l.document && l.document.requestId;
  return (id && (pe.requests || []).find((r) => r.requestId === id)) || (step === 1 ? (pe.requests || []).find((r) => r.isDocument) : null) || null;
}

// Leaf key paths of a value-free response shape (names only).
function shapePaths(shape, base, out, depth) {
  if (!shape || depth > 12 || out.length > 200) return out;
  if (shape.t === "object") for (const [k, v] of Object.entries(shape.k || {})) { const p = base ? base + "." + k : k; out.push(p); shapePaths(v, p, out, depth + 1); }
  else if (shape.t === "array" && shape.of) shapePaths(shape.of, base + "[]", out, depth + 1);
  else if (shape.t === "union") for (const x of shape.of || []) shapePaths(x, base, out, depth + 1);
  return out;
}

function stateName(bundle, p) {
  const st = ((bundle.scan && bundle.scan.config && bundle.scan.config.states) || []).find((s) => s.label === p.label);
  if (st && st.name) return st.name;
  const sess = ((bundle.scan && bundle.scan.sessions) || []).find((s) => s.label === p.label);
  return sess && sess.name ? sess.name : null;
}

// A state sent to the login page (the target itself is not a login page):
// by the site's server (an HTTP redirect) or by the page itself.
function loginRedirectOf(pe, ctx) {
  if (!pe.finalUrl || clsOf(pe.finalUrl) !== "login" || ctx.targetIsLogin) return null;
  const hops = pe.redirectChain || [];
  const serverHop = hops.find((h) => h.status >= 300 && h.status < 400);
  const doc = (pe.requests || []).find((r) => r.isDocument && (r.step || 1) === 1);
  const docHop = doc && (doc.redirects || []).find((h) => h.status >= 300 && h.status < 400);
  const hop = serverHop || docHop;
  if (hop) return { how: "server", status: hop.status, ref: doc ? reqRef(pe.label || "", doc, "redirect to the login page") : null };
  const cr = (pe.clientRedirects || []).find((x) => clsOf(x.url) === "login") || (pe.spaNavigations || []).find((x) => clsOf(x.url) === "login");
  return { how: "page", reason: cr ? cr.reason || "the page navigated" : "the page moved itself", ref: doc ? reqRef(pe.label || "", doc, "the page that moved to the login page") : null };
}

function observeState(bundle, facts, p, ctx) {
  const pe = p.evidence;
  const role = passRole(p, bundle);
  const L = p.label;
  const ov = ctx.overlap && ctx.overlap.passes ? ctx.overlap.passes.find((x) => x.label === L) : null;
  const walls = (((facts.paywall || {}).walls) || []).find((w) => w.label === L);
  const Rn = ctx.refShingles;
  const steps = Array.from(new Set((pe.loads || []).map((l) => l.step).concat(((walls && walls.loads) || []).map((l) => l.step)))).sort((a, b) => a - b);
  const snaps = (pe.storage && pe.storage.snapshots) || [];
  const loads = steps.map((s) => {
    const w = ((walls && walls.loads) || []).find((x) => x.step === s) || {};
    const ol = ov ? (ov.loads || []).find((x) => x.step === s) : null;
    const doc = docOf(pe, s);
    const docUrl = (x) => (x && x.url ? String(x.url).split("#")[0] : null);
    const first = docOf(pe, steps[0]);
    const sibling = !!(doc && first && docUrl(doc) && docUrl(first) && docUrl(doc) !== docUrl(first));
    const ch = [];
    if (ol) {
      // Channel names are plain words: they appear in the answer card.
      for (const [name, x] of [["page as the server sent it", ol.rawHtml], ["data built into the page", ol.hydration], ["page's description for search engines", ol.jsonld], ["page's no-script part", ol.noscript], ["text hidden on the page", ol.dom]]) if (x) ch.push({ name, overlapRef: x.overlapRef, shingles: x.shingles, notVisible: x.notVisible });
      for (const a of (ov.apis || []).filter((a) => (a.step || 1) === s)) ch.push({ name: "separate data download", requestId: a.requestId, overlapRef: a.overlapRef, shingles: a.shingles, notVisible: a.notVisible });
    }
    const best = ch.filter((c) => c.overlapRef != null).sort((a, b) => b.overlapRef - a.overlapRef)[0] || null;
    const snap = snaps.find((x) => x.step === s) || null;
    const respNames = doc ? (doc.respHeaderNames || []).map((h) => String(h).toLowerCase()) : [];
    const cacheHit = doc ? [hdr(doc, "x-cache"), hdr(doc, "cf-cache-status"), hdr(doc, "x-vercel-cache"), hdr(doc, "x-nextjs-cache")].some((v) => v && /\bhit\b/i.test(String(v))) : false;
    return {
      step: s, wall: !!w.shown, wallSignals: w.signals || [], firstWall: w.firstWall || null, firstWallMs: w.firstWallMs != null ? w.firstWallMs : null, lockMs: w.lockMs != null ? w.lockMs : null, removedChars: w.removedTextChars || 0,
      textOk: !!w.textOk, words: w.words || null,
      sibling,
      visibleRatio: ol && Rn && !sibling ? ratio(ol.visible.overlapRef || 0, Rn) : null, visibleShingles: ol ? ol.visible.shingles : null,
      delivered: best && Rn && !sibling ? { ratio: best.overlapRef / Rn, channel: best.name, requestId: best.requestId || null } : null,
      hiddenShingles: ch.reduce((m, c) => Math.max(m, c.notVisible || 0), 0),
      // How much text this load carried at all (page HTML or page text),
      // comparable across loads of the same site without a reference.
      deliveredShingles: ch.filter((c) => c.name === "page as the server sent it" || c.name === "text hidden on the page" || c.name === "separate data download").reduce((m, c) => Math.max(m, c.shingles || 0), 0),
      doc: doc ? { ref: reqRef(L, doc, "main document, load " + s), status: doc.status, tStart: doc.tStart || null, cacheHit, variantHeaders: respNames.filter((h) => VARIANT_HEADER.test(h)), setCookies: (doc.setCookieNames || []).slice(0, 20), redirects: (doc.redirects || []).length } : null,
      assign: ((snap && snap.cookies) || []).filter((c) => EXP_COOKIE.test(c.name)).map((c) => ({ name: c.name, fp: c.fp || null })),
    };
  });
  // Calls: API-like requests mapped to decoded operations.
  const calls = [];
  for (const r of pe.requests || []) {
    const s = sampleOf(p, r, bundle);
    if (!s) continue;
    const op = findOperation(ctx.ops, s.method, s.host, s.path);
    const u = parseUrl(r.url);
    const content = r.content && r.content.kind === "json" ? r.content : null;
    const fields = [];
    for (const k of (content && content.keys) || []) { if (isNonDecisionPath(k.path)) continue; const cl = pathClasses(k.path); if (cl.length) fields.push({ path: k.path.replace(/\.\[\]/g, "[]"), classes: cl, type: k.type, value: k.value }); }
    const seen = new Set(fields.map((f) => f.path));
    for (const path of shapePaths(s.respShape, "", [], 0)) if (!seen.has(path) && !isNonDecisionPath(path)) { const cl = pathClasses(path); if (cl.length) { fields.push({ path, classes: cl, type: null, value: undefined }); seen.add(path); } }
    const postClasses = Array.from(new Set((r.postKeys || []).concat(r.postKeyPaths || []).flatMap((k) => pathClasses(k))));
    const vendor = u ? VENDORS.find((v) => v.kind === "paywall" && v.endpoints && v.endpoints.test(u.pathname)) : null;
    calls.push({
      key: op ? op.key : s.method + " " + s.host + s.path, method: s.method, template: op ? op.template : s.path, host: s.host, path: s.path,
      firstParty: op ? !!op.firstParty : registrableDomain(s.host.replace(/:\d+$/, "")) === ctx.site,
      status: s.status || 0, cell: cellOf([s]),
      errClasses: Array.from(new Set(((content && content.gateErrors) || []).map((e) => e.class))),
      fields: fields.slice(0, 40), postKeys: (r.postKeys || []).slice(0, 12), postClasses,
      rateLimitHeaders: s.respHeaderNames.filter((h) => RATELIMIT_HEADER.test(h)), retryAfter: s.respHeaderNames.includes("retry-after"),
      cookiesSent: (r.cookiesSent || []).slice(0, 12), authScheme: s.authScheme, authHeaders: s.reqHeaderNames.filter((h) => /^(authorization|x-api-key|x-auth-token|x-access-token|api-key)$/.test(h)),
      step: r.step || 1, tStart: r.tStart || null, tEnd: r.tEnd || null, ref: reqRef(L, r), prose: content ? content.proseWords || 0 : 0, vendor: vendor ? vendor.id : null,
      challenge: s.respHeaderNames.some((h) => /^(cf-mitigated|x-amzn-waf-action|x-datadome|x-px-[a-z-]+)$/.test(h)),
    });
  }
  // Client-held data: hydration blobs, storage, page-readable cookies.
  const client = [];
  const seenC = new Set();
  const pushC = (x) => { const k = x.where + "|" + x.path; if (seenC.has(k) || client.length >= 40) return; seenC.add(k); client.push(x); };
  for (const s of steps) {
    const d = docOf(pe, s);
    for (const h of (d && d.content && d.content.hydration) || []) for (const k of h.keys || []) { if (isNonDecisionPath(k.path)) continue; const cl = pathClasses(k.path); if (cl.length) pushC({ where: "page data (" + h.name + ")", path: k.path, classes: cl, type: k.type, value: k.value, ref: reqRef(L, d, "page data blob") }); }
  }
  const last = snaps[snaps.length - 1];
  if (last) {
    for (const i of last.items || []) { if (isNonDecisionPath(i.key)) continue; const cl = pathClasses(i.key); if (cl.length && (i.num != null || i.bool != null)) pushC({ where: "browser storage", path: i.key, classes: cl, type: i.bool != null ? "boolean" : "number", value: i.bool != null ? i.bool : i.num, ref: { t: "evt", pass: L, id: "rs.storageSnapshot#" + last.step } }); }
    for (const c of last.cookies || []) { const cl = pathClasses(c.name); if (cl.length && !c.httpOnly && (c.num != null || c.bool != null)) pushC({ where: "cookie readable by the page", path: c.name, classes: cl, type: c.bool != null ? "boolean" : "number", value: c.bool != null ? c.bool : c.num, ref: { t: "cookie", pass: L, id: c.name } }); }
  }
  const dom = pe.dom || {};
  const gu = dom.gateUi || {};
  const au = (dom.authUi && dom.authUi.counts) || {};
  const tokens = Object.keys(((dom.paywall || {}).indicatorHits) || {});
  return {
    label: L, kind: role.state === "session" ? "session" : "guest", name: stateName(bundle, p),
    loggedIn: ((facts.loginVerdicts || {})[L] || {}).verdict || "undetermined",
    sessionApplied: role.state === "session" ? sessionAppliedTo(p) : false,
    challenged: (((facts.botwall || {}).challenged) || []).some((c) => c.pass === L),
    reachable: !!pe.reachable, status: pe.status, passError: pe.passError || null,
    loads, calls, client,
    ui: { ctas: gu.counts || {}, links: gu.links || [], locked: gu.locked || {}, wallTokens: tokens, login: au.login || 0, logout: au.logout || 0, account: au.account || 0, subscribe: au.subscribe || 0 },
    redirects: (pe.redirectChain || []).length, finalUrl: pe.finalUrl || null,
    landed: pe.finalUrl ? clsOf(pe.finalUrl) : null, loginRedirect: loginRedirectOf(pe, ctx),
  };
}

function observe(bundle, facts) {
  const f = facts || {};
  const target = parseUrl(bundle.scan && bundle.scan.target);
  const site = target ? registrableDomain(target.hostname) : null;
  const ov = (bundle.content && bundle.content.overlap) || null;
  const ref = ov && ov.reference && ov.reference.usable && ov.reference.shingles >= 20 ? ov.reference : null;
  const targetIsLogin = target ? clsOf(target.href) === "login" : false;
  const ctx = { ops: ((f.api && f.api.operations) || []).filter((o) => !o.codeOnly), overlap: ov, refShingles: ref ? ref.shingles : 0, site, targetIsLogin };
  const passes = (bundle.passes || []).filter((p) => isStatePass(p, bundle));
  const states = passes.map((p) => observeState(bundle, f, p, ctx));
  // States that landed on the login page show the login screen, not the page:
  // their text is not article text.
  const onLogin = new Set(states.filter((s) => s.loginRedirect).map((s) => s.label));
  const pw = f.paywall || {};
  const article = (() => {
    const types = ((pw.structuredData && pw.structuredData.types) || []).map(String);
    // An article: declared as one, a paywall vendor on the page, or real
    // article-length text in some state (a page container alone is not enough).
    const maxWords = (pw.accounting || []).filter((a) => states.some((s) => s.label === a.label) && !onLogin.has(a.label)).reduce((m, a) => Math.max(m, ...(a.loads || []).map((l) => Math.max(l.domWords || 0, l.rawHtmlWords || 0))), 0);
    const anyArticle = types.some((t) => /Article|BlogPosting|Report|Story/i.test(t)) || (pw.vendors || []).some((v) => v.kind === "paywall") || maxWords >= 150;
    return { likely: anyArticle, types };
  })();
  const codeOnly = ((f.api && f.api.operations) || []).filter((o) => o.codeOnly && o.firstParty !== false);
  return {
    target: target ? { host: target.hostname, path: target.pathname } : null, site,
    // The page is part of the upgrade path itself (an upgrade, plans, pricing,
    // checkout or billing page), for the target or where a login landed.
    upgradePage: (() => {
      const t = target && UPGRADE_PAGE.test(target.pathname) ? classify(target) || "upgrade" : null;
      const sl = states.find((s) => s.kind === "session" && s.landed && /^(upgrade|checkout|billing|subscribe)$/.test(s.landed) && UPGRADE_PAGE.test(String(s.finalUrl || "").replace(/^https?:\/\/[^/]+/, "").split("?")[0]));
      return t ? { cls: t, where: "target" } : sl ? { cls: sl.landed, where: sl.label } : null;
    })(),
    reference: ref ? { label: ref.label, shingles: ref.shingles } : null,
    states, article,
    meter: f.meter || null,
    delivery: pw.delivery || null,
    structuredData: pw.structuredData || null,
    coverageGaps: (pw.enforcement && pw.enforcement.unobserved) || [],
    vendors: (pw.vendors || []).map((v) => ({ id: v.id, name: v.name, kind: v.kind, status: v.status })),
    wallKinds: (pw.wallKinds || []).map((w) => w.type),
    edgeSignals: (pw.signals || []).filter((s) => /middleware|x-matched-path/.test(s.signal)).map((s) => ({ pass: s.pass, signal: s.signal.split(":")[0], ref: s.ref })),
    code: { gating: ((f.static && f.static.gating && f.static.gating.counts) || {}), codeOnly: codeOnly.map((o) => ({ method: o.method, template: o.template, host: o.host, key: o.key, evidence: (o.evidence || []).slice(0, 2) })) },
    pricing: f.pricing ? (f.pricing.plans || []).slice(0, 8).map((pl) => ({ display: pl.display, label: pl.label, displayed: pl.displayed })) : [],
    botwall: f.botwall ? { challenged: f.botwall.challenged || [], vendors: (f.botwall.vendors || []).map((v) => ({ id: v.id, name: v.name, kind: v.kind, status: v.status, evidence: v.evidence })), rateLimit: f.botwall.rateLimit || null } : { challenged: [], vendors: [], rateLimit: null },
    experiments: f.experiments ? { differing: (f.experiments.differing || []).length } : null,
  };
}

module.exports = { observe, observeState, shapePaths, EXP_COOKIE, VARIANT_HEADER, RATELIMIT_HEADER, docOf };
