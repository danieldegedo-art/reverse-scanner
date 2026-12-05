"use strict";

// Gate decision rules (pure). Input: the observation from ./observe.js.
// Output: risk-control items, a variance check and the gates, each with a
// type, an enforcement verdict and the signals that decide it.
//
// Labels (one rule for every verdict and type):
//   CONFIRMED       two independent signals (different responses, passes,
//                   the page vs the network, or the site's code), at least
//                   one of them direct (an observed status, a measured text
//                   share, an observed field value or UI state)
//   INFERRED        one signal, or only indirect ones
//   NOT DETERMINED  nothing decides it: the reason and what would settle it
//
// Verdict precedence for one gate (first that applies):
//   risk control  > variance > server-side denial > UI-only
//   > server-issued decision > client-side entitlement > NOT DETERMINED
// "UI-only" wins over a decision when the full content already reached the
// browser: enforcement then lives in the page, whoever decided to show the
// wall (that decision is still recorded in lifecycle stage 4).

const { GATE_TYPES, CLASS_TO_TYPE, VERDICTS } = require("../gate-vocab");

const TYPE_ORDER = GATE_TYPES.map((t) => t.id);
const typeInfo = (id) => GATE_TYPES.find((t) => t.id === id) || null;
const quote = (x) => "\"" + x + "\"";

function labelOf(signals) {
  const s = (signals || []).filter(Boolean);
  if (!s.length) return "UNKNOWN";
  const srcs = new Set(s.map((x) => x.src));
  return srcs.size >= 2 && s.some((x) => x.direct) ? "CONFIRMED" : "INFERRED";
}
const sig = (text, direct, src, ref, extra) => Object.assign({ text, direct: !!direct, src: String(src), ref: ref || null }, extra || {});
const stateText = (s) => (s.kind === "guest" ? "the guest" : "session \"" + (s.name || s.label) + "\"");
const pct = (r) => Math.round((r || 0) * 100) + "%";

// ------------------------------------------------------------ negativity
const NEG_WHEN_TRUE = /(locked|lock|blocked|denied|disabled|restricted|paywall|paywalled|gated|exceeded|reached|truncated|preview|blur|expired)$/i;
function verdictNegative(f) {
  if (f.type !== "boolean") return null;
  const leaf = String(f.path).split(/\.|\[\]/).filter(Boolean).pop() || "";
  return NEG_WHEN_TRUE.test(leaf) ? f.value === true : f.value === false;
}
function counterExhausted(f, siblings) {
  if (f.type !== "number") return null;
  const leaf = (String(f.path).split(/\.|\[\]/).filter(Boolean).pop() || "").toLowerCase();
  if (/(remaining|left|balance|available)$/.test(leaf)) return f.value <= 0;
  if (/used$/.test(leaf)) {
    const base = String(f.path).replace(/used$/i, "");
    const lim = (siblings || []).find((x) => x.type === "number" && (x.path.toLowerCase() === (base + "limit").toLowerCase() || x.path.toLowerCase() === (base + "max").toLowerCase()));
    if (lim) return f.value >= lim.value;
  }
  return null;
}

// --------------------------------------------------------------- risk
function riskOf(obs) {
  const items = [];
  const bw = obs.botwall || { challenged: [], vendors: [] };
  for (const c of bw.challenged || []) {
    const st = obs.states.find((s) => s.label === c.pass);
    // The load that announced Google's crawler: a site that checks such
    // claims answers with a challenge. Expected, and not a blocked state.
    if (/^leak-crawler/.test(String(c.pass || ""))) {
      const signals = [sig("the load that announced Google's crawler was answered with a check (" + c.why + (c.status ? ", status " + c.status : "") + ")", true, "challenge:" + c.pass, null)];
      items.push({ kind: "crawler-check", state: c.pass, plain: "The site checks visitors that claim to be Google's crawler and showed a check instead. That is expected: it does not hand pages to unverified crawlers (we never get around these checks).", signals, label: "CONFIRMED" });
      continue;
    }
    const vend = (bw.vendors || []).filter((v) => v.kind !== "captcha" || true).slice(0, 3);
    const signals = [sig(stateText(st || { kind: c.state, label: c.pass }) + " was served a bot challenge instead of the page (" + c.why + (c.status ? ", status " + c.status : "") + ")", true, "challenge:" + c.pass, st && st.loads[0] && st.loads[0].doc ? st.loads[0].doc.ref : null)];
    for (const v of vend) if (v.status === "CONFIRMED" || v.status === "INFERRED") signals.push(sig("bot-protection service detected: " + v.name, v.status === "CONFIRMED", "vendor:" + v.id, (v.evidence || [])[0] || null));
    items.push({ kind: "bot-challenge", state: c.pass, plain: "The site's bot protection showed a challenge instead of the page" + (st ? " to " + stateText(st) : "") + ". We never solve or get around these.", signals, label: labelOf(signals) });
  }
  // Rate limiting without plan meaning (anti-abuse, not a quota wall).
  const byOp = new Map();
  for (const s of obs.states) for (const c of s.calls) { const e = byOp.get(c.key) || []; e.push({ s, c }); byOp.set(c.key, e); }
  for (const [key, xs] of byOp) {
    const throttled = xs.filter(({ c }) => c.status === 429 && !c.errClasses.some((k) => k !== "rate"));
    if (!throttled.length) continue;
    const okElsewhere = xs.some(({ c }) => c.status >= 200 && c.status < 300);
    const planMeaning = xs.some(({ c }) => c.fields.some((f) => f.classes.includes("quota") || f.classes.includes("credit")));
    if (okElsewhere && planMeaning) continue; // a state difference with quota fields: a gate, not risk
    if (okElsewhere && throttled.every(({ s }) => s.kind === "guest") && xs.some(({ s, c }) => s.kind === "session" && c.status >= 200 && c.status < 300)) continue;
    const t = throttled[0];
    const signals = [sig("\"" + t.c.method + " " + t.c.template + "\" was answered with \"too many requests\" (429)" + (t.c.retryAfter ? " and a wait time" : ""), true, "net:" + t.c.ref.id, t.c.ref)];
    if (throttled.length > 1) signals.push(sig("the same happened " + throttled.length + " times across " + new Set(throttled.map((x) => x.s.label)).size + " state(s)", true, "net:" + throttled[1].c.ref.id, throttled[1].c.ref));
    if (!planMeaning) signals.push(sig("the answer carries no plan, quota or credit information", false, "shape:" + key, null));
    items.push({ kind: "rate-limit", op: key, plain: "The site slowed us down (\"too many requests\") on " + t.c.template + ". That is rate limiting, not a paywall.", signals, label: labelOf(signals) });
  }
  return items;
}

// ----------------------------------------------------------- variance
function varianceOf(state) {
  const loads = state.loads.filter((l) => l.textOk || l.wall);
  if (loads.length < 2) return null;
  const pattern = loads.map((l) => !!l.wall);
  const first = pattern.indexOf(true);
  if (first < 0 || !pattern.slice(first).some((x) => !x)) return null; // a meter only ever closes
  const walled = loads.filter((l) => l.wall), open = loads.filter((l) => !l.wall);
  const signals = [sig("the wall appeared on load(s) " + walled.map((l) => l.step).join(", ") + " but not on load(s) " + open.map((l) => l.step).join(", ") + " for " + stateText(state) + " (a meter only ever closes)", true, "loads:" + state.label, walled[0].doc ? walled[0].doc.ref : null)];
  // Assignment signals that change in step with the outcome.
  const fpSet = (ls) => new Set(ls.flatMap((l) => (l.assign || []).map((a) => a.name + "=" + a.fp)));
  const a = fpSet(walled), b = fpSet(open);
  const names = Array.from(new Set(walled.concat(open).flatMap((l) => (l.assign || []).map((x) => x.name))));
  if (names.length && a.size && b.size && !Array.from(a).some((x) => b.has(x))) signals.push(sig("an experiment cookie (" + names.slice(0, 3).join(", ") + ") holds a different value on walled and open loads", true, "assign:" + state.label, { t: "evt", pass: state.label, id: "rs.storageSnapshot#" + walled[0].step }));
  const hdrs = Array.from(new Set(loads.flatMap((l) => (l.doc && l.doc.variantHeaders) || [])));
  if (hdrs.length) signals.push(sig("the page response names a variant, experiment or region (" + hdrs.slice(0, 3).join(", ") + ")", false, "hdr:" + state.label, walled[0].doc ? walled[0].doc.ref : null));
  const hit = (ls) => ls.map((l) => !!(l.doc && l.doc.cacheHit));
  if (new Set(hit(walled)).size === 1 && new Set(hit(open)).size === 1 && hit(walled)[0] !== hit(open)[0]) signals.push(sig("walled and open loads came from different cache states (a cache served a different version)", true, "cache:" + state.label, walled[0].doc ? walled[0].doc.ref : null));
  return { state: state.label, signals, label: labelOf(signals), cause: signals.some((s) => /^assign|^hdr/.test(s.src)) ? "an experiment or region assignment" : signals.some((s) => /^cache/.test(s.src)) ? "a cache" : "something that changes between visits" };
}

// --------------------------------------------------------- gate typing
function addVote(votes, cls, w, src, why) {
  if (!cls) return;
  const v = votes[cls] || (votes[cls] = { score: 0, srcs: new Set(), why: [] });
  v.score += w; v.srcs.add(src); if (v.why.length < 4 && why) v.why.push(why);
}
const CTA_CLASS = { credits: "credit", seats: "seat", access: "role", trial: "trial", upgrade: "plan", subscribe: "plan" };

// votes: { cls: {score, srcs, why} } -> { type, label, why }
function decideType(votes, ctx) {
  const c = ctx || {};
  const scored = [];
  for (const [cls, v] of Object.entries(votes)) {
    if (cls === "attribute" || cls === "counter" || cls === "verdict" || cls === "rate") continue;
    let type = CLASS_TO_TYPE[cls] || null;
    if (cls === "quota" && c.apiSignals) type = "api-quota";
    if (cls === "auth") type = "login";
    if (!type) continue;
    const prev = scored.find((x) => x.type === type);
    if (prev) { prev.score += v.score; for (const s of v.srcs) prev.srcs.add(s); prev.why.push(...v.why); }
    else scored.push({ type, score: v.score, srcs: new Set(v.srcs), why: v.why.slice() });
  }
  // An article behind the wall: an article wall unless a strong, specific
  // class (credits, seats, roles, models, trials, quotas) outvotes it.
  if (c.article) {
    const art = scored.find((x) => x.type === "metered-article") || (scored.push({ type: "metered-article", score: 0, srcs: new Set(), why: [] }), scored[scored.length - 1]);
    art.score += 3; art.srcs.add("article"); art.why.push("the gated content is an article");
    const plan = scored.find((x) => x.type === "plan-feature"); if (plan) plan.score = Math.min(plan.score, 2);
  }
  if (!scored.length) return { type: null, label: "UNKNOWN", why: [] };
  const ord = (t) => (t === "login" ? 99 : TYPE_ORDER.indexOf(t));
  scored.sort((a, b) => b.score - a.score || ord(a.type) - ord(b.type));
  const top = scored[0];
  if (top.type === "login") return { type: null, login: true, label: top.srcs.size >= 2 ? "CONFIRMED" : "INFERRED", why: top.why };
  return { type: top.type, label: top.srcs.size >= 2 ? "CONFIRMED" : "INFERRED", why: Array.from(new Set(top.why)).slice(0, 4), runnerUp: scored[1] ? scored[1].type : null };
}

// ---------------------------------------------------------- page gate
const gatedWords = (l) => (l.words ? (l.words.HIDDEN_CSS || 0) + (l.words.CLIPPED || 0) + (l.words.OBSCURED || 0) : 0);
function textWalled(l, hasRef) {
  if (hasRef && l.visibleRatio != null && l.visibleRatio < 0.5) return true;
  return !!l.wall && (gatedWords(l) >= 30 || l.removedChars > 200 || (hasRef && l.visibleRatio != null && l.visibleRatio < 0.8));
}

// "GET host/api/articles/2" (delivery, raw path) vs a call's template.
function matchesDelivery(c, deliveryOp) {
  const m = /^(\S+)\s+[^/]*(\/.*)$/.exec(String(deliveryOp || ""));
  if (!m || m[1] !== c.method) return false;
  const a = String(c.template).split("/"), b = m[2].split("?")[0].split("/");
  return a.length === b.length && a.every((x, i) => /^\{[^}]*\}$/.test(x) || x === b[i]);
}

function pageGate(obs, risky) {
  const hasRef = !!obs.reference;
  // A state sent to the login page shows the login screen: that is the login
  // gate (loginGate), not a wall over the page's text.
  const states = obs.states.filter((s) => !s.challenged && !risky.has(s.label) && !s.loginRedirect);
  const walledStates = states.filter((s) => s.loads.some((l) => textWalled(l, hasRef) || (obs.article.likely && l.wall)));
  if (!walledStates.length) return null;
  const W = walledStates.find((s) => s.kind === "guest") || walledStates[0];
  const wLoads = W.loads.filter((l) => textWalled(l, hasRef) || (obs.article.likely && l.wall));
  const entitled = states.filter((s) => s.kind === "session" && s.loggedIn !== "logged-out" && !walledStates.includes(s) && (!hasRef || s.loads.some((l) => (l.visibleRatio || 0) >= 0.8)));
  const firstWalled = wLoads[0];
  // The wall met on another article (meter probe): no full-text reference for
  // it, so the guest's own page is the only measure (capped at INFERRED).
  const hasRefW = hasRef && !firstWalled.sibling;
  const deliveredBest = wLoads.reduce((m, l) => (l.delivered && l.delivered.ratio > (m ? m.ratio : -1) ? l.delivered : m), null);
  const signals = { verdict: [], gateUi: [] };
  // Wall UI signal (the page itself).
  if (firstWalled.wall) signals.gateUi.push(sig("the page covered or hid the text for " + stateText(W) + " on load " + firstWalled.step + " (" + (firstWalled.wallSignals[0] || "wall shown") + ")", true, "dom:" + W.label, firstWalled.doc ? firstWalled.doc.ref : null));
  // Decision candidates in W before / at the walled load.
  const decisions = W.calls.filter((c) => c.firstParty !== false && c.step <= firstWalled.step && (c.vendor || c.fields.some((f) => f.classes.includes("verdict") || f.classes.includes("counter") || f.classes.includes("meter"))));
  const clientIn = W.client.filter((x) => x.classes.some((k) => k !== "attribute") || x.classes.includes("plan"));
  const out = {
    kind: "page", resource: { kind: "page-text", template: obs.target ? obs.target.path : null, plain: obs.article.likely ? "the article text" : "the page's text" },
    walled: walledStates.map((s) => s.label), entitled: entitled.map((s) => s.label), primaryWalled: W.label,
    firstWalledStep: firstWalled.step, deliveredBest, decisions, clientIn,
  };
  // Verdict.
  const V = [];
  const docRef = firstWalled.doc ? firstWalled.doc.ref : null;
  const gaps = obs.coverageGaps || [];
  let verdict = null, guest = null, reason = null, settle = null, capInferred = false;
  const del = deliveredBest ? deliveredBest.ratio : null;
  const deliveredViaApi = deliveredBest && deliveredBest.channel === "separate data download";
  // How the entitled state got the text: the document, or a data response.
  const delivery = obs.delivery || {};
  const viaDoc = delivery.value ? /main HTML document/.test(delivery.value) : null;
  const deliveryOp = delivery.apis && delivery.apis[0] ? delivery.apis[0].endpoint : null;
  if (hasRefW && del != null && del >= 0.8) {
    verdict = "ui-only"; guest = "yes";
    V.push(sig(pct(del) + " of the full text (as your account sees it) reached " + stateText(W) + "'s browser in the " + deliveredBest.channel, true, "overlap:" + W.label, docRef));
    V.push(...signals.gateUi);
  } else if (hasRefW && del != null && del < 0.3) {
    const wantedApi = deliveryOp && !viaDoc;
    const calledIt = wantedApi && W.calls.some((c) => matchesDelivery(c, deliveryOp));
    if (wantedApi && !calledIt) {
      // The walled state never asked for the content: the client chose not to.
      const neg = decisions.filter((c) => c.fields.some((f) => verdictNegative(f) === true || counterExhausted(f, c.fields) === true) || c.vendor);
      if (neg.length) { verdict = "server-decision"; V.push(sig("the site's server answered \"" + neg[0].method + " " + neg[0].template + "\" with a no (" + neg[0].fields.filter((f) => f.classes.includes("verdict") || f.classes.includes("counter")).map((f) => f.path).slice(0, 3).join(", ") + ")", true, "net:" + neg[0].ref.id, neg[0].ref)); }
      else if (clientIn.length) { verdict = "client-entitlement"; V.push(sig("the page holds " + clientIn.slice(0, 2).map((x) => "\"" + x.path + "\" (" + x.where + ")").join(" and ") + " and never asked for the text", true, "client:" + W.label, clientIn[0].ref)); if ((obs.code.gating["entitlement property read"] || 0) + (obs.code.gating["plan / tier comparison"] || 0)) V.push(sig("the site's code checks a plan or subscription flag", false, "code", null)); }
      V.push(sig(stateText(W) + "'s page never requested the content source \"" + deliveryOp + "\" that the account used", false, "absence:" + W.label, null));
      V.push(...signals.gateUi);
      guest = "no";
      if (!verdict) { reason = "The page never asked for the text, and no stored value or answer that decides it was seen."; settle = "A recorded walk through the page as " + stateText(W) + " could show what decides it."; }
    } else {
      verdict = "server-denial"; guest = "no";
      V.push(sig("at most " + pct(del) + " of the full text reached " + stateText(W) + " over every observed channel", true, "overlap:" + W.label, docRef));
      const refused = calledIt ? W.calls.find((c) => matchesDelivery(c, deliveryOp) && c.cell !== "allow") : null;
      if (refused) { V.push(sig("the site's server refused the text's request \"" + refused.method + " " + refused.template + "\" for " + stateText(W) + " (status " + refused.status + (refused.errClasses.length ? ", error about " + refused.errClasses.join("/") : "") + ")", true, "net:" + refused.ref.id, refused.ref)); out.deniedCall = refused; }
      V.push(...signals.gateUi);
      if (firstWalled.doc && firstWalled.doc.status === 402) V.push(sig("the page itself was answered with \"payment required\" (402)", true, "net:" + firstWalled.doc.ref.id, firstWalled.doc.ref));
      if (gaps.length) { reason = "Not every channel was fully observed (" + gaps.join("; ") + "), so a leak elsewhere cannot be ruled out."; capInferred = true; }
    }
  } else if (hasRefW && del != null) {
    verdict = "server-denial"; guest = "partly";
    V.push(sig("only part of the full text (" + pct(del) + ") reached " + stateText(W) + "'s browser", true, "overlap:" + W.label, docRef));
    V.push(...signals.gateUi);
  } else if (!hasRefW) {
    capInferred = true;
    const hidden = firstWalled.hiddenShingles || 0, vis = firstWalled.visibleShingles || 0;
    // Free loads of the same guest (other articles of the site, or earlier
    // free views): how much text a page carried when it was open.
    const open = W.loads.filter((l) => !l.wall && l.textOk && (l.deliveredShingles || 0) > 0);
    const openMax = open.reduce((m, l) => Math.max(m, l.deliveredShingles || 0), 0);
    const ratioOpen = openMax >= 40 && firstWalled.wall ? (firstWalled.deliveredShingles || 0) / openMax : null;
    if (ratioOpen != null && ratioOpen <= 0.4) {
      verdict = "server-denial"; guest = "no";
      V.push(sig("the walled page carried " + (firstWalled.deliveredShingles || 0) + " text passages, against " + openMax + " on the free pages " + stateText(W) + " read before", false, "count:" + W.label, docRef));
      V.push(...signals.gateUi);
      reason = "The wall was met on another article, which no paid session read: its full length is estimated from the free articles.";
      settle = "Scan the walled article itself with a paid session.";
    } else if (ratioOpen != null && ratioOpen >= 0.8) {
      verdict = "ui-only"; guest = "yes";
      V.push(sig("the walled page still carried " + (firstWalled.deliveredShingles || 0) + " text passages, as many as the free pages (" + openMax + ")", false, "count:" + W.label, docRef));
      V.push(...signals.gateUi);
      reason = "Estimated from the free articles " + stateText(W) + " read; no paid session read this article.";
      settle = "Scan the walled article itself with a paid session.";
    } else if (firstWalled.wall && hidden >= Math.max(20, 0.5 * vis)) {
      verdict = "ui-only"; guest = "yes";
      V.push(sig("text that was never shown (" + hidden + " passages vs " + vis + " shown) reached " + stateText(W) + "'s browser", false, "overlap:" + W.label, docRef));
      V.push(...signals.gateUi);
      reason = "No logged-in session that can read the article was available to measure the full text.";
      settle = "Add a paid session for " + (obs.site || "this site") + ".";
    } else if (firstWalled.wall) {
      verdict = "server-denial"; guest = "no";
      V.push(sig(stateText(W) + " received little text beyond what is shown (" + hidden + " hidden passages)", false, "overlap:" + W.label, docRef));
      V.push(...signals.gateUi);
      reason = "Without a session that can read the full article we cannot measure how much is withheld.";
      settle = "Add a paid session for " + (obs.site || "this site") + ".";
    }
  }
  if (gaps.length && verdict === "server-denial") V.forEach((s) => { if (s.src.startsWith("overlap:")) s.direct = false; });
  out.verdict = verdict ? { id: verdict, signals: V, label: verdict ? labelOf(V) : "UNKNOWN", reason, settle } : { id: null, signals: [], label: "UNKNOWN", reason: "the text the guest received could not be measured", settle: "Re-scan; if it repeats, add a paid session" };
  // Verdicts measured without a full-text reference are estimates: never CONFIRMED.
  if (capInferred && out.verdict.label === "CONFIRMED") out.verdict.label = "INFERRED";
  out.guestAccess = guest;
  // Type votes.
  const votes = {};
  const meter = obs.meter || {};
  if (meter.wallAt && meter.wallAt > 1) addVote(votes, "meter", 3, "loads", "the wall appeared only after " + (meter.wallAt - 1) + " free view(s)");
  for (const c of (meter.counters || []).slice(0, 3)) addVote(votes, "meter", 2, "counter:" + c.counter, "a view counter (" + String(c.counter).split(" ").pop() + ") moved between visits");
  for (const c of decisions) for (const f of c.fields) for (const k of f.classes) addVote(votes, k, 1, "net:" + c.ref.id, "\"" + f.path + "\" in " + c.template);
  for (const x of clientIn) for (const k of x.classes) addVote(votes, k, 1, "client:" + x.where, "\"" + x.path + "\" in " + x.where);
  for (const [cta, n] of Object.entries(W.ui.ctas || {})) if (n && CTA_CLASS[cta]) addVote(votes, CTA_CLASS[cta], 1, "dom:" + W.label, "the page offers \"" + cta + "\"");
  out.type = decideType(votes, { article: obs.article.likely || !!meter.wallAt });
  return out;
}

// ------------------------------------------------------- operation gates
function groupCalls(states) {
  const byOp = new Map();
  for (const s of states) for (const c of s.calls) {
    if (c.firstParty === false) continue;
    const e = byOp.get(c.key) || { key: c.key, method: c.method, template: c.template, host: c.host, per: new Map() };
    const arr = e.per.get(s.label) || []; arr.push(c); e.per.set(s.label, arr);
    byOp.set(c.key, e);
  }
  return byOp;
}
const isDenied = (c) => c.cell === "deny" || c.cell === "soft-deny" || c.status === 402 || (c.status === 429 && c.errClasses.some((k) => k !== "rate"));
const isAllowed = (c) => c.cell === "allow";

// Gate-relevant fields of one state: path -> { classes, values: Set, refs }.
function decisionFields(state) {
  const m = new Map();
  for (const c of state.calls) {
    if (c.firstParty === false) continue;
    for (const f of c.fields) {
      if (!f.classes.some((k) => k === "verdict" || k === "counter" || k === "attribute")) continue;
      const key = c.template + " " + f.path;
      const e = m.get(key) || { op: c.template, method: c.method, path: f.path, classes: f.classes, values: new Set(), types: new Set(), neg: false, refs: [] };
      if (f.value !== undefined) e.values.add(JSON.stringify(f.value));
      if (f.type) e.types.add(f.type);
      if (verdictNegative(f) === true || counterExhausted(f, c.fields) === true) e.neg = true;
      if (e.refs.length < 2) e.refs.push(c.ref);
      m.set(key, e);
    }
  }
  for (const x of state.client) {
    const key = "client " + x.where + " " + x.path;
    const e = m.get(key) || { op: null, where: x.where, path: x.path, classes: x.classes, values: new Set(), types: new Set(), neg: false, refs: [] };
    if (x.value !== undefined) e.values.add(JSON.stringify(x.value));
    if (verdictNegative(x) === true) e.neg = true;
    if (e.refs.length < 2) e.refs.push(x.ref);
    m.set(key, e);
  }
  return m;
}
// Fields whose values differ between two states (both observed with values).
function differing(a, b) {
  const out = [];
  for (const [k, fa] of a) { const fb = b.get(k); if (!fb || !fa.values.size || !fb.values.size) continue; const sa = Array.from(fa.values).sort().join("|"), sb = Array.from(fb.values).sort().join("|"); if (sa !== sb) out.push({ key: k, a: fa, b: fb }); }
  return out;
}

const API_PATH = /\/v\d+(\/|$)|\/api\/v\d+/i;
function opVotes(votes, calls, prefix) {
  for (const c of calls) {
    for (const k of c.errClasses) addVote(votes, k, 3, "err:" + c.ref.id, "the error says \"" + k + "\" (" + c.method + " " + c.template + ")");
    for (const f of c.fields) for (const k of f.classes) addVote(votes, k, 1, (prefix || "net:") + c.ref.id, "\"" + f.path + "\" in " + c.template);
    for (const k of c.postClasses) addVote(votes, k, k === "model" ? 3 : 1, "req:" + c.ref.id, "the request names a \"" + k + "\" field");
    for (const seg of String(c.template).split("/")) { const cls = require("../gate-vocab").fieldClasses(seg).filter((x) => x !== "attribute" && x !== "verdict" && x !== "counter"); for (const k of cls) addVote(votes, k, 1, "path:" + c.template, "the address mentions \"" + seg + "\""); }
  }
}
function apiSignalsOf(calls) { return calls.some((c) => c.rateLimitHeaders.length || API_PATH.test(c.template) || c.authHeaders.some((h) => /api-key/.test(h))); }

function opGates(obs, risky) {
  const states = obs.states.filter((s) => !s.challenged && !risky.has(s.label));
  const byOp = groupCalls(states);
  const gates = [];
  const identity = [];
  const sessions = states.filter((s) => s.kind === "session" && s.loggedIn !== "logged-out");
  const fieldsBy = new Map(states.map((s) => [s.label, decisionFields(s)]));
  const ctaClassesOf = (s) => Object.entries(s.ui.ctas || {}).filter(([k, n]) => n && CTA_CLASS[k]).map(([k]) => CTA_CLASS[k]);
  const lockedUi = (s) => ((s.ui.locked || {}).lockMarked || 0) + ((s.ui.locked || {}).ariaDisabled || 0) > 0 || ctaClassesOf(s).length > 0;
  // 1) Denials.
  for (const op of byOp.values()) {
    const denied = [], allowed = [];
    for (const [label, cs] of op.per) { if (cs.some(isDenied)) denied.push(label); else if (cs.some(isAllowed)) allowed.push(label); }
    if (!denied.length) continue;
    const dCalls = denied.flatMap((l) => op.per.get(l).filter(isDenied));
    const classes = Array.from(new Set(dCalls.flatMap((c) => c.errClasses)));
    const onlyGuest = denied.every((l) => (states.find((s) => s.label === l) || {}).kind === "guest");
    const authOnly = onlyGuest && classes.every((k) => k === "auth") && dCalls.every((c) => c.status === 401 || c.status === 403 || c.cell === "login-redirect" || c.cell === "soft-deny");
    if (authOnly) { identity.push({ op: op.method + " " + op.template, denied, allowed, ref: dCalls[0].ref }); continue; }
    if (!allowed.length && !classes.some((k) => k !== "auth" && k !== "rate")) continue;
    const wLabel = denied.find((l) => (states.find((x) => x.label === l) || {}).kind === "session") || denied[0];
    const W = states.find((s) => s.label === wLabel);
    const E = allowed.map((l) => states.find((s) => s.label === l)).filter(Boolean);
    if (W.kind === "session") for (const l of denied.slice()) { const st = states.find((x) => x.label === l); if (st && st.kind === "guest" && op.per.get(l).every((c) => !c.errClasses.some((k) => k !== "auth"))) denied.splice(denied.indexOf(l), 1); }
    const dCallsW = denied.flatMap((l) => op.per.get(l).filter(isDenied));
    const dc = op.per.get(W.label).find(isDenied);
    const V = [sig("the site's server refused \"" + op.method + " " + op.template + "\" for " + stateText(W) + " (status " + dc.status + (dc.errClasses.length ? ", error about " + dc.errClasses.join("/") : "") + ")", true, "net:" + dc.ref.id, dc.ref)];
    const ec = E.find((s) => s.kind === "session") || E[0];
    if (ec) { const okc = op.per.get(ec.label).find(isAllowed); V.push(sig(stateText(ec) + " got a normal answer (" + okc.status + ") to the same request", true, "net:" + okc.ref.id, okc.ref)); }
    // A decision field elsewhere in W that agrees (credits at 0, role viewer...).
    const wf = fieldsBy.get(W.label);
    for (const f of wf.values()) if (f.neg && f.refs[0] && f.refs[0].id !== dc.ref.id) { V.push(sig("\"" + f.path + "\"" + (f.op ? " in " + f.op : " in " + f.where) + " already said no for " + stateText(W), false, "field:" + f.refs[0].id, f.refs[0])); break; }
    if (!V.some((s) => s.src.startsWith("field:")) && ec) {
      const diff = differing(wf, fieldsBy.get(ec.label)).filter((d) => d.a.classes.includes("attribute") || d.a.classes.includes("counter"));
      if (diff[0]) V.push(sig("\"" + diff[0].a.path + "\" differs between " + stateText(W) + " and " + stateText(ec), false, "field:" + (diff[0].a.refs[0] || {}).id, diff[0].a.refs[0]));
    }
    if (lockedUi(W)) V.push(sig("the page shows an offer or a locked control to " + stateText(W) + " (" + ctaClassesOf(W).concat(((W.ui.locked || {}).lockMarked ? ["locked controls"] : [])).slice(0, 3).join(", ") + ")", false, "dom:" + W.label, null));
    const votes = {};
    opVotes(votes, dCallsW.concat(ec ? op.per.get(ec.label) : []));
    for (const f of wf.values()) if (f.neg) for (const k of f.classes) addVote(votes, k, 2, "field:" + (f.refs[0] || {}).id, "\"" + f.path + "\" said no");
    for (const k of ctaClassesOf(W)) addVote(votes, k, 1, "dom:" + W.label, "the page offers a " + k + " option");
    const allCalls = Array.from(op.per.values()).flat();
    const type = decideType(votes, { apiSignals: apiSignalsOf(allCalls) || apiSignalsOf(W.calls.filter((c) => c.fields.some((f) => f.classes.includes("quota")))), article: false });
    if (type.login) { identity.push({ op: op.method + " " + op.template, denied, allowed, ref: dc.ref }); continue; }
    const partial = false;
    gates.push({ kind: "op", resource: { kind: "operation", template: op.template, method: op.method, plain: "\"" + op.method + " " + op.template + "\"" }, walled: denied, entitled: allowed.filter((l) => (states.find((s) => s.label === l) || {}).kind === "session"), primaryWalled: W.label,
      verdict: { id: "server-denial", signals: V, label: labelOf(V), reason: null, settle: null }, guestAccess: denied.includes((states.find((s) => s.kind === "guest") || {}).label) ? "no" : null, partial, type, deniedCall: dc, decisions: [], strength: 3 });
  }
  // 2) Features only an entitled session used (the other session never asked).
  const seenTypes = new Set(gates.map((g) => g.type.type));
  if (sessions.length >= 2) for (const op of byOp.values()) {
    if (gates.some((g) => g.resource.template === op.template)) continue;
    const users = sessions.filter((s) => (op.per.get(s.label) || []).some(isAllowed));
    const nonUsers = sessions.filter((s) => !op.per.has(s.label));
    if (!users.length || !nonUsers.length) continue;
    // Only ops the non-user's page plausibly gated: a no / a differing
    // decision field, or a locked control / offer on the non-user's page.
    const E = users[0], W = nonUsers[0];
    const wf = fieldsBy.get(W.label), ef = fieldsBy.get(E.label);
    const diff = differing(wf, ef);
    const negW = Array.from(wf.values()).filter((f) => f.neg);
    const verdictDiff = diff.filter((d) => d.a.classes.includes("verdict") || d.a.classes.includes("counter"));
    const attrDiff = diff.filter((d) => d.a.classes.includes("attribute"));
    if (!negW.length && !verdictDiff.length && !attrDiff.length) continue;
    if (!lockedUi(W) && !negW.length) continue;
    const V = [];
    let verdict;
    const ref0 = (op.per.get(E.label) || [])[0].ref;
    if (negW.length || verdictDiff.length) {
      verdict = "server-decision";
      const f = negW[0] || verdictDiff[0].a;
      V.push(sig("the site's server told " + stateText(W) + " no in \"" + f.path + "\"" + (f.op ? " (" + f.method + " " + f.op + ")" : ""), true, "field:" + (f.refs[0] || {}).id, f.refs[0]));
      const fk = (Array.from(wf.entries()).find(([, v]) => v === f) || [null])[0];
      const fe = fk ? ef.get(fk) : null;
      if (fe && fe.refs[0]) V.push(sig("the same field said yes for " + stateText(E), true, "field:" + fe.refs[0].id, fe.refs[0]));
    } else {
      verdict = "client-entitlement";
      const d = attrDiff[0];
      V.push(sig("the page of " + stateText(W) + " holds \"" + d.a.path + "\"" + (d.a.op ? " (from " + d.a.op + ")" : " (" + d.a.where + ")") + " with a different value than " + stateText(E) + "'s, and decides from it", true, "field:" + (d.a.refs[0] || {}).id, d.a.refs[0]));
      const g = obs.code.gating || {};
      const codeN = (g["plan / tier comparison"] || 0) + (g["role comparison"] || 0) + (g["entitlement list check"] || 0) + (g["entitlement property read"] || 0);
      if (codeN) V.push(sig("the site's code compares a plan, role or entitlement (" + codeN + " place(s))", false, "code", null));
    }
    V.push(sig(stateText(W) + "'s page never requested \"" + op.method + " " + op.template + "\", which " + stateText(E) + " used", false, "absence:" + W.label, ref0));
    if (lockedUi(W)) V.push(sig("the page shows an offer or a locked control to " + stateText(W), false, "dom:" + W.label, null));
    const votes = {};
    opVotes(votes, op.per.get(E.label), "net:");
    for (const f of negW) for (const k of f.classes) addVote(votes, k, 3, "field:" + (f.refs[0] || {}).id, "\"" + f.path + "\" said no");
    for (const d of diff) for (const k of d.a.classes) addVote(votes, k, 2, "field:" + (d.a.refs[0] || {}).id, "\"" + d.a.path + "\" differs");
    // An explicit trial state in the deciding field ("expired", "trialing")
    // is the strongest sign of a trial wall.
    for (const d of diff) if (Array.from(d.a.values).concat(Array.from(d.b.values)).some((v) => /^"(trial|trialing|expired|lapsed|past_due)"$/.test(v))) addVote(votes, "trial", 4, "value:" + (d.a.refs[0] || {}).id, "\"" + d.a.path + "\" names a trial state");
    // The other fields of the deciding responses: each class once per response.
    const diffOps = new Set(diff.map((d) => d.a.op).filter(Boolean));
    for (const c of W.calls.filter((x) => diffOps.has(x.template))) for (const k of new Set(c.fields.flatMap((f) => f.classes))) if (k !== "attribute" && k !== "verdict" && k !== "counter") addVote(votes, k, 1, "shape:" + c.ref.id, "the answer of " + c.template + " has " + k + " fields");
    for (const k of ctaClassesOf(W)) addVote(votes, k, 1, "dom:" + W.label, "the page offers a " + k + " option");
    const quotaCalls = W.calls.concat(E.calls).filter((c) => c.fields.some((f) => f.classes.includes("quota")));
    const type = decideType(votes, { apiSignals: apiSignalsOf((op.per.get(E.label) || []).concat(quotaCalls)) });
    if (type.login || !type.type) continue;
    gates.push({ kind: "op", resource: { kind: "operation", template: op.template, method: op.method, plain: "\"" + op.method + " " + op.template + "\"" }, walled: nonUsers.map((s) => s.label), entitled: users.map((s) => s.label), primaryWalled: W.label,
      verdict: { id: verdict, signals: V, label: labelOf(V), reason: null, settle: verdict === "client-entitlement" ? "Whether the server would also refuse it is not tested (the tool never sends requests the page did not make)." : null }, guestAccess: null, type, decisions: [], strength: 2 });
    seenTypes.add(type.type);
  }
  // 3) Decisions without a separate feature call (locked AI models, ...).
  if (sessions.length >= 1) {
    const withFields = states.filter((s) => s.kind === "session" || s.calls.length);
    for (const W of withFields) {
      const wf = fieldsBy.get(W.label);
      for (const E of withFields) {
        if (E === W) continue;
        const diff = differing(wf, fieldsBy.get(E.label)).filter((d) => d.a.classes.includes("verdict") && d.a.neg && !d.b.neg);
        if (!diff.length) continue;
        const votes = {};
        for (const d of diff) for (const k of d.a.classes) addVote(votes, k, 2, "field:" + (d.a.refs[0] || {}).id, "\"" + d.a.path + "\" differs");
        for (const k of ctaClassesOf(W)) addVote(votes, k, 1, "dom:" + W.label, "the page offers a " + k + " option");
        const opsOfW = W.calls.filter((c) => diff.some((d) => d.a.op === c.template));
        opVotes(votes, opsOfW);
        for (const c of W.calls) for (const k of c.postClasses) addVote(votes, k, 2, "req:" + c.ref.id, "a request names \"" + k + "\"");
        const type = decideType(votes, { apiSignals: apiSignalsOf(opsOfW) });
        if (!type.type || seenTypes.has(type.type)) continue;
        const d = diff[0];
        const V = [sig("the site's server marked something as not available for " + stateText(W) + " (\"" + d.a.path + "\" in " + d.a.method + " " + d.a.op + ")", true, "field:" + (d.a.refs[0] || {}).id, d.a.refs[0]),
          sig("the same field was open for " + stateText(E), true, "field:" + (d.b.refs[0] || {}).id, d.b.refs[0])];
        if (lockedUi(W)) V.push(sig("the page shows locked controls or an offer to " + stateText(W), false, "dom:" + W.label, null));
        gates.push({ kind: "decision", resource: { kind: "decision", template: d.a.op, method: d.a.method, plain: "what \"" + d.a.op + "\" marks as locked" }, walled: [W.label], entitled: [E.label], primaryWalled: W.label,
          verdict: { id: "server-decision", signals: V, label: labelOf(V), reason: null, settle: "Whether the server also refuses a locked item when asked is not tested (the tool never sends requests the page did not make)." }, guestAccess: null, type, decisions: [], strength: 1 });
        seenTypes.add(type.type);
      }
    }
  }
  return { gates, identity };
}

// ---------------------------------------------------------- login gate
// A state sent to the login page while a saved login opens the page: the
// page needs a login. By the site's server (an HTTP redirect, or the
// server refusing the guest's requests) or by the page following the
// site's answer about who is logged in.
const IDENTITY_CALL = /(bootstrap|session|(^|\/)me(\/|$)|account|user|profile|auth|whoami|identity|app_?start|init)/i;
function loginGate(obs) {
  const sent = obs.states.filter((s) => s.loginRedirect && !s.challenged);
  if (!sent.length) return null;
  const W = sent.find((s) => s.kind === "guest") || sent[0];
  const entitled = obs.states.filter((s) => s.kind === "session" && !s.loginRedirect && !s.challenged && s.loggedIn !== "logged-out");
  const lr = W.loginRedirect;
  const V = [];
  V.push(sig(stateText(W) + " was sent to the login page" + (lr.how === "server" ? " by the site's server (status " + lr.status + ")" : " by the page itself"), true, "landing:" + W.label, lr.ref));
  const refused = W.calls.filter((c) => c.firstParty !== false && (c.status === 401 || c.status === 403) && !c.challenge);
  if (refused.length) V.push(sig("the site's server refused " + stateText(W) + "'s request " + quote(refused[0].method + " " + refused[0].template) + " (" + (refused[0].status === 401 ? "asked to log in" : "refused") + ")", true, "net:" + refused[0].ref.id, refused[0].ref));
  const idCall = W.calls.find((c) => c.firstParty !== false && c.status >= 200 && c.status < 300 && IDENTITY_CALL.test(c.template));
  if (entitled.length) V.push(sig("with " + stateText(entitled[0]) + " the same address opened " + (entitled[0].landed && entitled[0].landed !== "other" ? "the " + entitled[0].landed + " page" : "normally"), true, "compare:" + entitled[0].label, entitled[0].loads[0] && entitled[0].loads[0].doc ? entitled[0].loads[0].doc.ref : null));
  let verdict, reason = null, settle = null;
  if (lr.how === "server" || refused.length) verdict = "server-denial";
  else {
    verdict = "server-decision";
    if (idCall) V.push(sig("the page asked the site who is logged in (" + quote(idCall.method + " " + idCall.template) + ") before it moved to the login page", false, "net:" + idCall.ref.id, idCall.ref));
    reason = "The page moved a guest to the login page itself; whether the site's server would also refuse a guest is not tested (the tool never sends requests the page did not make).";
    settle = "Nothing more to do: the login is the way in; the upgrade path for an account is mapped in the paywall flow.";
  }
  const label = verdict === "server-decision" ? (labelOf(V) === "CONFIRMED" ? "INFERRED" : labelOf(V)) : labelOf(V);
  return {
    kind: "login", resource: { kind: "page", template: obs.target ? obs.target.path : null, plain: obs.upgradePage ? "the upgrade page" : "the page" },
    walled: sent.map((s) => s.label), entitled: entitled.map((s) => s.label), primaryWalled: W.label,
    verdict: { id: verdict, signals: V, label, reason, settle }, guestAccess: "no", identityCall: idCall || null,
    type: { type: null, label: "CONFIRMED", why: ["sent to the login page"], login: true }, strength: obs.upgradePage ? 4.6 : 3,
  };
}

// ---------------------------------------------------------------- main
function decide(obs) {
  const risk = riskOf(obs);
  const challengedLabels = new Set(risk.filter((r) => r.kind === "bot-challenge").map((r) => r.state));
  const usable = obs.states.filter((s) => !challengedLabels.has(s.label));
  const variance = [];
  for (const s of usable) { const v = varianceOf(s); if (v) variance.push(v); }
  const varLabels = new Set(variance.map((v) => v.state));
  const gates = [];
  const lg = loginGate(obs);
  if (lg) gates.push(lg);
  const pg = pageGate(obs, varLabels);
  if (pg) gates.push(pg);
  const og = opGates(obs, new Set());
  const dv = obs.delivery && obs.delivery.apis && obs.delivery.apis[0] ? obs.delivery.apis[0].endpoint : null;
  gates.push(...og.gates.filter((g) => !(pg && dv && g.resource && matchesDelivery({ method: g.resource.method, template: g.resource.template }, dv))));
  // Variance replaces a page gate built from the same state's loads.
  for (const v of variance) gates.unshift({ kind: "variance", resource: { kind: "page-text", template: obs.target ? obs.target.path : null, plain: "what the page shows" }, walled: [v.state], entitled: [], primaryWalled: v.state,
    verdict: { id: "variance", signals: v.signals, label: v.label, reason: null, settle: v.label === "CONFIRMED" ? null : "More visits would show whether the change follows an experiment, region or cache." }, guestAccess: "partly", type: { type: null, label: "UNKNOWN", why: [] }, cause: v.cause, strength: 4 });
  // The page itself was a challenge for every state: risk control is the answer.
  const allChallenged = obs.states.length && obs.states.every((s) => challengedLabels.has(s.label));
  const blocking = risk.filter((r) => r.kind !== "crawler-check");
  if (allChallenged || (!gates.length && blocking.length)) {
    const r = blocking[0];
    gates.unshift({ kind: "risk", resource: { kind: "page", template: obs.target ? obs.target.path : null, plain: "the page" }, walled: obs.states.map((s) => s.label), entitled: [], primaryWalled: obs.states[0] ? obs.states[0].label : null,
      verdict: { id: "risk-control", signals: r ? r.signals : [], label: r ? r.label : "UNKNOWN", reason: "What we saw was bot protection or rate limiting, not the paywall: the real page was not observed.", settle: "Scan again later from a normal connection; the tool never solves challenges." }, guestAccess: "unknown", type: { type: null, label: "UNKNOWN", why: [] }, strength: 5 });
  }
  // Primary: risk (if nothing else), variance, the page gate on article
  // sites, else the strongest operation gate.
  gates.sort((a, b) => (b.strength || (a.kind === "page" ? 3.5 : 0)) - (a.strength || (b.kind === "page" ? 3.5 : 0)));
  const rank = (g) => (g.kind === "risk" ? 6 : g.kind === "variance" ? 5 : g.kind === "page" ? (obs.article.likely ? 4.5 : 2.5) : g.kind === "login" ? g.strength : g.strength || 1);
  gates.sort((a, b) => rank(b) - rank(a));
  return { risk, variance, gates, identity: og.identity };
}

module.exports = { decide, riskOf, varianceOf, pageGate, loginGate, opGates, decideType, labelOf, verdictNegative, counterExhausted, differing, decisionFields, textWalled, VERDICTS, typeInfo };
