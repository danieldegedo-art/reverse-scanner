"use strict";

// Gate narration (pure): the 8-stage lifecycle of each gate, the one-screen
// answer card, what could not be checked, hidden endpoints and the one next
// step. Plain language in `plain`; technical detail only in `expert`.
// Field NAMES are named; values never, except the closed plan / role /
// status words the publication policy allows (free, pro, viewer, expired...).

const { VERDICTS, GATE_TYPES } = require("../gate-vocab");
const { decisionFields } = require("./rules");

const typeName = (id) => (GATE_TYPES.find((t) => t.id === id) || {}).name || null;
const pct = (r) => Math.round((r || 0) * 100) + "%";
const quote = (s) => "\"" + s + "\"";
// Status codes in plain words (the number stays in the expert detail).
const STATUS_PLAIN = { 400: "a bad request", 401: "asked to log in", 402: "payment required", 403: "refused", 404: "not found", 409: "a conflict", 410: "gone", 429: "too many requests" };
const statusPlain = (n) => STATUS_PLAIN[n] || (n >= 500 ? "a server error" : n >= 400 ? "an error" : n >= 300 ? "a redirect" : "a normal answer");
const listText = (xs, n) => { const a = xs.slice(0, n || 4); return a.length <= 1 ? a.join("") : a.slice(0, -1).join(", ") + " and " + a[a.length - 1]; };
const stateOf = (obs, label) => obs.states.find((s) => s.label === label) || null;
function who(s) { if (!s) return "this state"; return s.kind === "guest" ? "a guest" : "your account " + quote(s.name || s.label); }
function Who(s) { const w = who(s); return w.charAt(0).toUpperCase() + w.slice(1); }

const CTA_PLAIN = { subscribe: "Subscribe", upgrade: "Upgrade", trial: "Start a free trial", credits: "Buy credits", seats: "Add seats", access: "Ask an admin for access", sales: "Contact sales", pricing: "See plans and pricing", register: "Create a free account", checkout: "Checkout" };
const UPGRADE_CODE = /(billing|checkout|subscri|upgrade|plan|pricing|premium|credit|seat|licen|trial|purchase|payment|invoice|entitle|unlock)/i;
const GATE_CODE = /(billing|checkout|subscri|entitle|plan|pricing|premium|credit|quota|usage|seat|member|role|permission|admin|trial|upgrade|unlock|access|paywall|meter|model|licen|invite|export|limit)/i;
const WORKSPACE = /\/(workspaces?|orgs?|organizations?|teams?|projects?|accounts?)\/\{/i;
const ENUM_SHOWN = /^(free|basic|plus|pro|premium|standard|business|enterprise|team|starter|growth|unlimited|paid|subscriber|registered|anonymous|guest|trial|trialing|expired|active|inactive|past_due|canceled|cancelled|unpaid|paused|lapsed|viewer|editor|admin|owner|member)$/;

// ------------------------------------------------------------ identity
function identityOf(obs, s, gate) {
  if (!s) return null;
  const fields = Array.from(decisionFields(s).values()).filter((f) => f.classes.includes("attribute"));
  const facts = [];
  for (const f of fields) {
    const vals = Array.from(f.values).map((v) => { try { return JSON.parse(v); } catch (e) { return null; } }).filter((v) => typeof v === "string" && ENUM_SHOWN.test(v));
    if (vals.length === 1 && facts.length < 3) facts.push(f.path + " = " + vals[0]);
  }
  const calls = s.calls.filter((c) => c.firstParty !== false);
  const key = gate && gate.resource && gate.resource.template ? calls.find((c) => c.template === gate.resource.template) : null;
  const c = key || calls.find((x) => x.cookiesSent.length || x.authHeaders.length) || null;
  const docCookies = [];
  const how = c ? (c.authHeaders.length ? "a sign-in key the page sends with each request" : c.cookiesSent.length ? "cookies (" + listText(c.cookiesSent.map(quote), 4) + ")" : null) : null;
  return {
    state: s.label, kind: s.kind, name: s.name, loggedIn: s.loggedIn,
    plan: facts, workspace: calls.some((x) => WORKSPACE.test(x.template)),
    how: how || (docCookies.length ? "cookies" : null),
    plain: s.kind === "guest" ? "A guest: no login." : who(s).replace(/^your/, "Your") + (s.loggedIn === "logged-in" ? ", logged in" : s.loggedIn === "logged-out" ? ", which looked logged out" : ", login not confirmed") + (facts.length ? "; the site lists " + facts.map((x) => quote(x)).join(", ") : "") + (calls.some((x) => WORKSPACE.test(x.template)) ? "; inside a workspace" : "") + (how ? "; the site recognizes it by " + how : "") + ".",
  };
}

// ---------------------------------------------------------- lifecycle
function stage(n, key, title, status, plain, expert, evidence) { return { n, key, title, status, plain, expert: expert || null, evidence: (evidence || []).filter(Boolean).slice(0, 4) }; }

const LANDED_PLAIN = { upgrade: "the upgrade page", plans: "a plans page", checkout: "a checkout page", billing: "a billing page", subscribe: "a subscription page", login: "the login page" };
const landedText = (s) => (s && s.landed && LANDED_PLAIN[s.landed]) || "the page";

// The login gate: a guest is sent to the login page; a saved login opens it.
function loginLifecycle(obs, gate) {
  const W = stateOf(obs, gate.primaryWalled);
  const E = (gate.entitled || []).map((l) => stateOf(obs, l)).filter(Boolean)[0] || null;
  const V = gate.verdict || {};
  const lr = (W && W.loginRedirect) || {};
  const byServer = lr.how === "server";
  const out = [];
  const docRef = (s) => (s && s.loads[0] && s.loads[0].doc ? s.loads[0].doc.ref : null);
  out.push(stage(1, "entry", "Entry", "observed", "For " + who(W) + ", the page " + (byServer ? "was redirected by the site to the login page" : "opened and then moved itself to the login page") + "." + (E ? " For " + who(E) + ", it opened " + landedText(E) + "." : ""), W.label + ": landed on login (" + (byServer ? "HTTP " + lr.status : lr.reason || "in-page navigation") + ")" + (E ? "; " + E.label + ": landed " + (E.landed || "page") : ""), [lr.ref, docRef(E)]));
  const ids = [W, E].filter(Boolean).map((s) => identityOf(obs, s, gate));
  out.push(stage(2, "identity", "Identity", "observed", ids.map((x) => x.plain).join(" "), ids.map((x) => x.state + ": " + x.kind + ", login " + x.loggedIn).join("; "), []));
  const ic = gate.identityCall;
  out.push(stage(3, "request", "Request", ic ? "observed" : "partly observed", ic ? "The page asks the site who is logged in with " + quote(ic.method + " " + ic.template) + "." : byServer ? "The page itself is the request: the site answers it with a redirect." : "Not determined which request tells the page who is logged in.", ic ? ic.method + " " + ic.template : null, ic ? [ic.ref] : []));
  out.push(stage(4, "decision", "Decision", "observed", V.id === "server-denial" ? "The site's server decides: it does not serve this page to someone who is not logged in" + (byServer ? " and sends them to the login page." : " and refuses their requests.") : "The site's server says who is logged in, and the page sends anyone who is not to the login page.", V.signals ? V.signals.map((x) => x.text).join("; ") : null, V.signals ? V.signals.map((x) => x.ref) : []));
  const rows = [];
  for (const l of gate.walled || []) { const s = stateOf(obs, l); if (s) rows.push(Who(s) + ": sent to the login page."); }
  for (const l of gate.entitled || []) { const s = stateOf(obs, l); if (s) rows.push(Who(s) + ": " + landedText(s) + " opened."); }
  out.push(stage(5, "outcome", "Outcome", "observed", rows.join(" "), "guest access: no", []));
  out.push(stage(6, "wall", "Wall UI", "observed", "The login page" + (W.finalUrl ? " (" + W.finalUrl.replace(/\?.*$/, "") + ")" : "") + " instead of the page.", W.finalUrl || null, [lr.ref]));
  const fp = upgradePathText(obs.flow);
  out.push(stage(7, "upgrade", "Upgrade path", fp ? "observed" : "partly observed", "Logging in is the way in." + (fp ? " " + fp.text : obs.upgradePage ? " This address is itself part of the upgrade path; see the paywall flow." : ""), null, fp ? fp.evidence : []));
  out.push(stage(8, "restored", "Restored access", E ? "observed" : "not observed", E ? "After logging in the page opens: " + who(E) + " reached " + landedText(E) + "." : "Not observed: no saved login opened the page.", E ? E.label + " landed " + (E.landed || "page") : null, [docRef(E)]));
  return out;
}

function lifecycle(obs, gate) {
  if (gate.kind === "login") return loginLifecycle(obs, gate);
  const W = stateOf(obs, gate.primaryWalled);
  const E = (gate.entitled || []).map((l) => stateOf(obs, l)).filter(Boolean)[0] || null;
  const V = gate.verdict || {};
  const out = [];
  // 1 Entry.
  {
    const rows = [W, E].filter(Boolean).map((s) => {
      const l = s.loads[0] || {};
      const d = l.doc;
      if (s.challenged) return { s, plain: "a bot check appeared instead of the page", d };
      if (!d) return { s, plain: "the page did not load", d };
      return { s, plain: "the page opened" + (d.status && d.status >= 300 ? " (the site answered: " + statusPlain(d.status) + ")" : "") + (s.redirects ? " after " + s.redirects + " redirect(s)" : " directly"), d };
    });
    const consent = (obs.vendors || []).filter((v) => /consent|cmp/i.test(v.kind)).map((v) => v.name);
    out.push(stage(1, "entry", "Entry", rows.length ? "observed" : "not observed",
      rows.length ? rows.map((r) => "For " + who(r.s) + ", " + r.plain).join(". ") + "." + (consent.length ? " A consent banner was present (" + listText(consent, 2) + ")." : "") : "Not observed: no state loaded the page.",
      rows.map((r) => r.s.label + ": main document " + (r.d ? r.d.status : "none") + ", redirects " + (r.s.redirects || 0) + (r.s.challenged ? ", challenge page" : "")).join("; "),
      rows.map((r) => r.d && r.d.ref)));
  }
  // 2 Identity.
  {
    const ids = [W, E].filter(Boolean).map((s) => identityOf(obs, s, gate));
    out.push(stage(2, "identity", "Identity", ids.length ? "observed" : "not observed", ids.map((x) => x.plain).join(" "), ids.map((x) => x.state + ": " + x.kind + ", login " + x.loggedIn + (x.plan.length ? ", " + x.plan.join(", ") : "") + (x.how ? ", keyed by " + x.how : "")).join("; "), []));
  }
  // 3 Request.
  {
    let plain, expert, ev = [], status = "observed";
    if (gate.kind === "page" || gate.kind === "variance") {
      const dv = obs.delivery || {};
      if (dv.value && /main HTML document/.test(dv.value)) { plain = "The text arrives with the page itself."; expert = "content delivered in the main document " + (obs.target ? obs.target.path : ""); }
      else if (dv.apis && dv.apis[0]) { plain = "The text is loaded separately, from " + quote(dv.apis[0].endpoint.replace(/^\S+ [^/]+/, "")) + "."; expert = "content delivered by " + dv.apis[0].endpoint; ev.push(dv.apis[0].ref); }
      else { plain = "Where the text comes from could not be pinned to one request" + (dv.reason ? " (" + dv.reason + ")" : "") + "."; status = "partly observed"; expert = dv.value || dv.reason || "delivery not attributed"; }
    } else if (gate.kind === "risk") { plain = "Not observed: bot protection answered instead of the site."; status = "not observed"; }
    else { plain = "The feature uses the request " + quote((gate.resource.method || "") + " " + gate.resource.template) + "."; expert = gate.resource.method + " " + gate.resource.template; if (gate.deniedCall) ev.push(gate.deniedCall.ref); }
    out.push(stage(3, "request", "Request", status, plain, expert, ev));
  }
  // 4 Decision.
  out.push(decisionStage(obs, gate, W));
  // 5 Outcome.
  {
    const rows = [];
    for (const l of gate.walled || []) { const s = stateOf(obs, l); if (s) rows.push(Who(s) + ": " + outcomeText(obs, gate, s, false)); }
    for (const l of gate.entitled || []) { const s = stateOf(obs, l); if (s) rows.push(Who(s) + ": " + outcomeText(obs, gate, s, true)); }
    out.push(stage(5, "outcome", "Outcome", rows.length ? "observed" : "not observed", rows.length ? rows.join(" ") : "Not observed.", gate.guestAccess ? "guest access: " + gate.guestAccess : null, V.signals ? V.signals.filter((x) => /^net:|^overlap:/.test(x.src)).map((x) => x.ref) : []));
  }
  // 6 Wall UI.
  out.push(wallStage(obs, gate, W));
  // 7 Upgrade path.
  out.push(upgradeStage(obs, gate, W));
  // 8 Restored access.
  out.push(restoredStage(obs, gate, W, E));
  return out;
}

function outcomeText(obs, gate, s, entitled) {
  if (gate.kind === "page" || gate.kind === "variance") {
    const l = entitled ? s.loads[0] : (s.loads.find((x) => x.wall) || s.loads[0]);
    if (!l) return "not observed.";
    if (entitled) return "full access" + (l.visibleRatio != null ? " (" + pct(l.visibleRatio) + " of the text shown)" : "") + ", no wall.";
    const shown = l.visibleRatio != null ? pct(l.visibleRatio) + " of the text shown" : (l.words ? (l.words.VISIBLE || 0) + " words shown" : "");
    if (gate.verdict.id === "ui-only") return "the full text arrived, then the page covered it" + (shown ? " (" + shown + ")" : "") + ".";
    if (gate.verdict.id === "server-denial") return (gate.guestAccess === "partly" ? "part of the text" : "a preview only") + (shown ? " (" + shown + ")" : "") + ".";
    return (l.wall ? "the wall appeared" : "no wall") + (shown ? " (" + shown + ")" : "") + ".";
  }
  const calls = s.calls.filter((c) => c.template === gate.resource.template);
  if (!calls.length) return entitled ? "not used by this page." : "the page never asked for it" + (gate.verdict.id === "server-decision" || gate.verdict.id === "client-entitlement" ? " (it was already marked as not available)" : "") + ".";
  const c = calls.find((x) => x.cell !== "allow") || calls[0];
  if (c.cell === "allow") return "allowed.";
  return "refused (" + statusPlain(c.status) + (c.errClasses.length ? "; the error is about " + c.errClasses.join(" / ") : "") + ").";
}

function decisionStage(obs, gate, W) {
  const V = gate.verdict || {};
  let where = null, plain, expert, ev = [], status = "observed", inputs = [], outputs = [];
  if (gate.kind === "risk") return stage(4, "decision", "Decision", "not observed", "Not observed: the check was blocked before the site's own decision.", null, []);
  if (gate.kind === "variance") return stage(4, "decision", "Decision", "partly observed", "What decides the version shown is " + gate.cause + ", not who you are.", gate.verdict.signals.map((s) => s.text).join("; "), gate.verdict.signals.map((s) => s.ref));
  const edge = (obs.edgeSignals || []).filter((x) => !W || x.pass === W.label);
  if (gate.kind === "page") {
    const dec = (gate.decisions || [])[0] || null;
    if (dec) {
      where = "server"; outputs = dec.fields.filter((f) => f.classes.some((k) => k !== "attribute") || f.classes.includes("plan")).map((f) => f.path).slice(0, 6); inputs = dec.cookiesSent.concat(dec.authHeaders).slice(0, 6);
      plain = "The site's server decides when the page asks " + quote(dec.method + " " + dec.template) + (dec.vendor ? " (" + dec.vendor + ")" : "") + "; the answer's " + listText(outputs.map(quote), 3) + " decide" + (outputs.length === 1 ? "s" : "") + ".";
      ev.push(dec.ref);
    } else if ((gate.clientIn || []).length) {
      where = "client"; const x = gate.clientIn[0]; outputs = gate.clientIn.map((c) => c.path).slice(0, 6);
      plain = "The page decides by itself, from " + quote(x.path) + " that it keeps in " + x.where + "."; ev.push(x.ref);
    } else if (edge.length) { where = "edge"; plain = "A layer in front of the site's server decides which version of the page to send (" + quote(edge[0].signal) + ")."; ev.push(edge[0].ref); }
    else if (V.id === "server-denial") { where = "server"; const d = W && W.loads[0] && W.loads[0].doc; plain = "The site's server decides while building the page: it sends a preview to " + who(W) + "."; if (d) ev.push(d.ref); status = "partly observed"; inputs = W ? (W.calls[0] ? W.calls[0].cookiesSent : []) : []; }
    else { plain = "Not determined: no request or stored value that decides access was seen."; status = "not observed"; }
  } else if (V.id === "server-denial") {
    const c = gate.deniedCall;
    where = "server"; inputs = c ? c.cookiesSent.concat(c.authHeaders, c.postKeys).slice(0, 8) : []; outputs = c ? ["status " + c.status].concat(c.errClasses.map((k) => "error class " + k)) : [];
    plain = "The site's server decides when it receives " + quote(gate.resource.method + " " + gate.resource.template) + (c && c.errClasses.length ? "; it refuses with an error about " + c.errClasses.join(" / ") : "") + ".";
    if (c) ev.push(c.ref);
  } else {
    const fsig = (V.signals || []).find((s) => s.src.startsWith("field:"));
    where = V.id === "client-entitlement" ? "client" : "server";
    const m = fsig ? /"([^"]+)"/.exec(fsig.text) : null;
    outputs = m ? [m[1]] : [];
    plain = V.id === "client-entitlement" ? "The page decides by itself from " + (m ? quote(m[1]) : "a value it holds") + "; the site's server was not asked." : "The site's server sends its answer in " + (m ? quote(m[1]) : "a field") + "; the page follows it.";
    if (fsig && fsig.ref) ev.push(fsig.ref);
  }
  const ex = "where: " + (where || "not determined") + (inputs.length ? "; inputs (names): " + inputs.join(", ") : "") + (outputs.length ? "; outputs (names): " + outputs.join(", ") : "");
  return Object.assign(stage(4, "decision", "Decision", status, plain, ex, ev), { where, inputs, outputs });
}

const WALL_KIND = [[/overlay/, "an overlay covers the text"], [/hidden|clipped|obscured/, "text is hidden or cut off"], [/mutation/, "the page changes itself after loading"], [/scroll locked/, "scrolling is blocked"], [/blurred/, "text is blurred"]];
function wallStage(obs, gate, W) {
  if (!W || gate.kind === "risk") return stage(6, "wall", "Wall UI", "not observed", "Not observed.", null, []);
  const l = W.loads.find((x) => x.wall) || null;
  if (l) {
    const kinds = Array.from(new Set(l.wallSignals.map((s) => (WALL_KIND.find(([re]) => re.test(s)) || [null, null])[1]).filter(Boolean)));
    let timing = l.firstWallMs != null ? "about " + l.firstWallMs + " ms after the page started" : "timing not measured";
    const dec = (gate.decisions || [])[0];
    if (dec && l.doc && l.doc.tStart && dec.tEnd && l.firstWallMs != null) { const dms = dec.tEnd - l.doc.tStart; timing += ", " + Math.max(0, l.firstWallMs - dms) + " ms after the decision arrived"; }
    if (l.removedChars) kinds.push("text is removed from the page");
    return stage(6, "wall", "Wall UI", "observed", "On visit " + l.step + " " + listText(kinds.length ? kinds : ["a wall appears"], 3) + " (" + timing + ").", l.wallSignals.join("; "), [l.doc && l.doc.ref]);
  }
  const ctas = Object.entries(W.ui.ctas || {}).filter(([, n]) => n).map(([k]) => CTA_PLAIN[k] || k);
  const lk = W.ui.locked || {};
  if (ctas.length || lk.lockMarked || lk.ariaDisabled) return stage(6, "wall", "Wall UI", "observed", "No covering wall; the page shows " + listText([lk.lockMarked ? "locked controls" : null, lk.ariaDisabled ? "disabled controls" : null].filter(Boolean).concat(ctas.length ? ["offers (" + listText(ctas, 3) + ")"] : []), 3) + " to " + who(W) + ".", "locked " + (lk.lockMarked || 0) + ", aria-disabled " + (lk.ariaDisabled || 0) + ", CTA classes " + Object.keys(W.ui.ctas || {}).join(", "), []);
  return stage(6, "wall", "Wall UI", "not observed", "No wall or locked control was seen on the page for " + who(W) + ".", null, []);
}

function upgradeOffers(obs, W) {
  const s = W || obs.states.find((x) => x.kind === "guest") || obs.states[0];
  const ctas = s ? Object.entries(s.ui.ctas || {}).filter(([, n]) => n).map(([k]) => k) : [];
  const links = s ? (s.ui.links || []).map((l) => l.path + (l.host ? " (" + l.host + ")" : "")) : [];
  const code = (obs.code.codeOnly || []).filter((o) => UPGRADE_CODE.test(o.template)).map((o) => o.method + " " + o.template);
  return { ctas, links, plans: (obs.pricing || []).map((p) => p.display), code };
}
function upgradeStage(obs, gate, W) {
  const u = upgradeOffers(obs, W);
  if (!u.ctas.length && !u.plans.length && !u.code.length && !u.links.length) return Object.assign(stage(7, "upgrade", "Upgrade path", "not observed", "Not observed: the page offered no visible way to get access, and the site's code names no upgrade request.", null, []), { offers: u });
  const parts = [];
  if (u.ctas.length) parts.push("the page offers " + listText(u.ctas.map((k) => quote(CTA_PLAIN[k] || k)), 4));
  if (u.plans.length) parts.push("plans shown: " + listText(u.plans, 4));
  if (u.code.length) parts.push("the site's code names " + u.code.length + " upgrade or billing request(s) (never sent by us)");
  return Object.assign(stage(7, "upgrade", "Upgrade path", "observed", parts.join("; ").replace(/^./, (c) => c.toUpperCase()) + ". Nothing was bought or started.", "CTA classes: " + (u.ctas.join(", ") || "none") + "; links: " + (u.links.join(", ") || "none") + "; code: " + (u.code.slice(0, 6).join(", ") || "none"), []), { offers: u });
}

function restoredStage(obs, gate, W, E) {
  if (!E) return stage(8, "restored", "Restored access", "not observed", "Not observed: none of the saved logins had access" + (obs.states.some((s) => s.kind === "session") ? "" : " (no saved login for this site)") + ".", null, []);
  const items = [];
  const ev = [];
  if (gate.kind === "page") {
    const l = E.loads[0] || {};
    items.push("the full text is shown" + (l.visibleRatio != null ? " (" + pct(l.visibleRatio) + ")" : ""));
    if (W && W.loads.some((x) => x.wall) && !E.loads.some((x) => x.wall)) items.push("the wall does not appear");
    if (l.doc) ev.push(l.doc.ref);
  } else {
    const ok = E.calls.find((c) => c.template === gate.resource.template && c.cell === "allow");
    if (ok) { items.push(quote(gate.resource.method + " " + gate.resource.template) + " succeeds"); ev.push(ok.ref); }
    if (W) {
      const wPaths = new Set(W.calls.filter((c) => c.template === gate.resource.template).flatMap((c) => c.fields.map((f) => f.path)));
      const extra = ok ? ok.fields.map((f) => f.path).filter((p) => !wPaths.has(p)).slice(0, 4) : [];
      if (extra.length) items.push("the answer gains " + listText(extra.map(quote), 4));
      const wCta = Object.entries(W.ui.ctas || {}).filter(([, n]) => n).map(([k]) => k), eCta = new Set(Object.entries(E.ui.ctas || {}).filter(([, n]) => n).map(([k]) => k));
      const gone = wCta.filter((k) => !eCta.has(k));
      if (gone.length) items.push("the " + listText(gone.map((k) => quote(CTA_PLAIN[k] || k)), 3) + " offer disappears");
      if (((W.ui.locked || {}).lockMarked || 0) > ((E.ui.locked || {}).lockMarked || 0)) items.push("fewer controls are locked");
    }
  }
  return stage(8, "restored", "Restored access", items.length ? "observed" : "partly observed", "With " + who(E) + ": " + (items.length ? listText(items, 4) : "no difference was seen") + ".", null, ev);
}

// --------------------------------------------------------- answer card
function answerCard(obs, decided, extra) {
  const x = extra || {};
  const g = decided.gates[0] || null;
  const card = [];
  const add = (key, q, a, status, evidence, how) => card.push({ key, question: q, answer: a, status: status || "UNKNOWN", how: how || null, evidence: (evidence || []).filter(Boolean).slice(0, 4) });
  const site = obs.site || "this site";
  const sessions = obs.states.filter((s) => s.kind === "session");
  const W = g ? stateOf(obs, g.primaryWalled) : null;
  // 1 Enforcement.
  if (!g) add("enforced", "Is this paywall enforced by the server, the browser, or only the page design?", "We saw no paywall or access gate on this page" + (obs.states.some((s) => s.kind === "session") ? " for a guest or your account" : " for a guest") + ".", "INFERRED", [], "No wall, refusal or locked control appeared in " + obs.states.reduce((n, s) => n + s.loads.length, 0) + " page load(s).");
  else {
    const V = g.verdict;
    const txt = {
      "server-denial": "By the site's server: it does not send " + g.resource.plain + " to " + who(W) + ".",
      "server-decision": "The site's server decides, and the page in your browser enforces that decision.",
      "client-entitlement": "By your browser: the page decides from information it already holds.",
      "ui-only": "Only by the page design: the full content reaches the browser and the page covers it.",
      "variance": "It isn't a fixed paywall: what the page shows changes with " + (g.cause || "an experiment, region or cache") + ".",
      "risk-control": "We couldn't see the paywall: the site's bot protection or rate limiting answered instead.",
    }[V.id] || "Not determined: " + (V.reason || "the evidence was not enough") + ".";
    if (g.kind === "login") {
      const E = (g.entitled || []).map((l) => stateOf(obs, l)).filter(Boolean)[0];
      const t2 = (V.id === "server-denial" ? "Login required, enforced by the site's server: " + who(W) + " is sent to the login page." : "Login required: the site's server says who is logged in, and the page sends " + who(W) + " to the login page.") + (obs.upgradePage ? " The page itself is part of the upgrade path, not content behind a wall" + (E ? ": " + who(E) + " sees " + landedText(E) : "") + " (see the paywall flow)." : "");
      add("enforced", "Is this paywall enforced by the server, the browser, or only the page design?", t2 + (V.label !== "CONFIRMED" && V.reason ? " " + V.reason : ""), V.label, V.signals.map((s) => s.ref), V.signals.slice(0, 2).map((s) => s.text).join("; "));
    } else

    add("enforced", "Is this paywall enforced by the server, the browser, or only the page design?", txt + (V.id && V.label !== "CONFIRMED" && V.reason ? " " + V.reason : ""), V.id ? V.label : "UNKNOWN", V.signals.map((s) => s.ref), V.signals.slice(0, 2).map((s) => s.text).join("; "));
  }
  // 2 Can a guest get it?
  {
    const guest = obs.states.find((s) => s.kind === "guest");
    if (!g || !guest) add("guest", "Can a guest still get the content?", !guest ? "Not checked: no guest view was scanned." : "Yes: nothing was held back from a guest.", !guest ? "UNKNOWN" : "INFERRED", []);
    else if (g.kind === "login") add("guest", "Can a guest still get the content?", "No: a guest is sent to the login page first.", g.verdict.label === "UNKNOWN" ? "INFERRED" : g.verdict.label, g.verdict.signals.slice(0, 1).map((s) => s.ref));
    else if (g.kind === "page" || g.kind === "variance") {
      const a = g.guestAccess;
      const d = g.deliveredBest;
      const ans = a === "yes" ? "Yes. The full text reaches a guest's browser" + (d ? " (in the " + d.channel + ")" : "") + "; the page only hides it."
        : a === "partly" ? (g.kind === "variance" ? "Sometimes: on some visits the full text is shown." : "Partly: about " + pct(d && d.ratio) + " of the text reaches a guest.")
        : a === "no" ? "No. A guest receives " + (d ? "at most " + pct(d.ratio) + " of the text" : "a preview only") + "." : "Not determined.";
      add("guest", "Can a guest still get the content?", ans, g.verdict.label, g.verdict.signals.filter((s) => /^overlap:|^loads:/.test(s.src)).map((s) => s.ref));
    } else if (g.kind === "risk") add("guest", "Can a guest still get the content?", "Not determined: the guest was shown a bot check, not the page.", "UNKNOWN", []);
    else {
      const gc = guest.calls.filter((c) => c.template === g.resource.template);
      const ans = gc.some((c) => c.cell === "allow") ? "Yes: a guest's request is answered normally." : gc.length ? "No: a guest's request is refused." : (guest.ui.login || guest.calls.some((c) => c.status === 401)) ? "No: a guest is asked to log in first." : "Not observed: a guest's page never used this feature.";
      add("guest", "Can a guest still get the content?", ans, gc.length || guest.ui.login ? "INFERRED" : "UNKNOWN", gc.slice(0, 1).map((c) => c.ref));
    }
  }
  // 3 What does your account unlock?
  {
    if (!sessions.length) add("unlocks", "What does your account unlock that a guest can't?", "Not determined: we had no saved login for " + site + ".", "UNKNOWN", []);
    else {
      const rows = [];
      const ev = [];
      for (const s of sessions) {
        if (s.loggedIn === "logged-out") { rows.push(quote(s.name || s.label) + " looked logged out, so it unlocked nothing we could see"); continue; }
        const items = [];
        for (const gg of decided.gates) if ((gg.entitled || []).includes(s.label)) items.push(gg.kind === "login" ? (obs.upgradePage ? "the upgrade page itself (a guest is sent to the login page)" : "the page itself (a guest is sent to the login page)") : gg.kind === "page" ? "the full text" : gg.kind === "decision" ? "items the site marks as locked for others" : "the feature behind " + quote((gg.resource.method ? gg.resource.method + " " : "") + gg.resource.template));
        const guest = obs.states.find((x) => x.kind === "guest");
        if (guest) {
          const gOk = new Set(guest.calls.filter((c) => c.cell === "allow").map((c) => c.key));
          const more = new Set(s.calls.filter((c) => c.cell === "allow" && c.firstParty !== false && !gOk.has(c.key)).map((c) => c.key));
          if (more.size) items.push(more.size + " request(s) that a guest " + (guest.calls.some((c) => more.has(c.key)) ? "is refused" : "never gets to make"));
        }
        if (items.length) { rows.push(quote(s.name || s.label) + ": " + listText(items, 3)); }
        else rows.push(quote(s.name || s.label) + ": nothing beyond what a guest gets");
      }
      add("unlocks", "What does your account unlock that a guest can't?", rows.join(". ") + ".", sessions.some((s) => s.loggedIn === "logged-in") || decided.gates.some((gg) => gg.kind === "login" && (gg.entitled || []).length) ? "INFERRED" : "UNKNOWN", ev);
    }
  }
  // 4 When does the wall appear?
  add("when", "When does the wall appear?", whenText(obs, g).text, whenText(obs, g).status, whenText(obs, g).evidence);
  // 5 What decides access?
  {
    const st = g ? (g.lifecycle || []).find((x) => x.key === "decision") : null;
    add("decides", "What decides access?", st ? st.plain : "Not determined: no gate was found.", st && st.status === "observed" ? (g.verdict.label === "CONFIRMED" ? "CONFIRMED" : "INFERRED") : "UNKNOWN", st ? st.evidence : []);
  }
  // 6 How does access come back?
  {
    const st = g ? (g.lifecycle || []).find((x) => x.key === "upgrade") : null;
    const u = upgradeOffers(obs, W);
    const offers = u.ctas.map((k) => quote(CTA_PLAIN[k] || k));
    let ans = st && st.status === "observed" ? st.plain
      : offers.length || u.plans.length ? (offers.length ? "The page offers " + listText(offers, 4) : "") + (u.plans.length ? (offers.length ? "; plans shown: " : "Plans shown: ") + listText(u.plans, 4) : "") + ". Nothing was bought or started."
      : "Not determined: the page offered no visible way to get access.";
    // The upgrade path the scan walked (./flow.js): pages, the checkout
    // request and where the payment continues.
    const fp = upgradePathText(obs.flow);
    let status = u.ctas.length ? "CONFIRMED" : u.plans.length || u.code.length ? "INFERRED" : "UNKNOWN";
    if (fp) {
      ans = (/^Not determined/.test(ans) ? "" : ans.replace(/ Nothing was bought or started\.$/, "") + " ") + (ans.includes(fp.text) ? "" : fp.text + " ") + "Nothing was bought or started.";
      ans = ans.replace(/\s+Nothing was bought/, " Nothing was bought").replace(/^\s+/, "");
      status = fp.strong && (u.ctas.length || fp.pages) ? "CONFIRMED" : status === "UNKNOWN" ? "INFERRED" : status;
    }
    add("restore", "How does access come back?", ans, status, fp ? fp.evidence : []);
  }
  // 7 Hidden.
  {
    const h = x.hidden || { total: 0, gate: [] };
    const fe = obs.flow && !obs.flow.error ? (obs.flow.endpoints || []).filter((e) => e.seen === "code-only") : null;
    if (fe && fe.length) add("hidden", "What might be hidden?", fe.length + " paywall request" + (fe.length === 1 ? " is" : "s are") + " named only in the site's code and never made by the pages, for example " + listText(fe.slice(0, 3).map((o) => quote(o.method + " " + o.template)), 3) + (h.total > fe.length ? "; " + h.total + " requests of all kinds are named only in the code" : "") + ". We list them; we never call them.", "INFERRED", []);
    else add("hidden", "What might be hidden?", h.total ? h.total + " request" + (h.total === 1 ? "" : "s") + " named in the site's own code " + (h.total === 1 ? "was" : "were") + " never made by the page" + (h.gate.length ? ", including " + listText(h.gate.slice(0, 3).map((o) => quote(o.method + " " + o.template)), 3) : "") + ". We list them; we never call them." : "Nothing: every request named in the site's code that we could read was one the page made.", "INFERRED", h.gate.flatMap((o) => o.evidence || []).slice(0, 3));
  }
  // 8 What couldn't be checked.
  {
    const items = x.couldNotCheck || [];
    add("unchecked", "What couldn't be checked, and why?", items.length ? items.map((i) => i.plain).join(" ") : "Everything planned was checked.", items.length ? "INFERRED" : "CONFIRMED", []);
  }
  return card;
}

// The walked upgrade path in one plain sentence, or null.
function upgradePathText(flow) {
  if (!flow || flow.error || !(flow.states || []).length) return null;
  const sess = flow.states.filter((s) => s.kind === "session");
  const pages = flow.states.reduce((a, s) => a + (s.steps || []).length, 0);
  const eps = flow.endpoints || [];
  const checkout = eps.find((e) => e.seen === "called" && !e.vendor && e.area === "checkout");
  const calledOwn = eps.filter((e) => e.seen === "called" && !e.vendor);
  const pricing = calledOwn.find((e) => /pric/i.test(e.template)) || calledOwn.find((e) => e.area === "plans and prices") || calledOwn.find((e) => e.area === "billing");
  const off = Array.from(new Set(flow.states.flatMap((s) => s.offsite || []).filter((o) => o.payment).map((o) => o.host)));
  const vend = (flow.services || []).map((s) => s.name);
  const parts = [];
  const landed = sess.find((s) => s.entry && s.entry.finalCls && s.entry.finalCls !== "login" && s.entry.finalCls !== "other");
  if (landed) parts.push("with your account the page leads to " + ({ upgrade: "the upgrade page", plans: "a plans page", checkout: "a checkout page", billing: "a billing page", subscribe: "a subscription page" }[landed.entry.finalCls] || "the upgrade page"));
  if (pages) parts.push(pages + " more upgrade, plan, pricing, billing or checkout page" + (pages === 1 ? " was" : "s were") + " visited");
  if (pricing) parts.push("prices come from " + quote(pricing.method + " " + pricing.template));
  if (checkout) parts.push("the checkout starts with " + quote(checkout.method + " " + checkout.template));
  if (off.length) parts.push("the payment continues at " + listText(off.map(quote), 2));
  else if (vend.length) parts.push("payment runs through " + listText(vend, 2));
  if (!parts.length) return null;
  const text = "The upgrade path: " + parts.join("; ") + ".";
  return { text, strong: !!(checkout || off.length || (pricing && vend.length)), pages, evidence: [checkout, pricing].filter(Boolean).flatMap((e) => e.evidence || []).slice(0, 3) };
}

function whenText(obs, g) {
  if (!g) return { text: "No wall appeared.", status: "INFERRED", evidence: [] };
  if (g.kind === "login") return { text: "Right away: on the first visit, before anything else is shown, a guest is sent to the login page.", status: g.verdict.label === "UNKNOWN" ? "INFERRED" : g.verdict.label, evidence: g.verdict.signals.slice(0, 1).map((s) => s.ref) };
  if (g.kind === "risk") return { text: "Not determined: the check was blocked by bot protection.", status: "UNKNOWN", evidence: [] };
  if (g.kind === "variance") return { text: "On some visits and not others: it follows " + g.cause + ".", status: g.verdict.label, evidence: g.verdict.signals.map((s) => s.ref) };
  const t = g.type && g.type.type;
  if (g.kind === "page") {
    const m = obs.meter || {};
    const rule = m.rule || {};
    const reset = rule.reset && rule.reset.window ? "; the count resets " + (rule.reset.window === "never (until site data is cleared)" ? "only when the browser's site data is cleared" : "after " + rule.reset.window.replace(/^about /, "about ")) : "";
    const W = stateOf(obs, g.primaryWalled);
    const first = W ? W.loads.find((l) => l.wall) : null;
    if (first && first.step === 1) return { text: "On the first visit" + (W.kind === "guest" ? " as a guest" : "") + ".", status: W.loads.length > 1 ? "CONFIRMED" : "INFERRED", evidence: [first.doc && first.doc.ref] };
    if (first) return { text: "After " + (first.step - 1) + " free article view" + (first.step - 1 === 1 ? "" : "s") + reset + ".", status: rule.limit && rule.limit.status === "CONFIRMED" ? "CONFIRMED" : "INFERRED", evidence: [first.doc && first.doc.ref] };
    return { text: "Not determined: no wall appeared within " + (W ? W.loads.length : 0) + " visit(s).", status: "UNKNOWN", evidence: [] };
  }
  const by = { credit: "When the credits run out.", "usage-quota": "When the plan's usage allowance is used up.", "api-quota": "When the plan's allowance for automated access is used up.", seat: "When the team has no free seat for this account.", "workspace-role": "When your role in the workspace doesn't allow the action.", "trial-expiry": "When the free trial has ended.", "ai-model": "When choosing an AI model your plan doesn't include.", "plan-feature": "On a specific feature that needs a different plan.", "metered-article": "When the free-article limit is reached." }[t];
  return { text: by || "On a specific feature.", status: g.type.label === "CONFIRMED" ? "CONFIRMED" : "INFERRED", evidence: (g.verdict.signals || []).map((s) => s.ref).slice(0, 2) };
}

// --------------------------------------------- could not check / next
function couldNotCheck(obs, decided, ctx) {
  const c = ctx || {};
  const out = [];
  const add = (key, plain) => { if (!out.some((x) => x.key === key)) out.push({ key, plain }); };
  const site = obs.site || "this site";
  const sessions = obs.states.filter((s) => s.kind === "session");
  if (!sessions.length) add("no-session", "What an account unlocks: we had no saved login for " + site + ".");
  for (const s of sessions) if (s.loggedIn === "logged-out") add("expired:" + s.label, "Your saved login " + quote(s.name || s.label) + " looked logged out, so it may have expired.");
  const g = decided.gates[0];
  if (g && g.kind !== "risk" && g.kind !== "variance" && !(g.entitled || []).length && sessions.length) add("no-entitled", "What restores access: none of the saved logins had access, so we couldn't see what paying changes.");
  for (const r of decided.risk) if (r.kind === "bot-challenge") add("challenge:" + r.state, "The page as " + who(stateOf(obs, r.state)) + " sees it: the site's bot protection showed a challenge instead.");
  if ((obs.coverageGaps || []).length && g && g.verdict && g.verdict.id === "server-denial") add("gaps", "Whether any channel leaks the text: some responses were too large or did not load fully, so a leak cannot be ruled out.");
  if (g && g.kind === "page") {
    const W = stateOf(obs, g.primaryWalled);
    const m = obs.meter || {};
    if (m.rule && m.rule.reset && m.rule.reset.status === "UNKNOWN" && W && W.loads.some((l) => l.wall) && W.loads[0] && !W.loads[0].wall) add("reset", "When the free-article count resets: the site did not show it.");
  }
  if (!g && obs.states.some((s) => s.kind === "guest")) { const guest = obs.states.find((s) => s.kind === "guest"); add("no-wall", "A wall after more visits: we loaded the page " + guest.loads.length + " time(s) as a guest and none showed a wall."); }
  if (g && g.verdict && !g.verdict.id) add("verdict", "Where the gate is enforced: " + (g.verdict.reason || "the evidence was not enough") + ".");
  if (g && g.verdict && g.verdict.id === "client-entitlement") add("server-check", "Whether the site's server would also refuse the request: the tool never sends requests the page did not make.");
  // Coverage: code that could not be read, linked upgrade pages not opened.
  const cov = obs.flow && obs.flow.coverage;
  if (cov && cov.code && cov.code.unread) add("code-unread", cov.code.unread + " of the site's " + cov.code.found + " code files could not be read (" + Object.keys(cov.code.unreadWhy || {}).join("; ") + "), so they may name more paywall requests.");
  if (cov && cov.pages && cov.pages.ran && ((cov.pages.notVisited || {}).cap || (cov.pages.notVisited || {}).depth)) add("pages-unvisited", ((cov.pages.notVisited.cap || 0) + (cov.pages.notVisited.depth || 0)) + " linked upgrade page(s) were not opened (the page limit or more than two links deep).");
  for (const x of c.checks || []) {
    if (x.ran === false && x.why && !/^(not part of this scan|the site's code referenced none)$/.test(x.why)) add("check:" + x.id, x.name + ": " + x.why + ".");
    else if (x.ran && x.ok === false) add("check:" + x.id, x.name + ": " + (x.detail || "it failed") + ".");
  }
  return out;
}

function nextStep(obs, decided, notes) {
  const site = obs.site || "this site";
  const sessions = obs.states.filter((s) => s.kind === "session");
  const expired = sessions.find((s) => s.loggedIn === "logged-out");
  const g = decided.gates[0];
  if (expired) return { kind: "login-again", session: expired.label, plain: "Log in again to " + site + ": your saved login " + quote(expired.name || expired.label) + " has expired." };
  if (g && g.kind === "risk") return { kind: "retry-later", plain: "Try again later: the site's bot protection blocked this check (we never solve or get around it)." };
  if (!sessions.length) return { kind: "add-session", plain: "Add a logged-in session for " + site + " to see what an account unlocks." };
  if (g && g.kind !== "variance" && !(g.entitled || []).length) return { kind: "add-paid-session", plain: "Add a paid session for " + site + " to see what it unlocks." };
  // An upgrade page: the steps that need a click (choosing a plan, opening
  // the payment form) are only seen in a walk-through by the operator.
  if (obs.upgradePage && sessions.some((s) => s.loggedIn !== "logged-out" && !s.loginRedirect)) return { kind: "record-upgrade", plain: "Walk through the upgrade yourself (choose a plan, open the payment form) so the steps that need a click are recorded too. Nothing is bought: payments are blocked the whole time." };
  const up = g ? (g.lifecycle || []).find((s) => s.key === "upgrade") : null;
  if (g && up && up.status !== "observed") return { kind: "record-upgrade", plain: "Walk through the upgrade page yourself, so we can map how access comes back (nothing is bought; payments are blocked)." };
  if (g && g.kind === "variance") return { kind: "rescan", plain: "Scan again later: the page changes between visits, and more visits will show the pattern." };
  if (!g) return { kind: "other-page", plain: "Paste a page that shows a wall (an article, feature or checkout page) to map its gate." };
  return { kind: "rescan-later", plain: "Scan again after the site changes; the report will show what moved." };
}

function hiddenEndpoints(obs) {
  const all = obs.code.codeOnly || [];
  const gate = all.filter((o) => GATE_CODE.test(o.template));
  return { total: all.length, gate: gate.slice(0, 20), other: all.length - gate.length, sample: all.filter((o) => !GATE_CODE.test(o.template)).slice(0, 10).map((o) => o.method + " " + o.template) };
}

module.exports = { upgradePathText, statusPlain, lifecycle, answerCard, couldNotCheck, nextStep, hiddenEndpoints, identityOf, upgradeOffers, whenText, typeName, VERDICTS };
