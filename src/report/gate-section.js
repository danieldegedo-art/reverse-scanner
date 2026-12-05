"use strict";

// The front of every report, in plain language (facts.gate):
//   THE ANSWER                     the one-screen answer card, each claim labelled
//                                  and linked to its evidence (E-numbers)
//   HOW THE GATE WORKS, STEP BY STEP   the 8-stage lifecycle of each gate
//   THE PAYWALL FLOW               the upgrade path per state, page by page,
//                                  with the paywall requests each page made
//   WHAT THIS SCAN DID             who was scanned, how many loads and why it
//                                  stopped, every extra check, how much was
//                                  covered (with numbers), what is never done
//   NEXT STEP                      one suggested next step
// Technical terms appear only in the expert sections; the GLOSSARY at the end
// explains each one.

const { flowPlain, coveragePlain } = require("../analyzers/gate/flow");

const LABEL = { CONFIRMED: "Confirmed", INFERRED: "Likely", UNKNOWN: "Not determined", CONTRADICTED: "Contradicted" };
const STATUS = { observed: "seen", "partly observed": "partly seen", "not observed": "not seen" };

// Evidence entries for the index (answer claims and lifecycle stages first).
function gateClaims(gate) {
  const out = [];
  if (!gate) return out;
  for (const c of gate.answer || []) out.push({ id: "answer:" + c.key, evidence: c.evidence || [] });
  for (const g of gate.gates || []) for (const s of g.lifecycle || []) out.push({ id: "stage:" + g.id + ":" + s.n, evidence: s.evidence || [] });
  return out;
}

const whoOf = (gate, label) => {
  const s = ((gate && gate.states) || []).find((x) => x.label === label);
  if (!s) return label;
  return s.kind === "guest" ? "A guest" : "Your saved login \"" + (s.name || s.label) + "\"";
};

function renderGateSections(section, push, bundle, EV) {
  const G = (bundle.facts && bundle.facts.gate) || null;
  const cite = (id, refs) => ((refs || []).length ? "  " + EV.cite(id) : "");
  section("THE ANSWER", "answer");
  if (!G) {
    push("  Not determined: the gate analysis did not run for this scan, so no answer can be given.");
    section("HOW THE GATE WORKS, STEP BY STEP", "answer"); push("  Not determined (no gate analysis).");
    section("THE PAYWALL FLOW", "answer"); push("  Not determined (no gate analysis).");
    section("WHAT THIS SCAN DID", "answer"); push("  Looked at the page " + (bundle.passes || []).length + " way(s); see EXPERT DETAIL for each load.");
    section("NEXT STEP", "answer"); push("  Scan the page again.");
    return;
  }
  for (const c of G.answer || []) {
    push("  " + c.question);
    push("    " + (LABEL[c.status] || c.status) + ": " + String(c.answer).replace(/^Not determined:\s*/, "") + cite("answer:" + c.key, c.evidence));
    push("");
  }
  push("  Labels: Confirmed = two independent signs, at least one seen directly. Likely = one sign, or indirect signs. Not determined = the reason is given.");

  section("HOW THE GATE WORKS, STEP BY STEP", "answer");
  const gates = G.gates || [];
  if (!gates.length) push("  No gate was found on this page" + ((G.risk || []).length ? " (bot protection or rate limiting answered instead; see below)" : "") + ".");
  gates.forEach((g, i) => {
    push((i ? "\n" : "") + "  " + g.id + ": " + g.typeName + " - " + g.verdict.name + " [" + (LABEL[g.verdict.label] || g.verdict.label) + "]" + (i === 0 ? " (the main gate)" : ""));
    if (g.verdict.plain) push("     " + g.verdict.plain);
    if (g.verdict.reason) push("     Why not more certain: " + g.verdict.reason);
    if (g.verdict.settle) push("     What would settle it: " + g.verdict.settle);
    if (i > 1) return;
    for (const s of g.lifecycle || []) push("     " + s.n + ". " + (s.title + ":").padEnd(17) + "[" + (STATUS[s.status] || s.status) + "] " + s.plain + cite("stage:" + g.id + ":" + s.n, s.evidence));
  });
  for (const r of G.risk || []) push("  Not the paywall: " + r.plain + " [" + (LABEL[r.label] || r.label) + "]");

  section("THE PAYWALL FLOW", "answer");
  const names = {};
  for (const s of G.states || []) names[s.label] = s.name || s.label;
  for (const l of flowPlain(G.flow, names)) push("  " + l);

  section("WHAT THIS SCAN DID", "answer");
  const states = G.states || [];
  push("  Looked at the page as: " + (states.length ? states.map((s) => (s.kind === "guest" ? "a guest" : "your saved login \"" + (s.name || s.label) + "\"" + (s.loggedIn === "logged-out" ? " (it looked logged out)" : ""))).join(", ") : "nobody (no page load completed)") + ".");
  for (const p of bundle.passes || []) {
    const a = (p.evidence && p.evidence.adaptive) || [];
    const role = (p.evidence && p.evidence.role) || {};
    if (role.kind === "leak" || /^(crawl|leak)/.test(p.label)) continue;
    const loads = (p.evidence.loads || []).length;
    const stop = a.filter((x) => x.stop).pop();
    push("  " + whoOf(G, p.label) + ": " + loads + " page load" + (loads === 1 ? "" : "s") + (stop && stop.plain ? "; stopped because " + stop.plain : "") + ".");
  }
  if (bundle.scan && bundle.scan.stopped && bundle.scan.stopped.reason === "bot-challenge") push("  The scan stopped after a bot challenge: no more pages were loaded and no extra check was run. We never solve or get around these.");
  const checks = (G.checks || []).filter((c) => c.id !== "passes");
  const ran = checks.filter((c) => c.ran || (c.why && c.why !== "not part of this scan"));
  if (ran.length) {
    push("  Extra checks (covered by your per-site confirmation):");
    for (const c of ran) push("    - " + c.name + ": " + (c.ran ? "done" + (c.detail ? " (" + c.detail + ")" : "") + (c.ok === false ? ", but it failed" : "") : "not run (" + (c.why || "not needed") + ")") + ".");
  } else push("  No extra checks were part of this scan.");
  push("  How much we covered:");
  for (const l of coveragePlain(G.flow)) push("    - " + l);
  push("  Never done: no wall was bypassed, no request was changed, replayed or guessed, no bot check was solved,");
  push("  no form was submitted and nothing was bought. Requests found only in the site's code are listed, never sent.");

  section("NEXT STEP", "answer");
  push("  " + ((G.next && G.next.plain) || "Nothing more to check."));
}

// Plain explanations of the technical terms used in the expert sections.
const GLOSSARY = [
  ["gate types", "metered article wall (a few free articles, then a wall), usage/quota wall (a usage allowance), credit wall (credits run out), AI model-access wall (some AI models need another plan), plan-feature wall (a feature needs another plan), seat wall (no free seat on the team), workspace-role wall (your role does not allow it), trial-expiry wall (the trial ended), API-quota wall (the allowance for automated access is used up)."],
  ["API / endpoint", "an address the page's own code asks for data (not a page you see)."],
  ["request / response", "the page asking the site's server for something, and the server's answer."],
  ["HTTP status (200, 401, 402, 403, 429, 5xx)", "the number the server puts on its answer: 200 = fine, 401 = log in first, 402 = payment required, 403 = refused, 429 = too many requests, 5xx = a server error."],
  ["cookie", "a small note the site stores in your browser, often to remember your login. Only cookie names are reported, never their contents."],
  ["header", "labels sent along with a request or an answer (for example the type of content or a rate limit)."],
  ["JSON", "the text format most sites use for data their pages download."],
  ["HTML / DOM", "HTML is the page as the server sent it; the DOM is the page after its own code changed it in the browser."],
  ["hydration / page data blob", "data a page carries inside itself for its code to use (for example the full article, or a plan flag)."],
  ["shingle", "an 8-word piece of text turned into an unreadable fingerprint; used to measure how much of an article reached the browser without storing any text."],
  ["JSON-LD / structured data", "a description of the page written for search engines (for example \"this article is not free\")."],
  ["CDN / edge", "servers in front of the site that cache or decide which version of a page to send."],
  ["source map / bundle", "the site's code files; source maps link them back to the original code. Read only, never changed."],
  ["meter", "a counter of free views (articles, messages, credits) the site keeps in your browser or on its server."],
  ["entitlement", "what an account is allowed to use (plan, features, role)."],
  ["UI-only", "the content reached your browser and the page just covers it."],
  ["client-side entitlement", "your browser decides from information it already holds (a plan flag or a counter)."],
  ["server-issued decision", "the server answers yes or no (or how many are left) and the page follows that answer."],
  ["server-side denial", "the server does not send the content at all."],
  ["variance", "what you see changes with an experiment, a region or a cache, not with who you are."],
  ["risk control", "bot protection, CAPTCHAs or rate limiting: not the paywall."],
  ["CONFIRMED / INFERRED / NOT DETERMINED", "Confirmed = two independent signs, one seen directly; Inferred (shown as \"Likely\") = one sign or indirect signs; Not determined = we say why and what would settle it."],
  ["guest / session / pass", "a guest is a visit without login; a session is one of your saved logins; a pass is one set of page loads as one of them."],
];

function renderGlossary(section, push) {
  section("GLOSSARY (technical terms in plain words)", "glossary");
  for (const [term, plain] of GLOSSARY) push("  " + term + ": " + plain);
}

// Expert: every paywall endpoint across all pages and states, the payment
// services and the coverage numbers in full.
function renderFlowExpert(section, push, bundle) {
  const G = (bundle.facts && bundle.facts.gate) || null;
  const F = G && G.flow;
  section("A. PAYWALL ENDPOINTS - ALL PAGES AND STATES (called, and named only in code)");
  if (!F || F.error) { push("  NOT DETERMINED: " + ((F && F.error) || "no flow analysis for this scan") + "."); return; }
  const eps = F.endpoints || [];
  push("  " + eps.filter((e) => e.seen === "called").length + " called (" + eps.filter((e) => e.seen === "called" && e.firstParty).length + " first-party, " + eps.filter((e) => e.vendor).length + " payment provider), " + eps.filter((e) => e.seen === "code-only").length + " code-only (never called)" + ((F.endpointsTotal || 0) > eps.length ? "; showing " + eps.length + " of " + F.endpointsTotal : "") + ".");
  push("  Payment providers: integration facts only (method, address template, status); their payloads are not decoded.");
  push("");
  for (const e of eps) {
    const st = Object.entries(e.statusByState || {}).map(([k, v]) => k + " " + v.filter((x) => x != null).join("/")).join(", ");
    push("  " + (e.seen === "called" ? "[called]   " : "[code only]") + " " + String(e.method).padEnd(6) + " " + e.host + e.template);
    push("      area: " + e.area + (e.vendor ? " (" + e.vendor + ")" : "") + (st ? " | status: " + st : "") + (e.count ? " | seen " + e.count + "x" : "") + (e.pages && e.pages.length ? " | on: " + e.pages.join(", ") : ""));
    push("      why: " + e.why);
  }
  if ((F.codePages || []).length) {
    push("");
    push("  App pages named in code (paywall-related; listed, never opened):");
    for (const p of F.codePages) push("    " + p.host + p.path + "  (" + p.area + ")");
  }
  if ((F.services || []).length) {
    push("");
    push("  Payment services:");
    for (const s of F.services) push("    " + s.name + ": hosts " + s.hosts.join(", ") + " | scripts " + s.scripts + ", calls " + s.calls + ", pages/frames " + s.pages + " | states " + s.states.join(", "));
  }
  push("");
  push("  Upgrade path walk (per state):");
  for (const s of F.states || []) {
    push("    " + s.label + " (" + s.kind + "): entry " + (s.entry.url || "?") + " -> " + (s.entry.finalUrl || "?") + " [" + (s.entry.status == null ? "-" : s.entry.status) + "]" + ((s.entry.redirects || []).length ? " via " + s.entry.redirects.map((r) => r.status + " " + r.url).join(" -> ") : "") + (s.entry.movedInPage ? " (moved in the page)" : ""));
    for (const x of s.steps || []) push("      " + x.label + ": " + x.url + " [" + (x.status == null ? "-" : x.status) + "] " + x.cls + " from " + x.from + (x.redirected ? " -> " + x.finalUrl : "") + (x.stop ? " (stop: " + x.stop + ")" : "") + (x.error ? " (error: " + x.error + ")" : "") + " | " + (x.calls || []).length + " paywall call(s), " + (x.other || 0) + " other");
    if (s.skipped) push("      not followed: " + Object.entries(s.skipped).filter(([, v]) => v).map(([k, v]) => k + " " + v).join(", ") + (s.stop ? " | stop: " + s.stop : ""));
    for (const o of s.offsite || []) push("      continues off-site: " + o.host + " (" + o.cls + (o.payment ? ", payment provider" : "") + ", via " + o.via + " from " + o.from + ")");
  }
  const c = F.coverage;
  if (c) {
    push("");
    push("  Coverage (numbers):");
    push("    code files (loaded by the pages): " + c.code.loaded.read + " / " + c.code.loaded.found + " read; by host: " + c.code.byHost.map((h) => h.host + " " + h.read + "/" + h.found).join(", "));
    push("    lazy chunks: " + c.code.lazy.read + " / " + c.code.lazy.found + " read" + (c.code.lazy.failed ? ", " + c.code.lazy.failed + " failed" : "") + (c.code.lazy.overCap ? ", " + c.code.lazy.overCap + " over cap" : "") + (c.code.lazy.notOwn ? ", " + c.code.lazy.notOwn + " third-party skipped" : "") + (c.code.lazy.ran ? "" : " (did not run)"));
    push("    source maps: " + c.code.maps.read + " / " + c.code.maps.referenced + " read" + (c.code.maps.overCap ? ", " + c.code.maps.overCap + " over cap" : "") + (c.code.maps.notOwn ? ", " + c.code.maps.notOwn + " third-party skipped" : ""));
    push("    upgrade pages: " + c.pages.visited + " / " + c.pages.linked + " visited" + (Object.keys(c.pages.notVisited || {}).length ? "; not visited: " + JSON.stringify(c.pages.notVisited) : "") + (c.pages.ran ? "" : " (walk did not run)"));
    push("    endpoints: " + c.endpoints.called + " paywall called, " + c.endpoints.codeOnly + " paywall code-only; all operations: " + c.endpoints.allCalled + " called, " + c.endpoints.allCodeOnly + " code-only" + (c.endpoints.droppedFromLists ? "; AT LEAST " + c.endpoints.droppedFromLists + " more code addresses dropped by list caps" : ""));
    for (const h of c.capsHit || []) push("    cap hit [" + h.pass + "]: " + h.name + " (limit " + h.limit + ", " + h.dropped + " dropped)");
    push("    complete: " + (c.complete ? "yes (all code found was read, every linked upgrade page visited)" : "no (see the numbers above)"));
  }
}

module.exports = { renderGateSections, renderFlowExpert, renderGlossary, gateClaims, GLOSSARY, LABEL };
