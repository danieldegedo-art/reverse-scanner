"use strict";

// Observation planner (v3 M10, coverage-guided Record Flow). For every
// question the decode could not answer, say what a human could open so the
// next scan answers it: "open /library as a guest: GET /api/downloads was
// only seen with a session, so whether it needs a login is NOT DETERMINED".
// The tool never does it: these are suggestions for a Record Flow or a
// rescan, built only from what was observed and what first-party code
// references. Pure; value-free (operation templates and code routes only).

const PRI = { high: 3, medium: 2, low: 1 };
const GENERIC = new Set(["api", "v1", "v2", "v3", "v4", "rest", "graphql", "gql", "rpc", "trpc", "json", "public", "internal", "app", "web", "data"]);

const litSegs = (p) => String(p || "").split(/[/?#]/).filter((s) => s && !/[{}:*[\]]/.test(s) && !GENERIC.has(s.toLowerCase())).map((s) => s.toLowerCase().replace(/s$/, ""));
const safeRoute = (r) => typeof r === "string" && r.length <= 120 && /^\/[\w\-./:[\]{}*]*$/.test(r) && !/\d{6,}|@/.test(r);

// The code route sharing the most literal segments with an operation path.
function routeHint(template, routes) {
  const want = new Set(litSegs(template));
  if (!want.size) return null;
  let best = null, score = 0;
  for (const r of routes) {
    if (!safeRoute(r)) continue;
    const s = litSegs(r).filter((x) => want.has(x)).length;
    if (s > score || (s === score && s > 0 && best && r.length < best.length)) { best = r; score = s; }
  }
  return score ? best : null;
}

function plan(view) {
  const b = view.bundle || {}, f = view.facts || {};
  const ops = ((f.api && f.api.operations) || []).filter((o) => o.firstParty);
  const passes = b.passes || [];
  const states = new Set(passes.map((p) => p.evidence && p.evidence.role && p.evidence.role.state).filter(Boolean));
  const sessionStates = Array.from(states).filter((s) => s !== "guest");
  const routes = Array.from(new Set(((f.static && f.static.routes) || []).map((r) => (typeof r === "string" ? r : r && r.path)).filter(Boolean))).slice(0, 400);
  const S = [];
  const add = (x) => S.push(Object.assign({ operations: [] }, x));
  const opName = (o) => o.method + " " + o.template;

  // 1. Login requirement NOT DETERMINED.
  const sessionOnly = ops.filter((o) => !o.codeOnly && o.states.length && o.states.every((s) => s !== "guest"));
  if (sessionOnly.length && !states.has("guest")) {
    add({ priority: "high", kind: "add-state", state: "guest", why: sessionOnly.length + " operation(s) were only seen with a session; whether they require a login is NOT DETERMINED.", action: "Include the guest (logged-out) pass in the next scan.", operations: sessionOnly.slice(0, 5).map(opName) });
  } else if (sessionOnly.length) {
    const byRoute = new Map();
    for (const o of sessionOnly) { const r = routeHint(o.template, routes) || "(the page that calls it)"; (byRoute.get(r) || byRoute.set(r, []).get(r)).push(o); }
    for (const [r, list] of byRoute) add({ priority: "high", kind: "record-flow", state: "guest", route: r === "(the page that calls it)" ? null : r, why: list.length + " operation(s) were called only with a session; the guest page never called them, so whether they require a login is NOT DETERMINED.", action: "Record Flow as guest: open " + r + ".", operations: list.slice(0, 5).map(opName) });
  }
  // 2. Guest-only operations: what does a session get there?
  const guestOnly = ops.filter((o) => !o.codeOnly && o.states.length && o.states.every((s) => s === "guest"));
  if (guestOnly.length && sessionStates.length) add({ priority: "medium", kind: "record-flow", state: sessionStates[0], why: guestOnly.length + " operation(s) were called only as a guest; the session's response (personalization, field redaction, tier gates) is NOT DETERMINED.", action: "Record Flow with the session '" + sessionStates[0] + "' over the same pages.", operations: guestOnly.slice(0, 5).map(opName) });
  // 3. Referenced in code, never called.
  const code = ops.filter((o) => o.codeOnly);
  if (code.length) {
    const byRoute = new Map();
    for (const o of code) { const r = routeHint(o.template, routes); (byRoute.get(r || "") || byRoute.set(r || "", []).get(r || "")).push(o); }
    for (const [r, list] of Array.from(byRoute.entries()).sort((a, c) => c[1].length - a[1].length).slice(0, 8)) {
      const writes = list.some((o) => o.method !== "GET");
      add({ priority: writes ? "low" : "medium", kind: "record-flow", state: sessionStates[0] || "guest", route: r || null, why: list.length + " operation(s) are referenced in first-party code but were never called; their existence is INFERRED and their contract is NOT DETERMINED.", action: (r ? "Open " + r + " (a route defined in the site's code)" : "Find the screen that uses them") + " in a Record Flow" + (writes ? "; only perform actions you are allowed to (some are writes)" : "") + ".", operations: list.slice(0, 5).map(opName) });
    }
  }
  // 4. Tier gates need a second account.
  const plans = ((b.graph && b.graph.nodes) || []).filter((n) => n.type === "Plan").length + (((f.paywall && f.paywall.vendors) || []).length ? 1 : 0);
  if (sessionStates.length === 1 && plans) add({ priority: "medium", kind: "add-state", state: "second account", why: "Plans / a paywall were detected but only one signed-in state was scanned; tier-gated features are NOT DETERMINED.", action: "Add a second saved session on another plan (or a free account) and scan both." });
  // 5. Real-time channels without decoded messages.
  const quiet = [];
  for (const p of passes) for (const c of (p.evidence && p.evidence.channels) || []) if (!(c.received || 0) && !(c.sent || 0)) quiet.push(c);
  if (quiet.length) add({ priority: "low", kind: "dwell", why: quiet.length + " real-time channel(s) opened but carried no messages during the scan; their message types are NOT DETERMINED.", action: "Record Flow and stay on the page, or trigger the activity that pushes updates (a new comment, an order status)." });
  // 6. Capture gaps.
  const partial = (view.findingsSoFar || []).filter((x) => /pass-partial|coverage\.cap|backstop/.test(String(x.rule || "")));
  if (partial.length) add({ priority: "low", kind: "rescan", why: partial.length + " capture gap(s) were recorded (partial passes or caps).", action: "Rescan with the 'thorough' profile, or narrow the scope." });
  S.sort((a, c) => PRI[c.priority] - PRI[a.priority]);
  return { suggestions: S.slice(0, 20), note: "Suggestions only: the tool never navigates, clicks or requests on its own beyond the scan you start." };
}

module.exports = { plan, routeHint };
