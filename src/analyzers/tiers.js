"use strict";

// Plan-tier analysis (v3 M8 extension): what kind of access model the site
// runs, from the authorization matrix (formal concept analysis over states x
// allowed operations) plus flags, meters and server-side redaction.
//   plan ladder     the states' allowed sets are nested (guest < free < pro):
//                   each step up unlocks operations
//   add-on          two states each have operations the other lacks
//                   (independent entitlements)
//   login only      one signed-in state above the guest
//   field tiers     same operations, but a lower state gets fewer / shorter
//                   fields (G4)
//   flag-gated      feature flags differ between the states
//   metered         a free-view meter in front of content
// Only operations seen in two or more states (the comparable core) count;
// the rest is NOT DETERMINED. Pure.

const ALLOW = new Set(["allow"]);

function run(view) {
  const f = view.facts || {};
  const az = f.authz;
  if (!az || !az.rows || az.states.length < 2) return { findings: [], facts: { tiers: null } };
  const states = az.states;
  const core = az.rows.filter((r) => states.filter((s) => r.cells[s] && r.cells[s] !== "n/r" && r.cells[s] !== "challenge").length >= 2);
  const allowed = Object.fromEntries(states.map((s) => [s, new Set(core.filter((r) => ALLOW.has(r.cells[s])).map((r) => r.method + " " + r.template))]));
  const sub = (a, b) => Array.from(allowed[a]).every((x) => allowed[b].has(x));
  // Hasse diagram of the states ordered by their allowed sets.
  const order = states.slice().sort((a, b) => allowed[a].size - allowed[b].size || (a === "guest" ? -1 : 1));
  const steps = [];
  let chain = true;
  for (let i = 0; i + 1 < order.length; i++) {
    const a = order[i], b = order[i + 1];
    if (!sub(a, b)) chain = false;
    steps.push({ from: a, to: b, unlocks: Array.from(allowed[b]).filter((x) => !allowed[a].has(x)).slice(0, 12), loses: Array.from(allowed[a]).filter((x) => !allowed[b].has(x)).slice(0, 12) });
  }
  const incomparable = [];
  for (let i = 0; i < states.length; i++) for (let j = i + 1; j < states.length; j++) {
    const a = states[i], b = states[j];
    if (!sub(a, b) && !sub(b, a)) incomparable.push({ a, b, onlyA: Array.from(allowed[a]).filter((x) => !allowed[b].has(x)).slice(0, 8), onlyB: Array.from(allowed[b]).filter((x) => !allowed[a].has(x)).slice(0, 8) });
  }
  const sessions = states.filter((s) => s !== "guest");
  const models = [];
  const strictSteps = steps.filter((s) => s.unlocks.length && !s.loses.length).length;
  if (chain && sessions.length >= 2 && strictSteps >= 2) models.push({ model: "plan ladder", status: "CONFIRMED", detail: order.join(" < ") + " (each step unlocks operations)" });
  else if (chain && sessions.length >= 2 && strictSteps === 1) models.push({ model: "plan ladder", status: "INFERRED", detail: order.join(" <= ") + " (one strict step observed)" });
  if (incomparable.length) models.push({ model: "add-on entitlements", status: "CONFIRMED", detail: incomparable.map((x) => x.a + " and " + x.b + " each have operations the other lacks").join("; ") });
  if (sessions.length === 1 && states.includes("guest") && steps.some((s) => s.unlocks.length)) models.push({ model: "login only", status: "CONFIRMED", detail: "the signed-in state unlocks " + steps[steps.length - 1].unlocks.length + " operation(s); only one plan was scanned (add a second account to see plan tiers)" });
  const g4 = az.rows.filter((r) => r.gate === "G4");
  if (g4.length) models.push({ model: "field tiers", status: "INFERRED", detail: g4.length + " operation(s) return fewer or truncated fields to the lower state" });
  const xp = f.experiments;
  if (xp && xp.differing && xp.differing.length) models.push({ model: "flag-gated", status: "CONFIRMED", detail: xp.differing.length + " feature flag(s) differ between states (" + xp.differing.slice(0, 3).map((d) => d.name).join(", ") + ")" });
  const mt = f.meter && f.meter.rule;
  if (mt && mt.limit && (mt.limit.value != null || mt.limit.atLeast != null)) models.push({ model: "metered", status: mt.limit.status === "CONFIRMED" ? "CONFIRMED" : "INFERRED", detail: mt.limit.value != null ? mt.limit.value + " free view(s) before the wall" : "a meter counts views" });
  const pricing = f.pricing;
  const plans = pricing && pricing.plans ? pricing.plans.length : 0;
  return { findings: [], facts: { tiers: {
    states: order.map((s) => ({ state: s, allowed: allowed[s].size })), comparableCore: core.length, operations: az.rows.length,
    steps, incomparable, models, plansInCatalog: plans,
    note: core.length < az.rows.length ? (az.rows.length - core.length) + " operation(s) were seen in one state only: their tier is NOT DETERMINED" : null,
  } } };
}

module.exports = { run };
