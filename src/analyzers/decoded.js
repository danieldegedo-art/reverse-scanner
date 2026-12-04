"use strict";

// Part 0 "Decoded Backend" (v3 M9): a deterministic, proof-carrying summary
// of how the backend works, generated from the knowledge graph and the
// decoder facts. Every sentence has a status and evidence refs; the verb
// follows the status:
//   CONFIRMED     stated plainly           ("is", "requires")
//   INFERRED      "is likely" / "consistent with"
//   CONTRADICTED  "declares X but ..."
//   UNKNOWN       "NOT DETERMINED: needs ..."
// A sentence's status is the weakest status of the facts it combines.
// No LLM; no value ever appears (identifiers and counts only).

const RANK = { CONFIRMED: 3, CONTRADICTED: 2, INFERRED: 1, UNKNOWN: 0 };
const weakest = (...ls) => ls.filter(Boolean).sort((a, b) => RANK[a] - RANK[b])[0] || "UNKNOWN";
const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");

function run(view) {
  const b = view.bundle, f = view.facts || {};
  const g = f.bkg || { nodes: [], edges: [] };
  const api = f.api || null;
  const S = [];
  const add = (topic, status, text, evidence) => S.push({ id: "decoded:" + (S.length + 1), topic, status, text, evidence: (evidence || []).filter(Boolean).slice(0, 4) });
  const nodes = (type) => g.nodes.filter((n) => n.type === type);
  const target = b.scan && b.scan.target;

  // 1. API surface.
  if (api) {
    const ops = api.operations || [];
    const seen = ops.filter((o) => !o.codeOnly), code = ops.filter((o) => o.codeOnly);
    const fpHosts = new Set(seen.filter((o) => o.firstParty).map((o) => o.host));
    if (seen.length) add("api", "CONFIRMED", "The page called " + plural(seen.length, "distinct API operation") + " on " + plural(fpHosts.size, "first-party host") + (seen.length - seen.filter((o) => o.firstParty).length ? " and " + (seen.length - seen.filter((o) => o.firstParty).length) + " on third-party hosts" : "") + ".", seen.slice(0, 3).map((o) => o.evidence[0]));
    else add("api", "UNKNOWN", "NOT DETERMINED: no API call was observed (the page may render server-side, or the interesting calls need a Record Flow through the site).", []);
    if (code.length) add("api", "INFERRED", plural(code.length, "more operation") + " " + (code.length === 1 ? "is" : "are") + " referenced in first-party code but " + (code.length === 1 ? "was" : "were") + " never called; they likely exist on the backend (the tool did not request them).", []);
    const styles = {};
    for (const o of seen) for (const s of o.styles) styles[s] = (styles[s] || 0) + 1;
    const st = Object.entries(styles).sort((a, b2) => b2[1] - a[1]);
    if (st.length) add("api", "CONFIRMED", "API styles in use: " + st.map(([k, v]) => k + " (" + v + ")").join(", ") + ".", seen.slice(0, 2).map((o) => o.evidence[0]));
    // Authentication.
    const req = seen.filter((o) => (o.auth || []).some((a) => a.scheme === "enforcement" && a.enforcement.required === true));
    const cookieNames = new Set(), bearer = seen.some((o) => (o.auth || []).some((a) => a.scheme === "bearer"));
    for (const o of seen) for (const a of o.auth || []) if (a.scheme === "cookie") for (const c of a.cookies) cookieNames.add(c);
    if (req.length) add("auth", "CONFIRMED", plural(req.length, "operation") + " require" + (req.length === 1 ? "s" : "") + " authentication: a guest request was denied while the session's request succeeded (" + req.slice(0, 3).map((o) => o.method + " " + o.template).join(", ") + ").", req.slice(0, 3).map((o) => o.evidence[0]));
    if (cookieNames.size || bearer) add("auth", "INFERRED", "Session credentials travel as " + [bearer ? "Bearer tokens" : null, cookieNames.size ? "cookies (" + Array.from(cookieNames).slice(0, 4).join(", ") + ")" : null].filter(Boolean).join(" and ") + "; which one the server checks is likely but not tested (no request was replayed).", []);
    const sessionOnly = seen.filter((o) => o.states.length === 1 && o.states[0] === "session");
    if (sessionOnly.length && !b.passes.some((p) => p.evidence.role && p.evidence.role.state === "guest")) add("auth", "UNKNOWN", "NOT DETERMINED: whether these operations require a login - no guest state was scanned to compare.", []);
    // Pagination / limits / errors.
    const pag = seen.filter((o) => o.pagination);
    if (pag.length) add("api", "INFERRED", "Pagination is likely " + Array.from(new Set(pag.map((o) => o.pagination.style))).join(" / ") + " (" + pag.slice(0, 3).map((o) => o.template).join(", ") + ").", pag.slice(0, 2).map((o) => o.evidence[0]));
    const rl = seen.filter((o) => o.rateLimit);
    if (rl.length) add("limits", "CONFIRMED", "The server announces rate limits on " + plural(rl.length, "operation") + (rl.some((o) => o.rateLimit.throttled) ? " and throttled at least one request (429)" : "") + ".", rl.slice(0, 2).map((o) => o.evidence[0]));
    const errs = new Set(seen.flatMap((o) => o.errors || []));
    if (errs.size) add("api", "CONFIRMED", "Error responses use: " + Array.from(errs).join("; ") + ".", seen.filter((o) => o.errors).slice(0, 2).map((o) => o.evidence[0]));
  } else add("api", "UNKNOWN", "NOT DETERMINED: the API decoder did not run.", []);

  // 2. Access by state (graph edges).
  const denies = g.edges.filter((e) => e.type === "denies"), allows = g.edges.filter((e) => e.type === "allows");
  const guestDenied = denies.filter((e) => e.from === "State:guest").map((e) => e.to);
  const sessionAllowed = new Set(allows.filter((e) => e.from !== "State:guest").map((e) => e.to));
  const gated = guestDenied.filter((t) => sessionAllowed.has(t));
  if (gated.length) add("access", "CONFIRMED", plural(gated.length, "endpoint") + " answer" + (gated.length === 1 ? "s" : "") + " the guest with 401/402/403 but the session with success: access is enforced server-side for " + (gated.length === 1 ? "it" : "them") + ".", gated.slice(0, 3).flatMap((id) => (denies.find((e) => e.to === id) || {}).ev || []).slice(0, 3));

  // 2b. Gate types (authorization matrix) and bot management.
  const az = f.authz;
  if (az && az.rows && az.rows.length) {
    const G = az.gates || {};
    const parts = [];
    if (G.G2) parts.push(G.G2 + " need a login");
    if (G.G3) parts.push(G.G3 + " are plan / role gated");
    if (G.G4) parts.push(G.G4 + " return fewer or truncated fields to the lower state (server-side redaction, INFERRED)");
    if (G.G5) parts.push(G.G5 + " send the full content to a state the page walls off (client-side-only gate, INFERRED)");
    if (G.G1) parts.push(G.G1 + " are personalized");
    if (G.G0) parts.push(G.G0 + " are public");
    if (G.G6) parts.push(G.G6 + " answered the same state inconsistently");
    const strong = (G.G2 || 0) + (G.G3 || 0) + (G.G0 || 0) + (G.G6 || 0);
    if (parts.length) add("access", strong ? "CONFIRMED" : "INFERRED", "Access model across " + az.states.join(" / ") + ": of " + plural(az.rows.length, "operation") + ", " + parts.join("; ") + ". Comparable core: " + az.coverage.percent + "% of operations were seen in two or more states.", az.rows.filter((r) => r.gate).slice(0, 3).map((r) => r.evidence[0]));
    else add("access", "UNKNOWN", "NOT DETERMINED: no operation was seen in two comparable states, so the access model is unknown (scan a guest and a session state).", []);
  }
  const vp = f.provenance;
  if (vp && vp.edges && vp.edges.length) {
    const conf = vp.edges.filter((e) => e.label === "CONFIRMED").length;
    add("flows", conf ? "CONFIRMED" : "INFERRED", plural(vp.edges.length, "value flow") + " between operations " + (vp.edges.length === 1 ? "was" : "were") + " traced (a value a response returned and a later request sent back" + (conf ? "; " + conf + " with high-entropy values" : "") + ")" + (vp.patterns.length ? "; patterns: " + Array.from(new Set(vp.patterns.map((p) => p.kind))).join(", ") : "") + ".", vp.edges.slice(0, 2).flatMap((e) => e.ev.slice(0, 1)));
  }
  const tr = f.tiers;
  if (tr && tr.models.length) add("access", tr.models.some((m) => m.status === "CONFIRMED") ? "CONFIRMED" : "INFERRED", "Access model: " + tr.models.map((m) => m.model + (m.status === "CONFIRMED" ? "" : " (likely)") + " - " + m.detail).join("; ") + ".", []);
  const mt = f.meter && f.meter.rule;
  if (mt && mt.limit && mt.limit.value != null) add("paywall", mt.limit.status === "CONFIRMED" ? "CONFIRMED" : "INFERRED", "Meter rule: " + mt.limit.value + " free view(s) before the wall" + (mt.location ? ", counted " + (mt.location === "client" ? "in the browser (clearing site data resets it)" : "on the server") : "") + (mt.reset && mt.reset.window ? ", resetting " + mt.reset.window : "") + ".", []);
  const pc = f.pricing;
  if (pc && pc.plans.length) {
    add("pricing", pc.plans.some((x) => x.label === "CONFIRMED") ? "CONFIRMED" : "INFERRED", "Plans and prices: " + pc.plans.slice(0, 6).map((x) => x.display + (x.names[0] ? " (" + x.names[0] + ")" : "")).join(", ") + (pc.plans.length > 6 ? ", ..." : "") + ".", pc.plans.slice(0, 2).flatMap((x) => x.ev.slice(0, 1)));
    for (const c of pc.checkout.filter((x) => x.label === "CONTRADICTED").slice(0, 2)) add("pricing", "CONTRADICTED", "The page displays one price but the checkout asks another: " + c.detail + ".", c.ev);
    if (pc.stateDiffs.length) add("pricing", "INFERRED", plural(pc.stateDiffs.length, "plan") + " showed different prices in different states (a price test or a personalised price): " + pc.stateDiffs.slice(0, 3).map((d) => d.plan).join(", ") + ".", []);
  }
  const xp = f.experiments;
  if (xp && xp.vendors.length) {
    const nFlags = xp.vendors.reduce((n, v) => n + v.flagCount, 0), nExp = xp.vendors.reduce((n, v) => n + v.experiments.length, 0);
    add("experiments", "CONFIRMED", "Feature flags / experiments from " + xp.vendors.map((v) => v.vendor).join(", ") + ": " + plural(nFlags, "flag") + (nExp ? ", " + plural(nExp, "experiment") : "") + (xp.differing.length ? "; " + plural(xp.differing.length, "flag") + " differ between the scanned states (" + xp.differing.slice(0, 3).map((d) => d.name).join(", ") + ")" : "") + ".", xp.vendors.flatMap((v) => v.evidence.slice(0, 1)).slice(0, 3));
  }
  const bw = f.botwall;
  if (bw && bw.vendors && bw.vendors.length) add("defense", weakest(...bw.vendors.map((v) => v.status)) === "CONFIRMED" ? "CONFIRMED" : "INFERRED", "Bot defense in front of the site: " + bw.vendors.map((v) => v.name + (v.status === "CONFIRMED" ? "" : " (likely)")).join(", ") + ".", []);
  if (bw && bw.challenged && bw.challenged.length) add("defense", "UNKNOWN", "NOT DETERMINED: " + plural(bw.challenged.length, "pass") + " (" + bw.challenged.map((c) => c.pass).join(", ") + ") got a bot / WAF challenge instead of the page; nothing from them describes the real backend.", []);

  // 3. Data.
  const schemas = nodes("Schema");
  if (schemas.length) add("data", "CONFIRMED", "Responses carry " + plural(schemas.length, "distinct payload schema") + " (" + schemas.reduce((n, s) => n + (s.attrs.fields || 0), 0) + " fields in total); entities and relations are decoded in the data-model section when available.", schemas.slice(0, 2).flatMap((s) => s.ev || []).slice(0, 2));
  const entities = nodes("Entity");
  if (entities.length) add("data", weakest(...entities.map((e) => e.label)), "Decoded entities: " + entities.slice(0, 8).map((e) => e.key).join(", ") + (entities.length > 8 ? ", ..." : "") + ".", []);

  // 4. Real-time.
  const ch = nodes("Channel");
  if (ch.length) add("realtime", "CONFIRMED", plural(ch.length, "real-time channel") + " (WebSocket / EventSource) " + (ch.length === 1 ? "was" : "were") + " opened by the page.", ch.slice(0, 2).flatMap((c) => c.ev || []).slice(0, 2));

  // 5. Stack, vendors, infrastructure.
  const tech = nodes("Technology").filter((t) => t.label !== "UNKNOWN");
  if (tech.length) add("stack", weakest(...tech.map((t) => t.label)) === "CONFIRMED" ? "CONFIRMED" : "INFERRED", "Technologies: " + tech.slice(0, 10).map((t) => t.key + (t.label === "CONFIRMED" ? "" : " (likely)")).join(", ") + ".", []);
  const vendors = nodes("Vendor").filter((v) => v.label !== "UNKNOWN");
  if (vendors.length) add("stack", "INFERRED", "Third-party services the backend relies on: " + vendors.slice(0, 10).map((v) => v.attrs.name || v.key).join(", ") + ".", []);
  const services = nodes("Service");
  if (services.length) add("infra", weakest(...services.map((s) => s.label)), "Endpoints group into " + plural(services.length, "likely service") + ": " + services.slice(0, 6).map((s) => s.key).join(", ") + ".", []);
  const regions = nodes("Region");
  if (regions.length) add("infra", "INFERRED", "Served from: " + regions.slice(0, 6).map((r) => r.key).join(", ") + ".", []);

  // 6. Paywall (existing analyzer).
  const pw = f.paywall;
  if (pw && pw.claims) {
    const c1 = pw.claims.find((c) => c.id === "C1"), c4 = pw.claims.find((c) => c.id === "C4"), c5 = pw.claims.find((c) => c.id === "C5");
    if (c1 && c1.value) add("paywall", c1.status, "Paywall: " + c1.value + (c4 && c4.value ? "; enforcement: " + c4.value : "") + (c5 && c5.value ? "; leak: " + c5.value : "") + ".", []);
  }

  // 7. What could not be determined.
  const unknownFindings = (view.findingsSoFar || []).filter((x) => x.confidence === "unknown").length;
  if (unknownFindings) add("coverage", "UNKNOWN", "NOT DETERMINED: " + plural(unknownFindings, "capture or analysis gap") + " (see the coverage findings); statements above are limited to what was observed.", []);

  // C4 context (system / containers / external systems), value-free.
  const c4 = {
    system: target || null,
    containers: (services.length ? services : nodes("Host").filter((h) => h.attrs.firstParty)).slice(0, 20).map((n) => ({ id: n.id, label: n.label })),
    external: nodes("Host").filter((h) => !h.attrs.firstParty).slice(0, 30).map((n) => n.key).concat(vendors.map((v) => v.key)).slice(0, 40),
  };
  // What a human could open next to answer the NOT DETERMINED questions.
  let plan = null;
  try { plan = require("./planner").plan(view); } catch (e) { plan = { suggestions: [], error: String(e && e.message || e).slice(0, 120) }; }
  return { findings: [], facts: { decoded: { sentences: S, c4, plan } } };
}

module.exports = { run };
