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
