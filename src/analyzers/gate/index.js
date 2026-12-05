"use strict";

// Gate analyzer (paywall and access-gate mapping). Pure. Reads the bundle and
// the facts of the paywall, meter, bot-wall, API, static-code, login,
// pricing and experiment analyzers; writes facts.gate:
//
//   gates        each gate: type (one of nine), enforcement verdict with its
//                label and signals, the 8-stage lifecycle, who is walled and
//                who is entitled
//   risk         bot challenges and rate limiting (never counted as a gate)
//   answer       the one-screen answer card (plain language, labelled)
//   hidden       requests named in the site's code that the page never made
//   unchecked    what could not be checked, and why
//   checks       the extra checks the per-site authorization ran
//   next         the one suggested next step
//   flow         the paywall flow: the upgrade path per state, every
//                paywall-related endpoint (called / code-only), payment
//                services, and coverage numbers (./flow.js)

const { makeFinding } = require("../../model/finding");
const { observe } = require("./observe");
const R = require("./rules");
const N = require("./narrate");
const { buildFlow } = require("./flow");
const { VERDICTS, GATE_TYPES } = require("../gate-vocab");

const A = "gate@1";

function extraChecks(bundle, facts) {
  const cfg = (bundle.scan && bundle.scan.config) || {};
  const lc = cfg.leakChannels || {};
  const leaks = (bundle.content && bundle.content.leakChannels) || [];
  const passes = (bundle.passes || []).map((p) => p.label);
  const out = [];
  const challenged = new Set((((facts || {}).botwall || {}).challenged || []).map((c) => c.pass));
  const alts = (bundle.content && bundle.content.alternates) || null;
  const leak = (id, channel, name) => {
    const requested = (lc.requested || []).includes(id);
    const rec = leaks.find((l) => l.channel === channel || String(l.channel || "").startsWith(channel));
    // The page advertises no alternative version: nothing to load.
    if (!rec && id === "alternates" && alts && alts.advertised === 0) { out.push({ id, name, ran: true, ok: true, why: null, detail: "the page offers none" }); return; }
    // The crawler load met the site's check: expected, the check works.
    if (rec && challenged.has(rec.label) && id === "crawlerUa") { out.push({ id, name, ran: true, ok: true, why: null, detail: "the site checks crawlers: it showed a check, as expected" }); return; }
    out.push({ id, name, ran: !!rec, ok: rec ? !!rec.ok : null, why: rec ? null : requested ? (lc.authorized ? "it was skipped" + (bundle.scan && bundle.scan.stopped ? " (the scan stopped early)" : "") : lc.reason || "not authorized for this site") : "not part of this scan", detail: rec ? (rec.ok ? "loaded" : "failed" + (rec.error ? " (" + String(rec.error).slice(0, 80) + ")" : "")) : null });
  };
  leak("noJs", "no-js", "Loading the page with JavaScript turned off");
  leak("crawlerUa", "crawler-ua", "Loading the page while announcing Google's crawler");
  leak("alternates", "alternate", "The page's own alternative versions (AMP, print, feed)");
  const maps = (bundle.sourceMaps && bundle.sourceMaps.results) || [];
  out.push({ id: "sourceMaps", name: "The site's source maps", ran: maps.length > 0, why: maps.length ? null : "the site's code referenced none", detail: maps.length ? maps.filter((m) => m.ok || m.status === 200).length + " of " + maps.length + " read" : null });
  const ch = (bundle.chunks && bundle.chunks.info) || null;
  out.push({ id: "lazyChunks", name: "The site's other code files (loaded later by the page)", ran: !!ch, why: ch ? null : (cfg.optIns && cfg.optIns.lazyChunks ? "it did not run" : "not part of this scan"), detail: ch ? (ch.fetched || 0) + " fetched" + (ch.failed ? ", " + ch.failed + " failed" : "") : null });
  const md = bundle.metadata || [];
  out.push({ id: "metadata", name: "robots.txt and the site's public well-known files", ran: md.length > 0, why: md.length ? null : (cfg.optIns && cfg.optIns.metadataFiles ? "it did not run" : "not part of this scan"), detail: md.length ? md.filter((m) => m.present).length + " of " + md.length + " present" : null });
  const cr = bundle.crawl || null;
  out.push({ id: "meterProbe", name: "Other articles of the site, to find the free-article limit", ran: !!(cr && (cr.pages || []).length), why: cr ? (cr.error || (cr.pages || []).length ? null : cr.reason || "no suitable links") : "not part of this scan", detail: cr && cr.pages ? cr.pages.length + " page(s)" + (cr.robots ? ", robots.txt " + cr.robots : "") : null });
  const pp = bundle.paywallPath || null;
  out.push({ id: "upgradePath", name: "Following the upgrade path (plan, pricing, billing and checkout pages)", ran: !!(pp && !pp.error), ok: pp && pp.error ? false : null, why: pp ? (pp.error ? "it failed (" + String(pp.error).slice(0, 80) + ")" : null) : "not part of this scan", detail: pp && !pp.error ? (pp.visited || 0) + " page(s) visited" + (pp.stopped ? ", stopped early (" + (pp.stopped.plain || pp.stopped.reason) + ")" : "") : null });
  out.push({ id: "passes", name: "Page loads", ran: true, why: null, detail: passes.join(", ") });
  return out;
}

function run(view) {
  const bundle = view.bundle, facts = view.facts || {};
  const obs = observe(bundle, facts);
  let flow = null;
  try { flow = buildFlow(bundle, facts); } catch (e) { flow = { version: 1, error: String(e && e.message || e).slice(0, 200), states: [], endpoints: [], services: [], offsite: [], coverage: null }; }
  obs.flow = flow;
  const decided = R.decide(obs);
  for (const g of decided.gates) g.lifecycle = N.lifecycle(obs, g);
  const checks = extraChecks(bundle, facts);
  const hidden = N.hiddenEndpoints(obs);
  const unchecked = N.couldNotCheck(obs, decided, { checks });
  const answer = N.answerCard(obs, decided, { hidden, couldNotCheck: unchecked });
  const next = N.nextStep(obs, decided, unchecked);
  const findings = [];
  const strip = (s) => ({ text: s.text, direct: s.direct, src: s.src, ref: s.ref });
  const gates = decided.gates.slice(0, 8).map((g, i) => {
    const t = g.type && g.type.type ? GATE_TYPES.find((x) => x.id === g.type.type) : null;
    const v = g.verdict && g.verdict.id ? VERDICTS[g.verdict.id] : null;
    const out = {
      id: "G" + (i + 1), kind: g.kind, primary: i === 0,
      type: t ? t.id : null, typeName: t ? t.name : g.kind === "login" ? "Login required" : g.kind === "risk" ? "Risk control" : g.kind === "variance" ? "Variance" : "Not determined", typeLabel: g.type ? g.type.label : "UNKNOWN", typeWhy: g.type ? g.type.why || [] : [],
      resource: g.resource, walled: g.walled, entitled: g.entitled, guestAccess: g.guestAccess || null,
      verdict: { id: g.verdict.id, name: v ? v.name : "NOT DETERMINED", plain: v ? v.plain : null, label: g.verdict.id ? g.verdict.label : "UNKNOWN", signals: (g.verdict.signals || []).map(strip), reason: g.verdict.reason || null, settle: g.verdict.settle || null },
      delivered: g.deliveredBest || null, cause: g.cause || null,
      lifecycle: g.lifecycle,
    };
    findings.push(makeFinding({
      analyzer: A, rule: "gate.verdict", category: "gate", severity: out.verdict.id === "ui-only" ? "medium" : out.verdict.id === "client-entitlement" ? "low" : "info",
      confidence: out.verdict.label === "CONFIRMED" ? "confirmed" : out.verdict.label === "INFERRED" ? "inferred" : "unknown",
      title: "Gate " + out.id + " (" + out.typeName + ", " + (g.resource.plain || "") + "): " + (out.verdict.id ? out.verdict.name : "enforcement NOT DETERMINED") + " [" + (out.verdict.label === "UNKNOWN" ? "NOT DETERMINED" : out.verdict.label) + "]",
      detail: out.verdict.signals.map((s) => s.text).join("; ").slice(0, 900) || out.verdict.reason || null,
      evidence: out.verdict.signals.map((s) => s.ref).filter(Boolean).slice(0, 6), fingerprint: "gate|" + out.kind + "|" + (g.resource.template || "") + "|" + (out.type || "-"),
    }));
    return out;
  });
  const risk = decided.risk.map((r) => ({ kind: r.kind, state: r.state || null, op: r.op || null, plain: r.plain, label: r.label, signals: r.signals.map(strip) }));
  for (const r of risk) findings.push(makeFinding({ analyzer: A, rule: "gate.risk." + r.kind, category: "gate", severity: "info", confidence: r.label === "CONFIRMED" ? "confirmed" : "inferred", title: "Risk control (not the paywall): " + r.plain, evidence: r.signals.map((s) => s.ref).filter(Boolean).slice(0, 4), fingerprint: "gate-risk|" + r.kind + "|" + (r.state || r.op || "") }));
  return { findings, facts: { gate: {
    version: 1, site: obs.site, target: obs.target,
    states: obs.states.map((s) => ({ label: s.label, kind: s.kind, name: s.name, loggedIn: s.loggedIn, challenged: s.challenged, loads: s.loads.length, walledLoads: s.loads.filter((l) => l.wall).map((l) => l.step) })),
    reference: obs.reference, gates, risk, identity: decided.identity.slice(0, 10),
    answer, hidden, unchecked, checks, next, flow,
  } } };
}

module.exports = { run, extraChecks };
