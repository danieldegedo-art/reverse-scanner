"use strict";

// Confidence-categorized summary (report section 17) as real Findings.
//
// buildSummary(bundle, facts) reads the bundle's passes and the facts so far
// (the same template input as the text report), so the report and the
// bundle always carry the same statements. Each statement becomes a Finding
// with evidence references.

const { makeFinding } = require("../model/finding");
const { primaryEvidence, guestEvidence } = require("../model/evidence");
const { redactUrl } = require("../redact/mask");
const { parseUrl, hostPath, apiEndpoints, hostCounts, makeFirstParty, isFalseLike } = require("./derive");

const ANALYZER = "summary@1";

function buildSummary(bundle, factsArg) {
  const facts = factsArg || bundle.facts || {};
  const scan = bundle.scan || {};
  const auth = primaryEvidence(bundle);
  const guest = guestEvidence(bundle);
  const net = Array.isArray(auth.requests) ? auth.requests : [];
  const secrets = Array.isArray(facts.secrets) ? facts.secrets : [];
  const targetUrl = scan.target || auth.requestedUrl || "(unknown)";
  const targetHost = (parseUrl(targetUrl) || {}).hostname || "";
  const firstParty = makeFirstParty(targetHost);
  const pass = auth.label || (scan.sessionApplied ? "session" : "guest-primary");
  const sessionApplied = !!scan.sessionApplied;
  const reachable = auth.reachable != null ? auth.reachable : auth.ok;
  const dom = auth.dom || {};
  const domOk = !!(auth.dom && auth.dom.ok);
  const pw = dom.paywall || {};
  const ac = dom.content || {};
  const hosts = hostCounts(net);
  const eps = apiEndpoints(net, firstParty);
  const fails = secrets.filter((s) => s.confidence === "confirmed" && !s.publicByDesign);
  const susp = secrets.filter((s) => s.confidence === "suspected");
  const guestOk = guest && guest.attempted && (guest.reachable != null ? guest.reachable : guest.ok);
  const mainDoc = net.find((r) => r.isDocument);

  const items = []; // { confidence, title, rule, category, severity, evidence }
  const add = (confidence, rule, category, title, evidence, severity) =>
    items.push({ confidence, rule, category, title, evidence: evidence || [], severity: severity || "info" });
  const reqRef = (r) => (r ? { t: "req", pass, id: r.requestId } : null);
  const stepRef = (id) => ({ t: "step", pass, id });
  const domRef = (id) => ({ t: "dom", pass, id });

  // CONFIRMED (directly observed facts)
  if (reachable) add("confirmed", "structure.reachable", "structure", "Target responded to the " + (sessionApplied ? "session" : "guest (no session)") + " request: HTTP " + (auth.status || "?") + " at " + redactUrl((dom.location && dom.location.href) || auth.finalUrl || targetUrl) + ".", [reqRef(mainDoc) || stepRef("navigation")]);
  if (net.length) add("confirmed", "network.observed", "network", net.length + " network request(s) across " + hosts.size + " host(s) were directly observed.", [stepRef("network")]);
  if (eps.length) add("confirmed", "network.api-endpoints", "network", eps.length + " distinct API/data endpoint(s) were observed being called by the page.", eps.slice(0, 5).map((e) => ({ t: "req", pass, id: e.requestIds[0] })));
  if (domOk && pw.providerScripts && pw.providerScripts.length) add("confirmed", "paywall.provider-script", "paywall", "Known paywall-provider script(s) loaded: " + pw.providerScripts.map(redactUrl).join(", ") + ".", [domRef("paywall.providerScripts")]);
  if (domOk && dom.jsonld && dom.jsonld.some((b) => "isAccessibleForFree" in b)) add("confirmed", "paywall.jsonld-marker", "paywall", "schema.org isAccessibleForFree marker present in page JSON-LD.", [domRef("jsonld")]);
  if (domOk && pw.overlayElements) add("confirmed", "paywall.overlay", "paywall", pw.overlayElements + " blocking overlay element(s) (fixed, high z-index) present in the DOM (may also be consent/cookie banners).", [domRef("paywall.overlayElements")]);
  if (domOk && pw.blurredElements) add("confirmed", "paywall.blur", "paywall", pw.blurredElements + " element(s) with CSS blur present (common 'teaser' paywall technique).", [domRef("paywall.blurredElements")]);
  fails.forEach((f) => add("confirmed", "secret." + f.patternId, "secrets", "Secret pattern '" + f.label + "' matched in " + f.source + " (value redacted).", [{ t: "evt", pass: f.pass || pass, id: f.evt }], f.severity));
  // Fingerprints are heuristics (one DOM signal each): INFERRED, never CONFIRMED.
  // Page-world globals are reported by the page itself and labelled so.
  if (domOk && dom.frameworks && dom.frameworks.length) add("inferred", "structure.frameworks", "structure", "Front-end stack fingerprints (DOM heuristics): " + dom.frameworks.join(", ") + ".", [domRef("frameworks")]);
  const pageReported = (domOk && (dom.frameworksPageReported || [])) || [];
  if (pageReported.length) add("inferred", "structure.frameworks-page-reported", "structure", "Front-end globals reported by the page itself (page world, spoofable): " + pageReported.join(", ") + ".", [domRef("pageGlobals")]);

  // INFERRED (reasoned, clearly labeled)
  const gc2 = (guestOk && guest.dom && guest.dom.content) || null;
  if (sessionApplied && gc2 && domOk && ac.wordCountApprox != null) {
    const delta = (ac.wordCountApprox || 0) - (gc2.wordCountApprox || 0);
    const ev = [domRef("content"), { t: "dom", pass: guest.label || "guest", id: "content" }];
    if (delta > 100) add("inferred", "paywall.content-delta", "paywall", "Session view exposes ~" + delta + " more words than guest view -> session likely unlocks gated content (INFERENCE from content delta).", ev);
    else if (delta < -100) add("inferred", "paywall.content-delta", "paywall", "Guest view shows more text than session view -> session view may replace article with account UI (INFERENCE).", ev);
    else add("inferred", "paywall.content-delta", "paywall", "Session and guest content volume are similar (Δ~" + delta + " words) -> paywall gating not clearly reflected in raw text (INFERENCE; may be client-side obscuring or server gating).", ev);
  }
  if (domOk) {
    const families = [];
    if ((pw.totalIndicators || 0) > 0) families.push("DOM keyword tokens");
    if ((pw.providerScripts || []).length) families.push("paywall-provider script");
    if ((dom.jsonld || []).some((b) => isFalseLike(b.isAccessibleForFree) || (b.hasPart || []).some((p) => isFalseLike(p.isAccessibleForFree)))) families.push("JSON-LD isAccessibleForFree=false");
    if ((pw.overlayElements || 0) > 0 || (pw.blurredElements || 0) > 0) families.push("overlay/blur");
    if (families.length >= 2) add("inferred", "paywall.surface", "paywall", "Page exhibits paywall characteristics from " + families.length + " independent signal families (" + families.join(", ") + ") -> this is a gated/paywalled surface (INFERENCE from combined signals).", [domRef("paywall")]);
    else if (families.length === 1) add("unverified", "paywall.single-signal", "paywall", "Only one paywall signal family observed (" + families[0] + ") - not enough to infer a paywall.", [domRef("paywall")]);
  }
  if ((facts.authContext || { observed: [], inferred: [], mechanisms: [] }) && (facts.authContext || { observed: [], inferred: [], mechanisms: [] }).inferred && (facts.authContext || { observed: [], inferred: [], mechanisms: [] }).inferred.length)
    add("inferred", "auth.storage-tokens", "auth", "Authentication may use: " + (facts.authContext || { observed: [], inferred: [], mechanisms: [] }).inferred.join("; ") + " (INFERENCE from storage key names).", [domRef("storage")]);
  susp.forEach((f) => add("inferred", "secret.suspected", "secrets", "Possible secret near '" + (f.keyName || "?") + "' in " + f.source + " - low confidence, treat as INFERENCE until verified.", [{ t: "evt", pass: f.pass || pass, id: f.evt }], f.severity));

  // UNVERIFIED (observed but not confirmed)
  net.filter((r) => /xhr|fetch/i.test(r.resourceType || "") && !r.bodyCaptured).slice(0, 15).forEach((r) => {
    const u = parseUrl(r.url);
    add("unverified", "network.body-not-captured", "coverage", "Endpoint observed but response body not captured" + (r.bodyStatus ? " (" + r.bodyStatus + ")" : "") + ": " + (r.method || "GET") + " " + (u ? hostPath(u) : redactUrl(r.url)) + ".", [reqRef(r)]);
  });
  const bs = auth.bodyStats || null;
  if (bs && bs.truncated) add("unverified", "coverage.bodies-truncated", "coverage", bs.truncated + " response bodies were truncated at the per-body cap; only their first part was secret-scanned.", [stepRef("bodies")]);
  if (bs && (bs.skippedCap || bs.failed)) add("unverified", "coverage.bodies-missing", "coverage", (bs.skippedCap || 0) + " body(ies) skipped by the per-pass cap and " + (bs.failed || 0) + " body fetch(es) failed - those resources were NOT secret-scanned.", [stepRef("bodies")]);
  if (bs && bs.skipped) add("unverified", "coverage.bodies-skipped", "coverage", bs.skipped + " response bodies were skipped (size/type caps) and not secret-scanned.", [stepRef("bodies")]);

  // UNKNOWN / NOT OBSERVED
  add("unknown", "access.server-side-enforcement", "access", "Server-side entitlement/authorization logic: NOT OBSERVABLE from the client. This tool cannot confirm whether the server enforces access - only what the browser sees.");
  if (!sessionApplied) add("unknown", "access.no-session-view", "access", "Authenticated view: NOT AVAILABLE (" + (scan.sessionPresent ? "saved session could not be applied" : "no saved session") + "), so the access difference could not be measured.");
  else if (!guestOk) add("unknown", "access.no-guest-view", "access", "Guest (unauthenticated) comparison: NOT AVAILABLE, so the exact access difference could not be measured.");
  if (!eps.some((e) => /entitle|subscription|access|member|paywall|account|me\b|user/i.test(e.path))) add("unknown", "access.no-entitlement-endpoint", "access", "No obvious entitlement/subscription API endpoint was observed by name (UNKNOWN - may be server-rendered or named differently).");
  add("unknown", "access.bypass-not-tested", "access", "Whether any observed endpoint is exploitable for access-without-payment: NOT TESTED (this tool only maps and observes; it does not attempt bypass).");

  const lists = { confirmed: [], inferred: [], unverified: [], unknown: [] };
  for (const it of items) lists[it.confidence].push(it.title);
  // Secret statements are restated here for the report; their Findings come
  // from the secrets analyzer, so they are not duplicated.
  const findings = items.filter((it) => !/^secret\./.test(it.rule)).map((it) => makeFinding({
    analyzer: ANALYZER, rule: it.rule, category: it.category, severity: it.severity, confidence: it.confidence,
    title: it.title, passes: [pass], evidence: it.evidence.filter((e) => e && e.id != null),
    fingerprint: it.rule + "|" + it.title.replace(/\d+/g, "#"),
  }));
  return { lists, findings };
}

module.exports = { buildSummary, ANALYZER };
