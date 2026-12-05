"use strict";

// Analyzer registry and runner. Analyzers are PURE: run(view, facts) ->
// { findings, facts }. They never touch Electron, the filesystem or the
// network. A failing analyzer never takes the scan down: it is recorded in
// runs.analyzers and surfaces as an `unknown` coverage finding.
//
// view = { bundle, facts, findingsSoFar }: the bundle and the read-only facts
// written by the analyzers this one declares as inputs.

const { makeFinding, sortFindings } = require("../model/finding");
const secrets = require("./secrets");
const auth = require("./auth-context");
const summary = require("./summary");
const coverage = require("./coverage");
const sessionVerdict = require("./session-verdict");
const paywall = require("./paywall");
const staticJs = require("./static");
const posture = require("./posture");

// Analyzer DAG (v3 M2.8). Each analyzer declares the fact namespaces it
// reads (`inputs`) and writes (`outputs`). At load time the registry is
// sorted topologically; a cycle, a missing producer or two producers of one
// output is an error (tests load this module). Facts are frozen once written:
// a later analyzer can read them but never overwrite them.
// Fact namespaces whose `.graph` (nodes / edges / attrs with claims) the
// knowledge-graph builder ingests. A decoder analyzer adds its output name
// here and its entry to ANALYZERS_DECL; it never edits the builder.
const GRAPH_SOURCES = ["api", "authz", "botwall", "flows", "infra", "datamodel", "jsintel", "protocols", "provenance", "experiments", "pricing", "wasm"];

const ANALYZERS_DECL = [
  { id: "auth-context", version: 1, inputs: [], outputs: ["authContext"], run: auth.run },
  { id: "secrets", version: 3, inputs: [], outputs: ["secrets", "secretStats"], run: secrets.run },
  { id: "static", version: 1, inputs: [], outputs: ["static"], run: staticJs.run },
  { id: "summary", version: 1, inputs: ["authContext", "secrets"], outputs: ["summary"], run: (view) => { const s = summary.buildSummary(view.bundle, view.facts); return { findings: s.findings, facts: { summary: { lists: s.lists } } }; } },
  { id: "session-verdict", version: 1, inputs: [], outputs: ["loginVerdicts"], run: sessionVerdict.run },
  { id: "paywall", version: 1, inputs: [], outputs: ["paywall"], run: paywall.run },
  { id: "posture", version: 1, inputs: ["secrets", "static", "paywall"], outputs: ["posture"], run: posture.run },
  { id: "coverage", version: 1, inputs: [], outputs: [], run: coverage.run },
  { id: "api", version: 1, inputs: ["static", "jsintel"], outputs: ["api"], run: (view) => require("./api").run(view) },
  { id: "authz", version: 1, inputs: ["api", "paywall"], outputs: ["authz"], run: (view) => require("./authz").run(view) },
  { id: "botwall", version: 1, inputs: [], outputs: ["botwall"], run: (view) => require("./botwall").run(view) },
  { id: "flows", version: 1, inputs: ["api"], outputs: ["flows"], run: (view) => require("./flows").run(view) },
  { id: "provenance", version: 1, inputs: ["api"], outputs: ["provenance"], run: (view) => require("./provenance").run(view) },
  { id: "experiments", version: 1, inputs: ["static"], outputs: ["experiments"], run: (view) => require("./experiments").run(view) },
  { id: "pricing", version: 1, inputs: [], outputs: ["pricing"], run: (view) => require("./pricing").run(view) },
  { id: "meter", version: 1, inputs: ["paywall"], outputs: ["meter"], run: (view) => require("./meter").run(view) },
  { id: "wasm", version: 1, inputs: [], outputs: ["wasm"], run: (view) => require("./wasm").run(view) },
  { id: "validation", version: 1, inputs: ["static", "api"], outputs: ["validation"], run: (view) => require("./validation").run(view) },
  { id: "tiers", version: 1, inputs: ["authz", "experiments", "meter", "pricing"], outputs: ["tiers"], run: (view) => require("./tiers").run(view) },
  { id: "gate", version: 1, inputs: ["paywall", "meter", "botwall", "api", "static", "loginVerdicts", "pricing", "experiments"], outputs: ["gate"], run: (view) => require("./gate").run(view) },
  { id: "decoded", version: 1, inputs: ["api", "bkg", "paywall", "authz", "botwall", "provenance", "experiments", "pricing", "meter", "tiers"], outputs: ["decoded"], run: (view) => require("./decoded").run(view) },
  { id: "infra", version: 1, inputs: ["api"], outputs: ["infra"], run: (view) => require("./infra").run(view) },
  { id: "datamodel", version: 1, inputs: ["api"], outputs: ["datamodel"], run: (view) => require("./datamodel").run(view) },
  { id: "jsintel", version: 1, inputs: [], outputs: ["jsintel"], run: (view) => require("./jsintel").run(view) },
  { id: "protocols", version: 1, inputs: ["static"], outputs: ["protocols"], run: (view) => require("./protocols").run(view) },
  { id: "bkg", version: 1, inputs: ["static", "paywall", "posture", "summary", "loginVerdicts"].concat(GRAPH_SOURCES), outputs: ["bkg"], run: (view) => require("./bkg").run(view, GRAPH_SOURCES) },
];

function topoSort(decl) {
  const producer = new Map();
  for (const a of decl) for (const o of a.outputs) {
    if (producer.has(o)) throw new Error("analyzer DAG: two producers of facts." + o + " (" + producer.get(o) + ", " + a.id + ")");
    producer.set(o, a.id);
  }
  for (const a of decl) for (const i of a.inputs) if (!producer.has(i)) throw new Error("analyzer DAG: " + a.id + " reads facts." + i + " but nothing produces it");
  const byId = new Map(decl.map((a) => [a.id, a]));
  const out = [], state = new Map();
  const visit = (a, stack) => {
    if (state.get(a.id) === 2) return;
    if (state.get(a.id) === 1) throw new Error("analyzer DAG: cycle " + stack.concat(a.id).join(" -> "));
    state.set(a.id, 1);
    for (const i of a.inputs) visit(byId.get(producer.get(i)), stack.concat(a.id));
    state.set(a.id, 2); out.push(a);
  };
  for (const a of decl) visit(a, []);
  return out;
}

const ANALYZERS = topoSort(ANALYZERS_DECL).map((a) => Object.assign({ after: a.inputs.map((i) => ANALYZERS_DECL.find((x) => x.outputs.includes(i)).id) }, a));

function runAnalyzers(bundle) {
  const facts = {};
  const findings = [];
  const runs = [];
  for (const a of ANALYZERS) {
    const t0 = Date.now();
    try {
      const view = { bundle, facts, findingsSoFar: findings.slice() };
      const r = a.run(view, facts) || {};
      for (const [k, v] of Object.entries(r.facts || {})) {
        if (Object.prototype.hasOwnProperty.call(facts, k)) throw new Error("facts." + k + " already written (by another analyzer)");
        facts[k] = v && typeof v === "object" ? Object.freeze(v) : v;
      }
      findings.push(...(r.findings || []));
      runs.push({ id: a.id, version: a.version, status: "ok", durationMs: Date.now() - t0, findings: (r.findings || []).length });
    } catch (e) {
      runs.push({ id: a.id, version: a.version, status: "failed", error: String(e && e.message || e), durationMs: Date.now() - t0 });
      findings.push(makeFinding({
        analyzer: "coverage@1", rule: "coverage.analyzer-failed", category: "coverage", severity: "medium", confidence: "unknown",
        title: "Analyzer '" + a.id + "' FAILED (" + String(e && e.message || e).slice(0, 160) + ") - its findings are NOT DETERMINED.",
        fingerprint: "analyzer-failed|" + a.id,
      }));
    }
  }
  // De-duplicate by id (the summary restates secrets): keep the most specific
  // one - the stronger confidence, then the one with more evidence refs.
  const CONF_RANK = { confirmed: 3, contradicted: 3, inferred: 2, unverified: 1, unknown: 0 };
  const better = (a, b) => (CONF_RANK[a.confidence] || 0) - (CONF_RANK[b.confidence] || 0) || (a.evidence || []).length - (b.evidence || []).length;
  const byId = new Map();
  for (const f of findings) { const prev = byId.get(f.id); if (!prev || better(f, prev) > 0) byId.set(f.id, f); }
  return { findings: sortFindings(Array.from(byId.values())), facts, runs };
}

module.exports = { ANALYZERS, ANALYZERS_DECL, GRAPH_SOURCES, topoSort, runAnalyzers };
