"use strict";

// Feature flags and experiments decoder (v3 M8). Recognises the payloads of
// the common client-side flag / experiment services the page loads and
// returns value-free records: flag names (when publishable identifiers),
// value TYPES, booleans, variation indices / variant names (identifiers),
// traffic splits (configuration, not personal data) and the NAMES of the
// targeting attributes - never attribute values, never JSON flag payloads,
// never string flag values.
//
//   LaunchDarkly  client-side evalx (and stream "put" bodies)
//   Statsig       /v1/initialize (names hashed with djb2 / sha256 - mapped
//                 back later from flag names found in the site's own code)
//   GrowthBook    /api/features/<clientKey>
//   Optimizely    datafiles (experiments, variations, traffic allocation)
//   PostHog       /decide and /flags
// Pure; runs in the body worker through the decoder registry.

const { mayPublishIdentifier } = require("../redact/publish");

const MAX = 300;
// djb2 hashes travel as "sh:<8 hex>" (the registry's sanitizer keeps that form).
const hexHash = (dec) => "sh:" + (Number(dec) >>> 0).toString(16).padStart(8, "0");
const name = (s) => (typeof s === "string" && s.length <= 120 && mayPublishIdentifier(s) ? s : null);
const typeOf = (v) => (v === null ? "null" : Array.isArray(v) ? "json" : typeof v === "object" ? "json" : typeof v);
const boolOrType = (v) => (typeof v === "boolean" ? v : typeOf(v));

function vendorOf(meta) {
  const u = String(meta.url || "");
  if (/launchdarkly\.(com|us)\/(sdk\/evalx|eval)\//.test(u) || /\/sdk\/evalx\//.test(u)) return "launchdarkly";
  if (/(featuregates\.org|statsigapi\.net|api\.statsig\.com|statsig\.[a-z.]+)\/v1\/initialize/.test(u) || /\/v1\/initialize(\?|$)/.test(u)) return "statsig";
  if (/\/api\/features\/[\w-]+/.test(u) || /growthbook/.test(u)) return "growthbook";
  if (/cdn\.optimizely\.com\/(datafiles|public)\//.test(u) || /optimizely\.com\/datafiles\//.test(u)) return "optimizely";
  if (/posthog\.com\/(decide|flags)\/?/.test(u) || /\/(decide|flags)\/\?v=\d/.test(u)) return "posthog";
  return null;
}

function launchdarkly(j) {
  const flags = [];
  for (const [k, f] of Object.entries(j || {}).slice(0, MAX)) {
    if (!f || typeof f !== "object" || !("value" in f || "variation" in f)) continue;
    flags.push({ name: name(k), value: boolOrType(f.value), variation: Number.isInteger(f.variation) ? f.variation : null, tracked: !!f.trackEvents, reason: f.reason && typeof f.reason.kind === "string" ? f.reason.kind : null });
  }
  return flags.length ? [{ kind: "flags", vendor: "launchdarkly", flags, count: flags.length, unnamed: flags.filter((x) => !x.name).length }] : [];
}

function statsig(j) {
  if (!j || typeof j !== "object" || !(j.feature_gates || j.dynamic_configs)) return [];
  const hashed = j.hash_used || (j.feature_gates && Object.keys(j.feature_gates).every((k) => /^\d+$/.test(k)) ? "djb2" : "none");
  const gates = [], experiments = [];
  for (const [k, g] of Object.entries(j.feature_gates || {}).slice(0, MAX)) gates.push({ name: hashed === "none" ? name(g && g.name || k) : null, hash: hashed === "djb2" && /^\d{1,10}$/.test(k) ? hexHash(k) : null, value: !!(g && g.value), rule: g && typeof g.rule_id === "string" && /^(default|disabled|layerAssignment|launchedGroup|[\w-]{1,40})$/.test(g.rule_id) && !/\d{6,}/.test(g.rule_id) ? g.rule_id : null });
  for (const [k, c] of Object.entries(j.dynamic_configs || {}).slice(0, MAX)) {
    if (!c || typeof c !== "object") continue;
    experiments.push({ name: hashed === "none" ? name(c.name || k) : null, hash: hashed === "djb2" && /^\d{1,10}$/.test(k) ? hexHash(k) : null, experiment: !!(c.is_experiment_active || c.is_user_in_experiment), inExperiment: !!c.is_user_in_experiment, group: name(c.group_name || c.group) || null, valueKeys: c.value && typeof c.value === "object" ? Object.keys(c.value).filter((x) => mayPublishIdentifier(x)).slice(0, 20) : [] });
  }
  return [{ kind: "flags", vendor: "statsig", hashUsed: String(hashed).slice(0, 10), gates, experiments, layers: Object.keys(j.layer_configs || {}).length, count: gates.length + experiments.length }];
}

function conditionKeys(c, out, depth) {
  if (!c || typeof c !== "object" || depth > 6 || out.size > 40) return out;
  for (const [k, v] of Object.entries(c)) { if (!/^\$/.test(k) && mayPublishIdentifier(k)) out.add(k); conditionKeys(v, out, depth + 1); }
  return out;
}

function growthbook(j) {
  if (!j || typeof j !== "object" || !j.features || typeof j.features !== "object") return [];
  const flags = [], experiments = [], attributes = new Set();
  for (const [k, f] of Object.entries(j.features).slice(0, MAX)) {
    const rules = Array.isArray(f && f.rules) ? f.rules : [];
    for (const r of rules) { conditionKeys(r.condition, attributes, 0); if (typeof r.hashAttribute === "string" && mayPublishIdentifier(r.hashAttribute)) attributes.add(r.hashAttribute); }
    const exp = rules.filter((r) => Array.isArray(r.variations));
    flags.push({ name: name(k), value: boolOrType(f && f.defaultValue), rules: rules.length, forced: rules.filter((r) => "force" in r).length, experiments: exp.length });
    for (const r of exp) experiments.push({ key: name(r.key || k), variations: r.variations.length, weights: Array.isArray(r.weights) ? r.weights.slice(0, 10).map((w) => Math.round(Number(w) * 1000) / 1000) : null, coverage: typeof r.coverage === "number" ? r.coverage : null });
  }
  return [{ kind: "flags", vendor: "growthbook", flags, experiments, attributes: Array.from(attributes).slice(0, 40), encrypted: !!j.encryptedFeatures, count: flags.length }];
}

function optimizely(j) {
  if (!j || typeof j !== "object" || !Array.isArray(j.experiments) || !("projectId" in j || "version" in j)) return [];
  const experiments = j.experiments.slice(0, MAX).map((e) => {
    const alloc = Array.isArray(e.trafficAllocation) ? e.trafficAllocation : [];
    const splits = []; let prev = 0;
    for (const a of alloc.slice(0, 20)) { const end = Number(a.endOfRange) || 0; splits.push(Math.round((end - prev) / 100) / 100); prev = end; }
    return { key: name(e.key), status: name(e.status), variations: (e.variations || []).slice(0, 20).map((v) => name(v.key)), split: splits, audiences: (e.audienceIds || []).length };
  });
  const attributes = (j.attributes || []).slice(0, 60).map((a) => name(a.key)).filter(Boolean);
  const flags = (j.featureFlags || []).slice(0, MAX).map((f) => ({ name: name(f.key), experiments: (f.experimentIds || []).length, variables: (f.variables || []).map((v) => name(v.key)).filter(Boolean).slice(0, 20) }));
  return [{ kind: "flags", vendor: "optimizely", experiments, flags, attributes, audiences: (j.audiences || []).length, count: experiments.length + flags.length }];
}

function posthog(j) {
  if (!j || typeof j !== "object") return [];
  const flags = [];
  if (j.flags && typeof j.flags === "object") for (const [k, f] of Object.entries(j.flags).slice(0, MAX)) flags.push({ name: name(k), value: f && typeof f.enabled === "boolean" ? f.enabled : null, variant: f && typeof f.variant === "string" ? name(f.variant) : null });
  else if (j.featureFlags && typeof j.featureFlags === "object") for (const [k, v] of Object.entries(j.featureFlags).slice(0, MAX)) flags.push({ name: name(k), value: typeof v === "boolean" ? v : null, variant: typeof v === "string" ? name(v) : null });
  else return [];
  return [{ kind: "flags", vendor: "posthog", flags, count: flags.length, payloads: Object.keys(j.featureFlagPayloads || {}).length }];
}

const DECODE = { launchdarkly, statsig, growthbook, optimizely, posthog };

module.exports = {
  id: "flags", version: 1, transports: ["http-body", "sse"],
  sniff(meta, head) {
    if (meta.dir === "request") return 0;
    const v = vendorOf(meta);
    if (v) return 0.9;
    // A self-hosted GrowthBook / Optimizely datafile without a telltale URL.
    const h = String(head || "");
    return /^\s*\{\s*"(features|status|version|projectId|accountId)"/.test(h) && /"features"\s*:\s*\{|"experiments"\s*:\s*\[/.test(h) ? 0.6 : 0;
  },
  decode(input, ctx) {
    let j = null;
    const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf8") : "";
    ctx.budget.take(Math.ceil(text.length / 64));
    try { j = JSON.parse(text); } catch (e) {
      // SSE body: LaunchDarkly "put" events carry the whole flag set.
      const m = /(?:^|\n)event:\s*put\s*\ndata:\s*(\{[\s\S]*?\})\s*(?:\n\n|$)/.exec(text);
      if (m) { try { j = JSON.parse(m[1]); } catch (e2) { j = null; } }
    }
    if (!j) return { records: [] };
    const v = vendorOf(input.meta || {}) || (j.features ? "growthbook" : Array.isArray(j.experiments) ? "optimizely" : null);
    if (!v) return { records: [] };
    return { records: DECODE[v](j) };
  },
};

// Statsig's djb2 (32-bit, unsigned decimal string): maps hashed gate / config
// names back to names the site's own code mentions.
function djb2(s) {
  let h = 0;
  for (let i = 0; i < s.length; i++) { h = (h << 5) - h + s.charCodeAt(i); h = h & h; }
  return String(h >>> 0);
}
module.exports.djb2 = djb2;
module.exports.hexHash = hexHash;
module.exports.vendorOf = vendorOf;
