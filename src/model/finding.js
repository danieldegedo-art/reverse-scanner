"use strict";

// Finding schema. Every analyzer emits findings through makeFinding(), which
// enforces the honesty rules:
//  - confidence is one of confirmed | inferred | unverified | unknown
//  - anything but `unknown` must cite at least one evidence reference
//    (strict mode throws; otherwise the finding is tagged "no-evidence-ref")
//  - ids are stable across scans: analyzer + hash(rule + fingerprint), where
//    the fingerprint is a normalized location (no timestamps, no values)
//
// EvidenceRef: { t: 'req'|'evt'|'blob'|'dom'|'cookie'|'step'|'finding'|'map', pass?, id, note? }

const crypto = require("crypto");

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
// "contradicted": two pieces of evidence imply incompatible values (both are
// cited). "unverified" is kept for compatibility and rendered as INFERRED.
const CONFIDENCES = ["confirmed", "contradicted", "inferred", "unverified", "unknown"];
const CATEGORIES = ["gate", "paywall", "network", "payment", "secrets", "headers", "cookies", "cors", "csp", "tls", "pci", "privacy", "structure", "coverage", "auth", "access", "scripts"];

function strict() { return process.env.RS_STRICT_FINDINGS === "1"; }

function makeFinding(f) {
  const errs = [];
  if (!f || typeof f !== "object") throw new Error("finding must be an object");
  if (!f.analyzer) errs.push("analyzer");
  if (!f.rule) errs.push("rule");
  if (!CATEGORIES.includes(f.category)) errs.push("category(" + f.category + ")");
  if (!SEVERITIES.includes(f.severity)) errs.push("severity(" + f.severity + ")");
  if (!CONFIDENCES.includes(f.confidence)) errs.push("confidence(" + f.confidence + ")");
  if (!f.title) errs.push("title");
  if (errs.length) throw new Error("invalid finding: " + errs.join(", ") + " :: " + JSON.stringify(f).slice(0, 200));
  const evidence = Array.isArray(f.evidence) ? f.evidence.filter(Boolean) : [];
  const tags = Array.isArray(f.tags) ? f.tags.slice() : [];
  if (f.confidence !== "unknown" && !evidence.length) {
    if (strict()) throw new Error("finding without evidence: " + f.rule + " :: " + f.title);
    if (!tags.includes("no-evidence-ref")) tags.push("no-evidence-ref");
  }
  const fingerprint = String(f.fingerprint || f.title);
  const id = String(f.analyzer).split("@")[0] + ":" + crypto.createHash("sha1").update(f.rule + "|" + fingerprint).digest("hex").slice(0, 12);
  return {
    id,
    analyzer: f.analyzer,
    rule: f.rule,
    category: f.category,
    severity: f.severity,
    confidence: f.confidence,
    title: String(f.title),
    detail: f.detail ? String(f.detail) : null,
    passes: Array.isArray(f.passes) ? f.passes : [],
    evidence,
    data: f.data || null,
    refs: Array.isArray(f.refs) ? f.refs : [],
    tags,
    fingerprint,
  };
}

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const CONF_RANK = { confirmed: 0, contradicted: 1, inferred: 2, unverified: 3, unknown: 4 };
function sortFindings(list) {
  return list.slice().sort((a, b) => (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || (CONF_RANK[a.confidence] - CONF_RANK[b.confidence]) || a.id.localeCompare(b.id));
}

module.exports = { makeFinding, sortFindings, SEVERITIES, CONFIDENCES, CATEGORIES };
