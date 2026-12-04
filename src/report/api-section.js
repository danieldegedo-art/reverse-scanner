"use strict";

// Report section: the decoded API contract (v3 M3). Value-free: templates,
// field paths and types, statuses per state, contract metadata.

const { toJsonSchema } = require("../api/openapi");
const { flattenShape } = require("../protocols/shapes");

function renderApiSection(push, api) {
  if (!api) { push("  NOT DETERMINED: the API decoder did not run."); return; }
  const ops = api.operations || [];
  const seen = ops.filter((o) => !o.codeOnly), code = ops.filter((o) => o.codeOnly);
  const st = api.stats || {};
  push("  Decoded operations: " + seen.length + " observed" + (code.length ? ", " + code.length + " referenced in first-party code but never called" : "") + (st.mergedBySchema ? "; " + st.mergedBySchema + " literal path(s) merged into templates by response shape" : "") + (st.droppedOps ? "; " + st.droppedOps + " beyond the " + st.caps.operations + "-operation cap (NOT DETERMINED)" : "") + ". Exports: openapi.json (OpenAPI 3.1, reconstructed, not official), api.d.ts, postman.json; plus bom.cdx.json and bkg.json.");
  if (!seen.length) { push("  No API-like requests were observed in this scan (the page may render server-side; see section 7 for every request)."); }
  for (const o of seen.slice(0, 40)) {
    push("    " + (o.firstParty ? "[1P] " : "[3P] ") + o.method.padEnd(6) + " " + o.host + o.template + "   [" + o.styles.join("+") + "]  x" + o.count + (o.merged ? "  (" + o.merged + " paths merged)" : "") + (o.outOfScope ? "  OUT OF SCOPE: third-party API, integration facts only" : ""));
    const parts = [];
    parts.push("status " + Object.entries(o.statusByState || {}).map(([s, v]) => s + "=" + v.join("/")).join(" "));
    const enf = (o.auth || []).find((a) => a.scheme === "enforcement");
    const schemes = (o.auth || []).filter((a) => a.scheme !== "enforcement").map((a) => a.scheme + (a.cookies ? "(" + a.cookies.slice(0, 3).join(",") + ")" : a.headers ? "(" + a.headers.join(",") + ")" : ""));
    if (schemes.length || enf) parts.push("auth " + (schemes.join("+") || "none seen") + (enf ? " - " + (enf.enforcement.required === true ? "REQUIRED" : enf.enforcement.required === false ? "not required" : "enforcement UNKNOWN") + " [" + enf.enforcement.label + ": " + enf.enforcement.reason + "]" : ""));
    if (o.pagination) parts.push("pagination " + o.pagination.style + (o.pagination.params.length ? "(" + o.pagination.params.join(",") + ")" : ""));
    if (o.rateLimit) parts.push("rate limit " + JSON.stringify(o.rateLimit).replace(/"/g, ""));
    if (o.errors) parts.push("errors " + o.errors.join(" | "));
    if (o.versioning) parts.push("versioning " + o.versioning.join(", "));
    if (o.caching) parts.push(Object.keys(o.caching).join("+"));
    push("          " + parts.join("; "));
    if (o.query && o.query.length) push("          query: " + o.query.map((q) => q.name).slice(0, 15).join(", "));
    if (o.request && o.request.shape) push("          request: " + flattenShape(o.request.shape, { max: 12 }).filter((f) => f.type !== "object").map((f) => f.path.replace(/^\$\./, "") + ":" + f.type + (f.format ? "(" + f.format + ")" : "")).join(", ") + (o.request.keysOnly ? " (keys only)" : ""));
    for (const [status, r] of Object.entries(o.responses || {}).slice(0, 3)) {
      if (!r.shape) continue;
      const fields = flattenShape(r.shape, { max: 14 }).filter((f) => f.type !== "object");
      push("          " + status + ": " + fields.map((f) => f.path.replace(/^\$\.?/, "") + ":" + f.type + (f.format ? "(" + f.format + ")" : "") + (f.optional ? "?" : "") + (f.nullable ? "|null" : "")).join(", ") + (fields.length >= 14 ? ", ..." : ""));
    }
  }
  if (seen.length > 40) push("    ... and " + (seen.length - 40) + " more (openapi.json, bundle.json facts.api).");
  if (code.length) {
    push("  In first-party code, never called in this scan (INFERRED; the tool did not request them):");
    code.slice(0, 15).forEach((o) => push("    " + o.method.padEnd(6) + " " + o.host + o.template + (o.tags && o.tags.length ? "  [" + o.tags.join(", ") + "]" : "")));
    if (code.length > 15) push("    ... and " + (code.length - 15) + " more.");
  }
  const sug = api.suggestedFirstParty || [];
  if (sug.length) {
    push("  Hosts on other domains that look first-party (SUGGESTED ONLY, not added to the scope; they are treated as third-party until you add them under Scope):");
    sug.slice(0, 10).forEach((s) => push("    " + s.host + "  [" + s.strength + ": " + s.signals.join(", ") + "]  x" + s.count));
  }
  void toJsonSchema;
}

module.exports = { renderApiSection };
