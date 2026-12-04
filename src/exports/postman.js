"use strict";

// Postman Collection v2.1 of the decoded API (v3 M9). Value-free: path
// parameters are named variables with empty values, bodies are synthesized
// examples, credentials are {{placeholders}}. Third-party (out of scope)
// operations are not included; code-only operations go into their own folder.

const { openapiPath, toJsonSchema, exampleOf } = require("../api/openapi");
const { BANNER, provenance, safeVar } = require("./common");

function buildPostman(bundle) {
  const ops = ((bundle && bundle.facts && bundle.facts.api && bundle.facts.api.operations) || []).filter((o) => !o.outOfScope);
  const hosts = Array.from(new Set(ops.map((o) => o.host)));
  const varOf = new Map(hosts.map((h) => [h, "base_" + safeVar(h)]));
  const item = (o) => {
    const p = openapiPath(o.template);
    const segs = p.path.split("/").filter(Boolean).map((s) => s.replace(/^\{(.+)\}$/, ":$1"));
    const header = [];
    const bearer = (o.auth || []).some((a) => a.scheme === "bearer");
    if (bearer) header.push({ key: "Authorization", value: "Bearer {{token}}", description: "placeholder: the decoded API takes a Bearer token" });
    for (const h of o.headers || []) if (!/^authorization$/i.test(h)) header.push({ key: h, value: "", disabled: true, description: "header observed on this operation (value not recorded)" });
    const req = {
      method: o.method,
      header,
      url: {
        raw: "{{" + varOf.get(o.host) + "}}/" + segs.join("/") + ((o.query || []).length ? "?" + o.query.map((q) => q.name + "=").join("&") : ""),
        host: ["{{" + varOf.get(o.host) + "}}"],
        path: segs,
        variable: p.params.map((x) => ({ key: x.name, value: "", description: "path parameter (" + x["x-rs-segment-class"] + ")" })),
        query: (o.query || []).map((q) => ({ key: q.name, value: "", disabled: true })),
      },
      description: "Observed " + o.count + "x" + (o.codeOnly ? " (referenced in code, never called)" : "") + "; styles: " + (o.styles || []).join(", ") + "; confidence: " + (o.confidence || "?") + ".",
    };
    if (o.request && o.request.shape) {
      const schema = toJsonSchema(o.request.shape);
      req.body = { mode: "raw", raw: JSON.stringify(exampleOf(schema), null, 2), options: { raw: { language: "json" } } };
      if (!header.some((h) => /^content-type$/i.test(h.key))) header.push({ key: "Content-Type", value: o.request.mime || "application/json" });
    }
    return { name: o.method + " " + p.path, request: req, response: [] };
  };
  const folders = [];
  for (const h of hosts) {
    const seen = ops.filter((o) => o.host === h && !o.codeOnly), code = ops.filter((o) => o.host === h && o.codeOnly);
    const f = { name: h, item: seen.map(item) };
    if (code.length) f.item.push({ name: "Referenced in code (never called)", item: code.map(item) });
    folders.push(f);
  }
  return {
    info: {
      name: "Decoded API of " + (hosts[0] || "target") + " (reconstructed, not official)",
      schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
      description: BANNER + " Provenance: " + JSON.stringify(provenance(bundle)),
    },
    item: folders,
    variable: hosts.map((h) => ({ key: varOf.get(h), value: ((ops.find((o) => o.host === h) || {}).scheme || "https") + "://" + h })).concat(ops.some((o) => (o.auth || []).some((a) => a.scheme === "bearer")) ? [{ key: "token", value: "" }] : []),
  };
}

module.exports = { buildPostman };
