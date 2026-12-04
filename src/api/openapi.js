"use strict";

// Shape -> JSON Schema, and the OpenAPI 3.1 document of the decoded API
// (v3 M3). Pure. No observed value ever reaches the output: examples are
// synthesized (src/redact/publish.js), enum literals are never copied from
// traffic here, every operation carries x-rs-* provenance.

const { exampleFor, mayPublishIdentifier } = require("../redact/publish");

const FORMAT_MAP = { "date-time": "date-time", date: "date", uuid: "uuid", email: "email", uri: "uri", "uri-reference": "uri-reference", ulid: null, objectid: null, jwt: null, phone: null };

// shape (src/protocols/shapes.js) -> JSON Schema (draft 2020-12, as OpenAPI 3.1 uses)
function toJsonSchema(s, depth) {
  const d = depth || 0;
  if (!s || d > 24) return {};
  switch (s.t) {
    case "object": {
      const props = {}, required = [];
      for (const [k, v] of Object.entries(s.k || {})) {
        if (!mayPublishIdentifier(k) && !/^\[key:/.test(k)) continue;
        props[k] = toJsonSchema(v, d + 1);
        if (v.p != null && s.n != null && v.p >= s.n && s.n >= 2) required.push(k);
      }
      const out = { type: "object", properties: props };
      if (required.length) out.required = required.sort();
      if (s.n === 1) out["x-rs-required"] = "UNKNOWN (one sample)";
      return out;
    }
    case "map": return { type: "object", additionalProperties: toJsonSchema(s.of, d + 1), "x-rs-map-keys": s.keyKind };
    case "array": return { type: "array", items: s.of ? toJsonSchema(s.of, d + 1) : {} };
    case "string": {
      const out = { type: "string" };
      const f = String(s.f || "");
      if (FORMAT_MAP[f]) out.format = FORMAT_MAP[f];
      else if (f && !/^(word|text|code|empty|mixed)/.test(f)) out["x-rs-format"] = f;
      if (f === "code" && s.fps) out["x-rs-enum"] = { distinct: s.fps.length, published: false, reason: "values are never copied from traffic" };
      if (/^int-string/.test(f)) out.pattern = "^-?[0-9]+$";
      return out;
    }
    case "number": return s.big ? { type: "integer", format: "int64", "x-rs-note": "beyond 2^53: serialize as string in clients" } : { type: s.int ? "integer" : "number" };
    case "bool": return { type: "boolean" };
    case "null": return { type: "null" };
    case "union": {
      const nonNull = (s.of || []).filter((x) => x.t !== "null");
      const hasNull = nonNull.length !== (s.of || []).length;
      if (nonNull.length === 1) { const inner = toJsonSchema(nonNull[0], d + 1); if (hasNull) inner.type = [].concat(inner.type || [], "null"); return inner; }
      return { anyOf: (s.of || []).map((x) => toJsonSchema(x, d + 1)) };
    }
    case "truncated": return { "x-rs-truncated": true };
    default: return {};
  }
}

// A synthesized example instance for a JSON Schema (never observed values).
function exampleOf(schema, depth) {
  const d = depth || 0;
  if (!schema || d > 8) return null;
  const t = Array.isArray(schema.type) ? schema.type.find((x) => x !== "null") : schema.type;
  if (t === "object" && schema.properties) { const o = {}; for (const [k, v] of Object.entries(schema.properties).slice(0, 30)) o[k] = exampleOf(v, d + 1); return o; }
  if (t === "object") return {};
  if (t === "array") return schema.items ? [exampleOf(schema.items, d + 1)] : [];
  if (schema.anyOf) return exampleOf(schema.anyOf[0], d + 1);
  return exampleFor({ type: t, format: schema.format || schema["x-rs-format"] });
}

// "/users/{int}/orders/{uuid}" -> { path: "/users/{userId}/orders/{orderId}", params: [...] }
function openapiPath(template) {
  const segs = String(template || "/").split("/");
  const used = new Map();
  const params = [];
  const out = segs.map((seg, i) => {
    const m = /^\{([a-z0-9_]+)\}$/i.exec(seg);
    if (!m) return seg;
    const prev = String(segs[i - 1] || "").toLowerCase();
    let base = /^[a-z][a-z_-]{1,30}$/.test(prev) && !/^\{/.test(prev) ? prev.replace(/ies$/, "y").replace(/(ses|xes|ches|shes)$/, (x) => x.slice(0, -2)).replace(/s$/, "").replace(/[-_](\w)/g, (x, c) => c.toUpperCase()) : "param";
    const cls = m[1];
    let name = /_slug$/.test(cls) ? base + "Slug" : /^(handle)$/.test(cls) ? base + "Handle" : base + "Id";
    const n = (used.get(name) || 0) + 1; used.set(name, n);
    if (n > 1) name += n;
    const schema = cls === "int" ? { type: "integer" } : cls === "uuid" ? { type: "string", format: "uuid" } : { type: "string", "x-rs-format": cls };
    params.push({ name, in: "path", required: true, schema, "x-rs-segment-class": cls });
    return "{" + name + "}";
  });
  return { path: out.join("/") || "/", params };
}

// ops: from src/analyzers/api.js (value-free). Returns an OpenAPI 3.1 object.
function buildOpenApi(ops, meta) {
  const m = meta || {};
  const doc = {
    openapi: "3.1.0",
    info: {
      title: "Decoded API of " + (m.host || "target") + " (reconstructed, not official)",
      version: "observed-" + String(m.scanId || "scan"),
      description: "Reconstructed from what a browser observed (observe-only). Not the site's official specification. Every operation carries x-rs-confidence and x-rs-evidence; examples are synthesized, never copied from traffic.",
      "x-rs-provenance": { scanId: m.scanId || null, tool: m.tool || null, scope: m.scope || null, generatedAt: m.generatedAt || null },
    },
    servers: [],
    paths: {},
    components: { securitySchemes: {} },
    "x-rs-summary": { operations: ops.length },
  };
  const hosts = Array.from(new Set(ops.filter((o) => !o.outOfScope).map((o) => o.host))).sort((a, b) => (ops.find((o) => o.host === b && o.firstParty) ? 1 : 0) - (ops.find((o) => o.host === a && o.firstParty) ? 1 : 0));
  for (const h of hosts) doc.servers.push({ url: (ops.find((o) => o.host === h).scheme || "https") + "://" + h, "x-rs-first-party": !!ops.find((o) => o.host === h && o.firstParty) });
  const multiHost = hosts.length > 1;
  const outOfScope = ops.filter((o) => o.outOfScope);
  if (outOfScope.length) doc["x-rs-out-of-scope"] = outOfScope.map((o) => ({ method: o.method, host: o.host, template: o.template, count: o.count, note: "third-party API: integration facts only, not decoded" })).slice(0, 100);
  const placed = new Map();
  for (const op of ops) {
    if (op.outOfScope) continue;
    const p = openapiPath(op.template);
    const key = (multiHost ? "/" + op.host : "") + p.path;
    const item = doc.paths[key] || (doc.paths[key] = {});
    const method = String(op.method || "GET").toLowerCase();
    if (!/^(get|put|post|delete|options|head|patch|trace)$/.test(method)) continue;
    const o = {
      operationId: op.operationId || undefined,
      summary: op.summary || undefined,
      parameters: p.params.concat((op.query || []).map((q) => ({ name: q.name, in: "query", required: false, schema: { type: "string" }, "x-rs-observed": { count: q.count } }))),
      responses: {},
      "x-rs-confidence": op.confidence,
      "x-rs-evidence": (op.evidence || []).slice(0, 5),
      "x-rs-observed": { count: op.count, states: op.states, styles: op.styles, inCodeOnly: !!op.codeOnly },
    };
    if (multiHost) o.servers = [{ url: (op.scheme || "https") + "://" + op.host }];
    if (op.auth && op.auth.length) o["x-rs-auth"] = op.auth;
    if (op.pagination) o["x-rs-pagination"] = op.pagination;
    if (op.rateLimit) o["x-rs-rate-limit"] = op.rateLimit;
    if (op.headers && op.headers.length) o.parameters.push(...op.headers.map((hname) => ({ name: hname, in: "header", required: false, schema: { type: "string" } })));
    if (op.request) {
      const schema = toJsonSchema(op.request.shape);
      o.requestBody = { content: { [op.request.mime || "application/json"]: { schema, example: exampleOf(schema) } }, "x-rs-observed": { count: op.request.count } };
    }
    for (const [status, r] of Object.entries(op.responses || {})) {
      const schema = r.shape ? toJsonSchema(r.shape) : null;
      o.responses[status] = { description: r.description || ("Observed " + status), "x-rs-observed": { count: r.count, states: r.states } };
      if (schema) o.responses[status].content = { [r.mime || "application/json"]: { schema, example: exampleOf(schema) } };
    }
    if (!Object.keys(o.responses).length) o.responses.default = { description: "no response observed" };
    item[method] = o;
    placed.set(op.method + " " + op.host + op.template, { key, method, op: o, segs: p.path.split("/") });
  }
  // Links (v3 M8 value provenance): a 2xx body field that a later operation
  // sent back as a path or query parameter.
  for (const l of m.links || []) {
    const from = placed.get(l.from), to = placed.get(l.to);
    if (!from || !to) continue;
    const resp = Object.entries(from.op.responses).find(([st]) => /^2/.test(st));
    if (!resp) continue;
    let param = null;
    if (/^path:\d+$/.test(l.slot)) { const seg = to.segs[parseInt(l.slot.slice(5), 10)] || ""; const mm = /^\{(.+)\}$/.exec(seg); if (mm) param = mm[1]; }
    else if (/^query:/.test(l.slot)) param = l.slot.slice(6);
    if (!param) continue;
    const linkName = (to.method + "_" + to.key.replace(/[^A-Za-z0-9]+/g, "_")).replace(/_+$/, "").slice(0, 80);
    const r = resp[1];
    r.links = r.links || {};
    if (Object.keys(r.links).length >= 20) continue;
    r.links[linkName] = { operationRef: "#/paths/" + to.key.replace(/~/g, "~0").replace(/\//g, "~1") + "/" + to.method, parameters: { [param]: "$response.body" + l.pointer }, description: "observed value flow (" + l.label + ")", "x-rs-confidence": l.label };
  }
  const schemes = new Set(ops.flatMap((o) => (o.auth || []).map((a) => a.scheme)));
  if (schemes.has("bearer")) doc.components.securitySchemes.bearer = { type: "http", scheme: "bearer" };
  if (schemes.has("cookie")) doc.components.securitySchemes.cookie = { type: "apiKey", in: "cookie", name: "(session cookie; see x-rs-auth)" };
  if (schemes.has("apiKeyHeader")) doc.components.securitySchemes.apiKeyHeader = { type: "apiKey", in: "header", name: "(see x-rs-auth)" };
  return doc;
}

// TypeScript declarations of the decoded payloads (value-free).
function toTypeScript(ops) {
  const lines = ["// Decoded API types (reconstructed from observed traffic; not official).", ""];
  const ts = (s, ind) => {
    const pad = "  ".repeat(ind || 0);
    if (!s) return "unknown";
    switch (s.type) {
      case "object": return s.properties ? "{\n" + Object.entries(s.properties).map(([k, v]) => pad + "  " + (/^[A-Za-z_$][\w$]*$/.test(k) ? k : JSON.stringify(k)) + ((s.required || []).includes(k) ? "" : "?") + ": " + ts(v, (ind || 0) + 1) + ";").join("\n") + "\n" + pad + "}" : s.additionalProperties ? "Record<string, " + ts(s.additionalProperties, ind) + ">" : "Record<string, unknown>";
      case "array": return "Array<" + ts(s.items, ind) + ">";
      case "integer": case "number": return "number";
      case "string": return "string";
      case "boolean": return "boolean";
      case "null": return "null";
      default:
        if (Array.isArray(s.type)) return s.type.map((t) => ts(Object.assign({}, s, { type: t }), ind)).join(" | ");
        if (s.anyOf) return s.anyOf.map((x) => ts(x, ind)).join(" | ");
        return "unknown";
    }
  };
  const nameOf = (op, suffix) => (op.operationId || (op.method + "_" + op.template.replace(/\{[^}]+\}/g, "By").replace(/[^A-Za-z0-9]+/g, "_"))).replace(/^(\d)/, "_$1").replace(/_+$/, "") + suffix;
  for (const op of ops) {
    if (op.request && op.request.shape) lines.push("export type " + nameOf(op, "Request") + " = " + ts(toJsonSchema(op.request.shape)) + ";", "");
    for (const [status, r] of Object.entries(op.responses || {})) if (r.shape) lines.push("export type " + nameOf(op, "Response" + status) + " = " + ts(toJsonSchema(r.shape)) + ";", "");
  }
  return lines.join("\n");
}

module.exports = { toJsonSchema, exampleOf, openapiPath, buildOpenApi, toTypeScript };
