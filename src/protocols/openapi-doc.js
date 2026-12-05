"use strict";

// OpenAPI / Swagger documents the page itself loaded (API portals, Swagger
// UI, Redoc). Observe-only: the decoder reads a response the page fetched;
// the tool never asks for a spec. Kept: the declared path templates (as
// segment lists: identifiers and {param} placeholders) and their methods,
// the spec version, and the server base path - which then name dynamic
// path segments for templating (/users/v1/{username}) the way a Next.js
// router tree does. No examples, descriptions, schemas or server hosts.

const C = require("./common");

const VERBS = new Set(["get", "put", "post", "delete", "patch", "head", "options"]);
const PARAM = /^\{([A-Za-z_][\w.-]{0,40})\}$/;

function segsOf(path) {
  const out = [];
  for (const s of String(path).split("/").filter(Boolean).slice(0, 20)) {
    const m = PARAM.exec(s);
    if (m) { out.push("{" + m[1].replace(/[^A-Za-z0-9_]/g, "_") + "}"); continue; }
    const id = C.ident(s, 60);
    if (!id || /\s/.test(id)) return null;
    out.push(id);
  }
  return out;
}
function basePathOf(doc) {
  if (typeof doc.basePath === "string") return doc.basePath; // Swagger 2
  const sv = Array.isArray(doc.servers) && doc.servers[0] && doc.servers[0].url;
  if (typeof sv !== "string") return "";
  try { return new URL(sv, "http://x.invalid").pathname.replace(/\/$/, ""); } catch (e) { return ""; }
}

module.exports = {
  id: "openapi-doc", version: 1, transports: ["http-body"],
  sniff(meta, head) {
    if (!/json|yaml|text\/plain/i.test(String(meta.mime || ""))) return 0;
    const h = typeof head === "string" ? head : "";
    if (/(openapi|swagger)[\w.-]*\.(json|ya?ml)(\?|$)|\/(api-docs|v\d\/api-docs)(\/|\?|$)/i.test(String(meta.url || ""))) return 0.8;
    return /"(openapi|swagger)"\s*:\s*"\d/.test(h) ? 0.7 : 0;
  },
  decode(input, ctx) {
    const v = C.jsonParse(input.text != null ? input.text : input.buf ? input.buf.toString("utf-8") : null, ctx.budget);
    if (!v || typeof v !== "object" || Array.isArray(v) || !(typeof v.openapi === "string" || typeof v.swagger === "string") || !v.paths || typeof v.paths !== "object") return { records: [] };
    const base = segsOf(basePathOf(v)) || [];
    const paths = [];
    for (const [p, item] of Object.entries(v.paths).slice(0, 500)) {
      const segs = segsOf(p);
      if (!segs || !item || typeof item !== "object") continue;
      const methods = Object.keys(item).filter((k) => VERBS.has(k)).map((k) => k.toUpperCase());
      paths.push({ segs: base.concat(segs), methods });
    }
    const ver = String(v.openapi || v.swagger).slice(0, 12);
    return { records: [{ kind: "openapi.paths", spec: /^\d[\d.]*$/.test(ver) ? (v.openapi ? "openapi-" : "swagger-") + ver : "unknown", paths }] };
  },
};
