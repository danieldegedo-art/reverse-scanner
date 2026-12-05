"use strict";

// PocketBase decoder (v3 M4 / M11 bench). PocketBase serves every collection
// through one REST grammar:
//   GET  /api/collections/<collection>/records?page=&perPage=&sort=&filter=&expand=
//        -> { page, perPage, totalItems, totalPages, items: [record] }
//   GET|PATCH|DELETE /api/collections/<collection>/records/<15-char id>
//   POST /api/collections/<collection>/auth-with-password | auth-refresh | ...
//   records: { id, collectionId, collectionName, created, updated, ...fields,
//              expand?: { <relation field>: record } }
// Two independent signals: the path grammar and the record / list envelope
// keys. Kept: collection names, field names, relation (expand) names, the
// query parameter names used - identifiers only, never values. Pure.

const C = require("./common");

const PATH = /\/api\/collections\/([A-Za-z_][\w]{0,62})\/(records(?:\/[a-z0-9]{15})?|auth-with-password|auth-with-oauth2|auth-with-otp|auth-refresh|auth-methods|request-otp|request-password-reset|confirm-password-reset|request-verification|confirm-verification|request-email-change|confirm-email-change|impersonate\/[a-z0-9]{15})\/?$/;
const LIST_KEYS = ["page", "perPage", "totalItems", "totalPages", "items"];
const SYSTEM = new Set(["id", "collectionId", "collectionName", "created", "updated", "expand"]);
const QUERY = new Set(["page", "perPage", "sort", "filter", "expand", "fields", "skipTotal"]);

function parsePath(url) {
  const u = C.urlOf(url);
  if (!u) return null;
  const m = PATH.exec(u.pathname);
  if (!m) return null;
  return { u, collection: C.ident(m[1], 63), action: m[2].startsWith("records") ? (m[2].includes("/") ? "record" : "records") : m[2].split("/")[0] };
}

module.exports = {
  id: "pocketbase", version: 1, transports: ["http-body"],
  sniff(meta) { return parsePath(meta.url) ? 0.8 : /\/api\/realtime\/?$/.test(String(meta.url || "")) && /event-stream/i.test(String(meta.mime || "")) ? 0.6 : 0; },
  decode(input, ctx) {
    const meta = input.meta || {};
    const pp = parsePath(meta.url);
    if (!pp || !pp.collection) return { records: [] };
    const v = C.jsonParse(input.text != null ? input.text : input.buf ? input.buf.toString("utf-8") : null, ctx.budget);
    const isList = v && typeof v === "object" && !Array.isArray(v) && LIST_KEYS.every((k) => k in v) && Array.isArray(v.items);
    const recs = isList ? v.items : v && typeof v === "object" && !Array.isArray(v) && "collectionName" in v ? [v] : [];
    const structural = recs.some((r) => r && typeof r === "object" && "collectionId" in r && "collectionName" in r && "id" in r);
    const fields = new Set(), expand = new Set();
    for (const r of recs.slice(0, 50)) {
      if (!r || typeof r !== "object") continue;
      for (const k of Object.keys(r)) if (!SYSTEM.has(k) && C.ident(k, 63)) fields.add(k);
      if (r.expand && typeof r.expand === "object") for (const k of Object.keys(r.expand)) if (C.ident(k, 63)) expand.add(k);
    }
    const query = Array.from(pp.u.searchParams.keys()).filter((k) => QUERY.has(k));
    return { records: [{ kind: "pocketbase.request", collection: pp.collection, action: pp.action, list: !!isList, structural, fields: Array.from(fields).slice(0, 80), expand: Array.from(expand).slice(0, 20), query, status: meta.status || null }] };
  },
};
