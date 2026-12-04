"use strict";

// Bench fixture "Petstore-like" (v3 M11): a generated REST API of 40
// resources that vary along the axes the decoders must handle -
//   ID kinds        int / uuid / slug / vendor-prefixed
//   pagination      offset-limit / page-size / cursor
//   envelopes       { items, total } / { data, meta } / { results, next_cursor }
//   naming          snake_case / camelCase
//   auth            every third resource needs the session (guest 401)
//   relations       int-ID resources point at the previous int resource
//   code only       every other resource has a DELETE route in code, never called
// The page fetches each list, then three items by the IDs the list returned
// (data-driven, as a real client), and POSTs an invalid body to every fifth
// resource (422). TRUTH is generated from the same definitions.

const { html, json, send } = require("../server");

const NOUNS = ["pets", "owners", "orders", "stores", "tags", "categories", "vets", "visits", "clinics", "appointments", "invoices", "payments", "toys", "foods", "breeds", "shelters", "adoptions", "reviews", "suppliers", "shipments", "warehouses", "coupons", "carts", "wishlists", "notifications", "messages", "threads", "badges", "events", "tickets", "venues", "speakers", "sponsors", "sessions", "rooms", "devices", "firmwares", "alerts", "reports", "exports"];
const SESSION = { name: "petSession", value: "p" + "7".repeat(31) };
const singular = (n) => n.replace(/ies$/, "y").replace(/(sses|xes|ches|shes)$/, (x) => x.slice(0, -2)).replace(/s$/, "");
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const WORDS = ["amber", "brisk", "cedar", "delta", "ember", "fable", "glade", "harbor", "indigo", "juniper", "kestrel", "lumen"];

function idFor(kind, i, k) {
  if (kind === "int") return 1000 + i * 10 + k;
  if (kind === "uuid") { const h = (n, w) => ((n * 2654435761) >>> 0).toString(16).padStart(8, "0").slice(0, w); return h(i * 31 + k, 8) + "-" + h(i + 7 * k, 4) + "-4" + h(i * k + 3, 3) + "-a" + h(i + k + 11, 3) + "-" + h(i * 7 + k * 13, 8) + h(i + 99 * k, 4); }
  if (kind === "slug") return WORDS[(i + k) % WORDS.length] + "-" + WORDS[(i * 3 + k + 1) % WORDS.length] + "-" + NOUNS[i].slice(0, 4);
  return singular(NOUNS[i]).slice(0, 3) + "_" + ("" + (i * 7919 + k * 104729)).padStart(6, "0").replace(/\d/g, (d) => "abcdefghjk"[d]) + "Q" + k;
}

const RES = NOUNS.map((name, i) => {
  const idKind = ["int", "uuid", "slug", "prefixed"][i % 4];
  const pagination = ["offset-limit", "page-size", "cursor"][i % 3];
  const camel = i % 2 === 1;
  const prevInt = [i - 4, i - 8].find((j) => j >= 0 && j % 4 === 0);
  return { i, name, entity: cap(singular(name)), idKind, pagination, camel, auth: i % 3 === 0, parent: idKind === "int" && prevInt != null ? NOUNS[prevInt] : null, deleteInCode: i % 2 === 0, postInvalid: i % 5 === 0, ids: [0, 1, 2].map((k) => idFor(idKind, i, k)) };
});
const byName = new Map(RES.map((r) => [r.name, r]));

function item(r, id) {
  const k = r.ids.indexOf(id);
  const f = (snake, camel) => (r.camel ? camel : snake);
  const o = { id, name: WORDS[(r.i + k) % WORDS.length] + " " + r.entity.toLowerCase(), status: ["active", "paused", "archived"][k % 3] };
  o[f("created_at", "createdAt")] = "2025-0" + (1 + (k % 8)) + "-1" + k + "T08:00:00.000Z";
  o[f("item_count", "itemCount")] = (r.i + 1) * (k + 2);
  if (r.parent) o[f(singular(r.parent) + "_id", singular(r.parent) + "Id")] = byName.get(r.parent).ids[k];
  return o;
}
function list(r, url) {
  const items = r.ids.map((id) => item(r, id));
  if (r.pagination === "offset-limit") return { items, total: items.length };
  if (r.pagination === "page-size") return { data: items, meta: { page: Number(url.searchParams.get("page") || 1), per_page: 10, total_pages: 1 } };
  return { results: items, next_cursor: "c" + "0".repeat(15) + r.i };
}
const listQuery = (r) => (r.pagination === "offset-limit" ? "?limit=10&offset=0" : r.pagination === "page-size" ? "?page=1&per_page=10" : "?cursor=");
const listKey = (r) => (r.pagination === "offset-limit" ? "items" : r.pagination === "page-size" ? "data" : "results");

const PAGE_JS = `
(function () {
  var R = ${JSON.stringify(RES.map((r) => ({ n: r.name, q: listQuery(r), k: listKey(r), p: r.postInvalid })))};
  function j(r) { return r.json().catch(function () { return null; }); }
  R.forEach(function (r, ix) {
    setTimeout(function () {
      fetch("/api/v1/" + r.n + r.q, { headers: { accept: "application/json" } }).then(j).then(function (b) {
        var xs = b && b[r.k] || [];
        xs.slice(0, 3).forEach(function (x) { fetch("/api/v1/" + r.n + "/" + encodeURIComponent(x.id)).catch(function () {}); });
      }).catch(function () {});
      if (r.p) fetch("/api/v1/" + r.n, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "" }) }).catch(function () {});
    }, ix * 15);
  });
  // Referenced in code, never called on this page:
  window.__admin = {${RES.filter((r) => r.deleteInCode).map((r) => `\n    rm_${r.i}: function (id) { return fetch("/api/v1/${r.name}/" + id, { method: "DELETE" }); }`).join(",")}
  };
})();`;

const segFor = (r) => "{" + (r.idKind === "int" ? "int" : r.idKind === "uuid" ? "uuid" : r.idKind === "slug" ? "slug" : "id") + "}";
const T_ENDPOINTS = [];
const T_FIELDS = {};
const T_PAGINATION = {};
for (const r of RES) {
  T_ENDPOINTS.push({ method: "GET", template: "/api/v1/" + r.name, exercisedBy: "load", auth: r.auth ? "required" : "none" });
  T_ENDPOINTS.push({ method: "GET", template: "/api/v1/" + r.name + "/" + segFor(r), exercisedBy: "load", auth: r.auth ? "required" : "none" });
  if (r.postInvalid) T_ENDPOINTS.push({ method: "POST", template: "/api/v1/" + r.name, exercisedBy: "load" });
  if (r.deleteInCode) T_ENDPOINTS.push({ method: "DELETE", template: "/api/v1/" + r.name + "/{id}", exercisedBy: "never" });
  const f = (s, c) => (r.camel ? c : s);
  T_FIELDS["GET /api/v1/" + r.name + "/" + segFor(r)] = ["$.id", "$.name", "$.status", "$." + f("created_at", "createdAt"), "$." + f("item_count", "itemCount")].concat(r.parent ? ["$." + f(singular(r.parent) + "_id", singular(r.parent) + "Id")] : []);
  T_PAGINATION["GET /api/v1/" + r.name] = r.pagination === "page-size" ? "page-number" : r.pagination;
}

module.exports = {
  hosts: ["petstore.rsbench.test"],
  BENCH: { host: "petstore.rsbench.test", path: "/", env: { RS_SEED_NAME: "Bench" } },
  RES,
  TRUTH: {
    endpoints: T_ENDPOINTS,
    fields: T_FIELDS,
    fieldsComplete: true,
    pagination: T_PAGINATION,
    apiStyle: "rest-json",
    entities: RES.map((r) => r.entity),
    relations: RES.filter((r) => r.parent).map((r) => [r.entity, byName.get(r.parent).entity]),
    provenance: RES.filter((r) => !r.auth).slice(0, 12).map((r) => ({ from: "GET /api/v1/" + r.name, field: "$." + listKey(r) + "[].id", to: "GET /api/v1/" + r.name + "/" + segFor(r), slot: "path:4" })),
  },
  sessionState() {
    return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: SESSION.name, value: SESSION.value, domain: "petstore.rsbench.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const authed = String(req.headers.cookie || "").split(/;\s*/).includes(SESSION.name + "=" + SESSION.value);
    if (p === "/") return html(res, `<!doctype html><html><head><title>Petstore</title></head><body><h1>petstore</h1><script src="/app.js"></script></body></html>`);
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    const m = /^\/api\/v1\/([a-z]+)(?:\/([^/]+))?$/.exec(p);
    const r = m && byName.get(m[1]);
    if (!r) return json(res, { error: "not_found" }, 404);
    if (r.auth && !authed) return json(res, { error: "unauthorized", message: "login required" }, 401);
    if (!m[2] && req.method === "POST") return json(res, { error: "validation_failed", fields: { name: ["is required"] } }, 422);
    if (!m[2]) return json(res, list(r, ctx.url));
    const id = r.idKind === "int" ? Number(decodeURIComponent(m[2])) : decodeURIComponent(m[2]);
    if (!r.ids.includes(id)) return json(res, { error: "not_found" }, 404);
    return json(res, item(r, id));
  },
};
