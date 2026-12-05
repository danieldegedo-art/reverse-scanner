"use strict";

// Bench fixture "PocketBase-like" (v3 M11): the PocketBase REST shape -
//   GET /api/collections/{collection}/records?page=1&perPage=30&sort=-created
//       -> { page, perPage, totalItems, totalPages, items: [...] }
//   GET /api/collections/{collection}/records/{id}   (15-char [a-z0-9] ids)
// Every record carries collectionId / collectionName / created / updated;
// relation fields hold the related record's id under a plain name (author,
// post, category) and ?expand= returns the related record under "expand".
// The collection name is the entity, not "records". One collection needs
// the session (403 with PocketBase's error envelope for guests).

const { html, json, send } = require("../server");

const SESSION = { name: "pb_auth", value: "b" + "6".repeat(31) };
const COLLECTIONS = [
  { name: "users", entity: "User", fields: { username: "u", verified: true, name: "Display", avatar: "" }, auth: false },
  { name: "categories", entity: "Category", fields: { title: "c", slug: "s" } },
  { name: "posts", entity: "Post", fields: { title: "t", body: "b", published: true, views: 3 }, rel: { author: "users", category: "categories" } },
  { name: "comments", entity: "Comment", fields: { text: "x", likes: 0 }, rel: { post: "posts", author: "users" } },
  { name: "tags", entity: "Tag", fields: { label: "l", color: "#fff" } },
  { name: "bookmarks", entity: "Bookmark", fields: { note: "n" }, rel: { post: "posts", owner: "users" }, auth: true },
];
const ALPHA = "abcdefghijklmnopqrstuvwxyz0123456789";
const pbId = (ci, k) => { let s = ""; for (let j = 0; j < 15; j++) s += ALPHA[Math.imul(ci * 131 + k * 977 + j * 7919 + 3, 2654435761) >>> 26 & 31]; return s; };
for (const [ci, c] of COLLECTIONS.entries()) { c.id = "pbc_" + (1000 + ci * 37) + "cc"; c.ids = [0, 1, 2].map((k) => pbId(ci, k)); }
const byName = new Map(COLLECTIONS.map((c) => [c.name, c]));

function record(c, k, expand) {
  const o = { id: c.ids[k], collectionId: c.id, collectionName: c.name, created: "2025-03-0" + (k + 1) + " 10:00:00.000Z", updated: "2025-03-0" + (k + 2) + " 11:00:00.000Z" };
  Object.assign(o, c.fields);
  for (const [f, target] of Object.entries(c.rel || {})) o[f] = byName.get(target).ids[(k + 1) % 3];
  if (expand && c.rel) { o.expand = {}; for (const [f, target] of Object.entries(c.rel)) o.expand[f] = record(byName.get(target), (k + 1) % 3, false); }
  return o;
}

const PAGE_JS = `
(function () {
  var C = ${JSON.stringify(COLLECTIONS.map((c) => ({ n: c.name, x: c.rel ? Object.keys(c.rel).join(",") : "" })))};
  function j(r) { return r.json().catch(function () { return null; }); }
  C.forEach(function (c, ix) {
    setTimeout(function () {
      var q = "?page=1&perPage=30&sort=-created" + (c.x ? "&expand=" + c.x : "");
      fetch("/api/collections/" + c.n + "/records" + q).then(j).then(function (b) {
        ((b && b.items) || []).slice(0, 3).forEach(function (r) { fetch("/api/collections/" + c.n + "/records/" + r.id).catch(function () {}); });
      }).catch(function () {});
    }, ix * 20);
  });
  // In code, not called: create / update / delete.
  window.__pb = {
    create: function (c, body) { return fetch("/api/collections/" + c + "/records", { method: "POST", body: JSON.stringify(body) }); },
    remove: function (id) { return fetch("/api/collections/comments/records/" + id, { method: "DELETE" }); }
  };
})();`;

const T_ENDPOINTS = [], T_FIELDS = {}, T_PAGINATION = {};
for (const c of COLLECTIONS) {
  const auth = c.auth ? "required" : "none";
  T_ENDPOINTS.push({ method: "GET", template: "/api/collections/" + c.name + "/records", exercisedBy: "load", auth });
  T_ENDPOINTS.push({ method: "GET", template: "/api/collections/" + c.name + "/records/{id}", exercisedBy: "load", auth });
  T_FIELDS["GET /api/collections/" + c.name + "/records/{id}"] = ["$.id", "$.collectionId", "$.collectionName", "$.created", "$.updated"].concat(Object.keys(c.fields).map((f) => "$." + f), Object.keys(c.rel || {}).map((f) => "$." + f));
  T_PAGINATION["GET /api/collections/" + c.name + "/records"] = "page-number";
}
T_ENDPOINTS.push({ method: "DELETE", template: "/api/collections/comments/records/{id}", exercisedBy: "never" });
T_ENDPOINTS.push({ method: "POST", template: "/api/collections/{collection}/records", exercisedBy: "never" });

module.exports = {
  hosts: ["pb.rsbench.test"],
  BENCH: { host: "pb.rsbench.test", path: "/", env: { RS_SEED_NAME: "Bench" } },
  TRUTH: {
    endpoints: T_ENDPOINTS,
    fields: T_FIELDS,
    fieldsComplete: true,
    pagination: T_PAGINATION,
    apiStyle: "rest-json",
    entities: COLLECTIONS.map((c) => c.entity),
    relations: COLLECTIONS.flatMap((c) => Object.values(c.rel || {}).map((t) => [c.entity, byName.get(t).entity])).filter((x, i, a) => a.findIndex((y) => y[0] === x[0] && y[1] === x[1]) === i),
    technologies: ["PocketBase"],
  },
  sessionState() {
    return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: SESSION.name, value: SESSION.value, domain: "pb.rsbench.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const authed = String(req.headers.cookie || "").split(/;\s*/).includes(SESSION.name + "=" + SESSION.value);
    if (p === "/") return html(res, "<!doctype html><html><head><title>PB</title></head><body><h1>pb</h1><script src=\"/app.js\"></script></body></html>");
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    const m = /^\/api\/collections\/([a-z_]+)\/records(?:\/([a-z0-9]{15}))?$/.exec(p);
    const c = m && byName.get(m[1]);
    if (!c) return json(res, { code: 404, message: "The requested resource wasn't found.", data: {} }, 404);
    if (c.auth && !authed) return json(res, { code: 403, message: "Only admins can perform this action.", data: {} }, 403);
    if (!m[2]) {
      const expand = ctx.url.searchParams.get("expand");
      return json(res, { page: 1, perPage: 30, totalItems: 3, totalPages: 1, items: [0, 1, 2].map((k) => record(c, k, !!expand)) });
    }
    const k = c.ids.indexOf(m[2]);
    if (k < 0) return json(res, { code: 404, message: "The requested resource wasn't found.", data: {} }, 404);
    return json(res, record(c, k, false));
  },
};
