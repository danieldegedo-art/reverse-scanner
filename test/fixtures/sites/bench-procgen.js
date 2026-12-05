"use strict";

// Bench fixture "procedural backend twin" (v3 M11 / [Moon] procedural
// twins): a seeded generator draws a multi-service REST backend and its
// ground truth from the same definitions. Each of 6 services has its own
// stack signals (response headers, error envelopes, content-type style) and
// path prefix; 96 resources vary along every axis the decoders handle:
//   ID kinds     int / uuid / vendor-prefixed / ObjectId / ULID / slug /
//                nanoid / hashid
//   naming       snake_case / camelCase / PascalCase keys
//   pagination   offset-limit / page-number / cursor / relay-cursor, each
//                with its own envelope ({ items, total }, { data, meta },
//                { results, next_cursor }, { nodes, pageInfo }, ...)
//   relations    about half the resources carry a foreign key (x_id / xId /
//                XId) holding a real ID of another resource, any service
//   auth         one in five resources needs the session (guest 401 in the
//                service's own error format)
//   validation   one in four resources gets an invalid POST (422)
//   code only    every resource has a PUT / PATCH / DELETE route in the
//                client code (concatenation or template literal) that the
//                page never calls
// The page lists every resource, then reads up to three items by the IDs
// the list returned (data-driven). SEED (or RS_BENCH_SEED) draws another
// backend; the CI bench and the vendored calibration use the default seed.

const { html, json, send } = require("../server");

const SEED = process.env.RS_BENCH_SEED ? Number(process.env.RS_BENCH_SEED) : 0x5eed2026;
function rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const R = rng(SEED);
const pick = (xs) => xs[Math.floor(R() * xs.length)];

const SERVICES = [
  { id: "catalog", prefix: "/catalog/api/v1", stack: "express", nouns: ["widgets", "gadgets", "brands", "vendors", "products", "variants", "prices", "discounts", "bundles", "labels", "colors", "sizes", "materials", "patterns", "warranties", "accessories"] },
  { id: "accounts", prefix: "/accounts/api/v2", stack: "spring", nouns: ["profiles", "avatars", "teams", "members", "roles", "invites", "devices", "contacts", "badges", "groups", "permits", "consents", "regions", "languages", "preferences", "nicknames"] },
  { id: "fulfil", prefix: "/fulfil/api", stack: "django", nouns: ["carts", "shipments", "parcels", "couriers", "refunds", "receipts", "warehouses", "pallets", "slots", "drivers", "vehicles", "depots", "manifests", "loads", "pickups", "containers"] },
  { id: "media", prefix: "/media/v3", stack: "go", nouns: ["photos", "videos", "albums", "playlists", "tracks", "artists", "channels", "streams", "thumbnails", "captions", "comments", "reactions", "stickers", "clips", "podcasts", "covers"] },
  { id: "billing", prefix: "/billing/api/v1", stack: "rails", nouns: ["invoices", "payments", "plans", "quotas", "credits", "ledgers", "journals", "budgets", "coupons", "statements", "charges", "disputes", "payouts", "wallets", "subscriptions", "rebates"] },
  { id: "search", prefix: "/search/api/v2", stack: "aspnet", nouns: ["queries", "synonyms", "facets", "boosts", "rankings", "crawlers", "sources", "filters", "suggestions", "analyzers", "pipelines", "snapshots", "shards", "replicas", "tenants", "scorers"] },
];
const SESSION = { name: "twinSession", value: "t" + "4".repeat(31) };
const singular = (n) => n.replace(/ies$/, "y").replace(/s$/, "");
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const WORDS = ["amber", "brisk", "cedar", "delta", "ember", "fable", "glade", "harbor", "indigo", "juniper", "kestrel", "lumen", "maple", "nectar"];
const CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function idFor(kind, i, k) {
  const h = (n, w) => ((Math.imul(n + 1, 2654435761) >>> 0).toString(16).padStart(8, "0") + (Math.imul(n + 7, 40503) >>> 0).toString(16).padStart(8, "0")).slice(0, w);
  if (kind === "int") return 2000 + i * 17 + k * 3;
  if (kind === "uuid") return h(i * 31 + k, 8) + "-" + h(i + 7 * k, 4) + "-4" + h(i * k + 3, 3) + "-b" + h(i + k + 11, 3) + "-" + h(i * 7 + k * 13, 12);
  if (kind === "objectid") return "65" + h(i * 101 + k, 6) + h(i * 13 + k * 7, 16);
  if (kind === "ulid") {
    // 48-bit millisecond time (10 chars) + 80 random bits (16 chars).
    let t = 1735689600000 + i * 3600000 + k * 61000, ts = "";
    for (let j = 0; j < 10; j++) { ts = CROCK[t % 32] + ts; t = Math.floor(t / 32); }
    let rnd = "";
    for (let j = 0; j < 16; j++) rnd += CROCK[Math.imul(i * 977 + k * 131 + j * 7919 + 1, 2654435761) >>> 27];
    return ts + rnd;
  }
  if (kind === "slug") return WORDS[(i + k) % WORDS.length] + "-" + WORDS[(i * 5 + k + 3) % WORDS.length] + "-" + (i * 3 + k);
  const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const draw = (n, alpha, salt) => { const g = rng((i * 1000003 + k * 7919 + salt * 65537) >>> 0); let o = ""; for (let j = 0; j < n; j++) o += alpha[Math.floor(g() * alpha.length)]; return o; };
  // nanoid: 21 chars of [A-Za-z0-9_-]; hashid: 7 chars, letters and digits.
  if (kind === "nanoid") return draw(21, B62 + "_-", 17);
  if (kind === "hashid") { const x = draw(5, B62.slice(10), 29); return x.slice(0, 2) + (i % 10) + x.slice(2) + (k % 10); }
  return singular(RES_NAMES[i]).slice(0, 3) + "_" + h(i * 53 + k * 29, 14).replace(/[0-9]/g, (d) => "QRSTUVWXYZ"[d]);
}
const SEG = { int: "{int}", uuid: "{uuid}", objectid: "{id}", ulid: "{id}", slug: "{slug}", prefixed: "{id}", nanoid: "{id}", hashid: "{id}" };

const RES_NAMES = [];
const RES = [];
for (const svc of SERVICES) for (const name of svc.nouns) {
  const i = RES_NAMES.length;
  RES_NAMES.push(name);
  RES.push({
    i, name, svc, entity: cap(singular(name)),
    // Weighted toward kinds that need schema-gated merging (int, uuid and
    // ObjectId are templated by format alone).
    idKind: pick(["int", "uuid", "objectid", "ulid", "nanoid", "slug", "slug", "slug", "slug", "prefixed", "prefixed", "prefixed", "prefixed", "hashid", "hashid", "hashid", "hashid"]),
    naming: pick(["snake", "snake", "camel", "camel", "pascal"]),
    pagination: pick(["offset-limit", "page-number", "cursor", "relay-cursor"]),
    envelope: R(),
    auth: i % 5 === 2,
    postInvalid: i % 4 === 1,
    codeVerb: pick(["DELETE", "PUT", "PATCH"]),
    codeStyle: pick(["concat", "template"]),
    nested: R() < 0.3,
  });
}
for (const r of RES) r.ids = [0, 1, 2].map((k) => idFor(r.idKind, r.i, k));
// Every ID is unique across the whole backend (shared IDs would make two
// tables one entity, rightly).
{ const all = RES.flatMap((r) => r.ids.map(String)); const dup = all.filter((x, j) => all.indexOf(x) !== j); if (dup.length) throw new Error("bench-procgen: duplicate IDs for seed " + SEED + ": " + dup.slice(0, 3).join(", ")); }
// Foreign keys: most resources point at an earlier resource, some at two.
for (const r of RES) {
  if (r.i > 0 && R() < 0.7) r.parent = RES[Math.floor(R() * r.i)];
  if (r.parent && r.i > 1 && R() < 0.45) { const q = RES[Math.floor(R() * r.i)]; if (q !== r.parent) r.parent2 = q; }
}
const byKey = new Map(RES.map((r) => [r.svc.id + "/" + r.name, r]));

const key = (r, snake) => {
  const parts = snake.split("_");
  if (r.naming === "snake") return snake;
  const c = parts[0] + parts.slice(1).map(cap).join("");
  return r.naming === "camel" ? c : cap(c);
};
const idKey = (r) => (r.naming === "pascal" ? "Id" : "id");
function fieldsOf(r) {
  const f = [idKey(r), key(r, "display_name"), key(r, "status"), key(r, "created_at"), key(r, "updated_at"), key(r, "sort_order")];
  if (r.parent) f.push(key(r, singular(r.parent.name) + "_id"));
  if (r.parent2) f.push(key(r, singular(r.parent2.name) + "_id"));
  if (r.nested) f.push(key(r, "settings") + "." + key(r, "visibility"), key(r, "settings") + "." + key(r, "retention_days"));
  return f;
}
function item(r, id) {
  const k = r.ids.indexOf(id);
  const o = {};
  o[idKey(r)] = id;
  o[key(r, "display_name")] = WORDS[(r.i + k) % WORDS.length] + " " + r.entity.toLowerCase();
  o[key(r, "status")] = ["active", "paused", "archived"][k % 3];
  o[key(r, "created_at")] = "2025-0" + (1 + (k % 8)) + "-1" + k + "T09:30:00.000Z";
  o[key(r, "updated_at")] = "2025-1" + (k % 2) + "-0" + (k + 1) + "T10:00:00.000Z";
  o[key(r, "sort_order")] = (r.i + 1) * (k + 3);
  if (r.parent) o[key(r, singular(r.parent.name) + "_id")] = r.parent.ids[k];
  if (r.parent2) o[key(r, singular(r.parent2.name) + "_id")] = r.parent2.ids[(k + 1) % 3];
  if (r.nested) o[key(r, "settings")] = { [key(r, "visibility")]: ["public", "team", "private"][k % 3], [key(r, "retention_days")]: 30 * (k + 1) };
  return o;
}
// Pagination style -> query, list key, envelope.
function pageSpec(r) {
  const alt = r.envelope < 0.5;
  if (r.pagination === "offset-limit") return { q: alt ? "?limit=25&offset=0" : "?offset=0&limit=50", k: alt ? "items" : "data", env: (xs) => (alt ? { items: xs, total: xs.length } : { data: xs, count: xs.length, offset: 0 }) };
  if (r.pagination === "page-number") return { q: alt ? "?page=1&per_page=20" : "?page=1&pageSize=20", k: alt ? "data" : "results", env: (xs) => (alt ? { data: xs, meta: { page: 1, per_page: 20, total_pages: 1 } } : { results: xs, page: 1, totalPages: 1 }) };
  if (r.pagination === "cursor") return { q: alt ? "?cursor=" : "?limit=20", k: alt ? "results" : "entries", env: (xs) => (alt ? { results: xs, next_cursor: "c" + "0".repeat(14) + r.i } : { entries: xs, nextPageToken: "n" + "1".repeat(14) + r.i }) };
  return { q: "?first=20", k: "nodes", env: (xs) => ({ nodes: xs, pageInfo: { endCursor: "e" + "2".repeat(14) + r.i, hasNextPage: false } }) };
}
const base = (r) => r.svc.prefix + "/" + r.name;

// The client: lists, then items by the IDs the list returned; invalid POSTs;
// write routes referenced in code but never called.
const PAGE_JS = "(function () {\n" +
  "  var R = " + JSON.stringify(RES.map((r) => ({ b: base(r), q: pageSpec(r).q, k: pageSpec(r).k, id: idKey(r), p: r.postInvalid }))) + ";\n" +
  "  function j(r) { return r.json().catch(function () { return null; }); }\n" +
  "  R.forEach(function (r, ix) {\n" +
  "    setTimeout(function () {\n" +
  "      fetch(r.b + r.q, { headers: { accept: \"application/json\" } }).then(j).then(function (b) {\n" +
  "        var xs = (b && b[r.k]) || [];\n" +
  "        xs.slice(0, 3).forEach(function (x) { fetch(r.b + \"/\" + encodeURIComponent(x[r.id])).catch(function () {}); });\n" +
  "      }).catch(function () {});\n" +
  "      if (r.p) fetch(r.b, { method: \"POST\", headers: { \"content-type\": \"application/json\" }, body: JSON.stringify({ name: \"\" }) }).catch(function () {});\n" +
  "    }, ix * 12);\n" +
  "  });\n" +
  "  // Write routes in code, never called on this page:\n" +
  "  window.__writes = {\n" +
  RES.map((r) => r.codeStyle === "concat"
    ? "    w" + r.i + ": function (id, body) { return fetch(\"" + base(r) + "/\" + id, { method: \"" + r.codeVerb + "\", headers: { \"content-type\": \"application/json\" }, body: JSON.stringify(body) }); }"
    : "    w" + r.i + ": function (id, body) { return fetch(`" + base(r) + "/${id}`, { method: \"" + r.codeVerb + "\", body: JSON.stringify(body) }); }").join(",\n") +
  "\n  };\n})();\n";

// Stack signals per service: headers on every response, error envelopes.
const STACK = {
  express: { headers: { "x-powered-by": "Express", etag: 'W/"1f-abc"' }, err: (st, p) => ({ error: { code: st === 401 ? "UNAUTHENTICATED" : st === 422 ? "VALIDATION_FAILED" : "NOT_FOUND", message: st === 401 ? "Login required" : "Request failed" } }) },
  spring: { headers: { "x-content-type-options": "nosniff", "x-xss-protection": "0", "cache-control": "no-cache, no-store, max-age=0, must-revalidate", pragma: "no-cache", expires: "0", "x-frame-options": "DENY" }, err: (st, p) => ({ timestamp: "2026-01-01T00:00:00.000+00:00", status: st, error: st === 401 ? "Unauthorized" : st === 422 ? "Unprocessable Entity" : "Not Found", path: p }) },
  django: { headers: { server: "gunicorn", vary: "Accept, Cookie", "x-frame-options": "DENY", allow: "GET, POST, HEAD, OPTIONS" }, err: (st) => (st === 422 ? { name: ["This field may not be blank."] } : { detail: st === 401 ? "Authentication credentials were not provided." : "Not found." }) },
  go: { headers: {}, err: (st) => ({ message: st === 401 ? "unauthorized" : st === 422 ? "invalid request" : "not found" }) },
  aspnet: { headers: { server: "Kestrel", "request-context": "appId=cid-v1:00000000-0000-0000-0000-000000000000" }, err: (st, p) => ({ type: "https://tools.ietf.org/html/rfc9110#section-15.5." + (st === 401 ? "2" : st === 422 ? "21" : "5"), title: st === 401 ? "Unauthorized" : st === 422 ? "One or more validation errors occurred." : "Not Found", status: st, traceId: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00" }) },
  rails: { headers: { "x-runtime": "0.012345", "x-request-id": "r-0000-0000", "cache-control": "max-age=0, private, must-revalidate", "x-permitted-cross-domain-policies": "none", "referrer-policy": "strict-origin-when-cross-origin" }, err: (st) => ({ errors: [{ status: String(st), title: st === 401 ? "Unauthorized" : st === 422 ? "Invalid" : "Not Found" }] }) },
};
function reply(res, r, st, body) {
  const s = STACK[r.svc.stack];
  // Go's encoding/json handlers often send application/json without charset.
  if (r.svc.stack === "go") return send(res, st, "application/json", JSON.stringify(body), s.headers);
  if (r.svc.stack === "aspnet" && st >= 400) return send(res, st, "application/problem+json; charset=utf-8", JSON.stringify(body), s.headers);
  return json(res, body, st, s.headers);
}

// ---- ground truth ----------------------------------------------------------
const T_ENDPOINTS = [], T_FIELDS = {}, T_PAGINATION = {}, T_PROV = [];
for (const r of RES) {
  const auth = r.auth ? "required" : "none";
  const itemT = base(r) + "/" + SEG[r.idKind];
  T_ENDPOINTS.push({ method: "GET", template: base(r), exercisedBy: "load", auth });
  T_ENDPOINTS.push({ method: "GET", template: itemT, exercisedBy: "load", auth });
  if (r.postInvalid) T_ENDPOINTS.push({ method: "POST", template: base(r), exercisedBy: "load" });
  T_ENDPOINTS.push({ method: r.codeVerb, template: base(r) + "/{id}", exercisedBy: "never" });
  T_FIELDS["GET " + itemT] = fieldsOf(r).map((f) => "$." + f);
  T_PAGINATION["GET " + base(r)] = r.pagination;
  T_PROV.push({ from: "GET " + base(r), field: "$." + pageSpec(r).k + "[]." + idKey(r), to: "GET " + itemT, slot: "path:" + (itemT.split("/").length - 1) });
}

module.exports = {
  hosts: ["twin.rsbench.test"],
  BENCH: { host: "twin.rsbench.test", path: "/", env: { RS_SEED_NAME: "Bench" } },
  SEED, RES, SERVICES,
  TRUTH: {
    endpoints: T_ENDPOINTS,
    fields: T_FIELDS,
    fieldsComplete: true,
    pagination: T_PAGINATION,
    apiStyle: "rest-json",
    entities: RES.map((r) => r.entity),
    relations: RES.filter((r) => r.parent).map((r) => [r.entity, r.parent.entity]).concat(RES.filter((r) => r.parent2).map((r) => [r.entity, r.parent2.entity])),
    services: Object.fromEntries(SERVICES.map((s) => ["/" + s.id, s.id])),
    provenance: T_PROV,
    provenanceComplete: true,
  },
  sessionState() {
    return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: SESSION.name, value: SESSION.value, domain: "twin.rsbench.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname.replace(/\/$/, "");
    const authed = String(req.headers.cookie || "").split(/;\s*/).includes(SESSION.name + "=" + SESSION.value);
    if (p === "") return html(res, "<!doctype html><html><head><title>Twin</title></head><body><h1>twin</h1><script src=\"/app.js\"></script></body></html>");
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    const svc = SERVICES.find((s) => p.startsWith(s.prefix + "/"));
    if (!svc) return send(res, 404, "text/plain", "not found");
    const m = /^([a-z]+)(?:\/([^/]+))?$/.exec(p.slice(svc.prefix.length + 1));
    const r = m && byKey.get(svc.id + "/" + m[1]);
    const anyR = r || { svc, i: 0 };
    if (!r) return reply(res, anyR, 404, STACK[svc.stack].err(404, p));
    if (r.auth && !authed) return reply(res, r, 401, STACK[svc.stack].err(401, p));
    if (!m[2] && req.method === "POST") return reply(res, r, 422, STACK[svc.stack].err(422, p));
    if (!m[2]) return reply(res, r, 200, pageSpec(r).env(r.ids.map((id) => item(r, id))));
    const raw = decodeURIComponent(m[2]);
    const id = r.idKind === "int" ? Number(raw) : raw;
    if (!r.ids.includes(id)) return reply(res, r, 404, STACK[svc.stack].err(404, p));
    return reply(res, r, 200, item(r, id));
  },
};
