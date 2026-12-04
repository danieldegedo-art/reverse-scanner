"use strict";

// Decoder Bench (v3 M6): an "ID zoo". The page's own JavaScript loads a small
// relational backend through several API styles (DRF envelope, JSON:API,
// GraphQL with __typename + Relay IDs, Mongo-ish ObjectIds, Discord-epoch
// snowflakes with created_at, ULIDs, KSUIDs, Firebase push IDs, cuid v1,
// TypeIDs, Stripe references) plus DECOYS (random 128-bit hex / base64 under
// ID-like names) and a Postgres foreign-key error. Every ID comes from a
// known generator at a known time (deterministic PRNG), so TRUTH lists the
// entities, relations with cardinality, ID kinds and the month buckets the
// publication policy allows. No ID value, exact timestamp or personal text
// may appear in any output (CANARIES).

const { html, json, send } = require("../server");

// ---- deterministic generators
let seed = 0x6d36;
function rnd() { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }
const pick = (s, n) => Array.from({ length: n }, () => s[Math.floor(rnd() * s.length)]).join("");
const HEX = "0123456789abcdef", CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ", B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", PUSH = "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";
const at = (y, m, d, h) => Date.UTC(y, m - 1, d, h || 10, Math.floor(rnd() * 60), Math.floor(rnd() * 60), Math.floor(rnd() * 1000));
const iso6 = (ms) => new Date(ms).toISOString().replace("Z", String(Math.floor(rnd() * 1000)).padStart(3, "0") + "Z"); // DRF-style 6 digits + Z

function uuid7(ms) { const h = ms.toString(16).padStart(12, "0") + "7" + pick(HEX, 3) + "89ab"[Math.floor(rnd() * 4)] + pick(HEX, 15); return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20, 32); }
const PROCS = [pick(HEX, 10), pick(HEX, 10)];
let oidCounter = Math.floor(rnd() * 0xffff);
const objectId = (ms) => Math.floor(ms / 1000).toString(16).padStart(8, "0") + PROCS[oidCounter % 2] + (oidCounter++ & 0xffffff).toString(16).padStart(6, "0");
const DISCORD = 1420070400000n;
const snowflake = (ms, w, p, inc) => (((BigInt(ms) - DISCORD) << 22n) | (BigInt(w) << 17n) | (BigInt(p) << 12n) | BigInt(inc)).toString();
function crock(n, len) { let s = ""; let x = BigInt(n); for (let i = 0; i < len; i++) { s = CROCK[Number(x & 31n)] + s; x >>= 5n; } return s; }
const ulid = (ms) => crock(ms, 10) + pick(CROCK, 16);
function ksuid(ms) { let n = BigInt(Math.floor(ms / 1000) - 1400000000) << 128n; for (let i = 0; i < 4; i++) n |= BigInt(Math.floor(rnd() * 4294967296)) << BigInt(32 * i); let s = ""; while (n > 0n) { s = B62[Number(n % 62n)] + s; n /= 62n; } return s.padStart(27, "0"); }
function pushId(ms) { let s = "", t = ms; for (let i = 0; i < 8; i++) { s = PUSH[t % 64] + s; t = Math.floor(t / 64); } return s + pick(PUSH, 12); }
let cuidCounter = 0;
const cuid1 = (ms) => "c" + ms.toString(36).padStart(8, "0") + (cuidCounter++).toString(36).padStart(4, "0") + pick("abcdefghijklmnopqrstuvwxyz0123456789", 12);
function typeid(prefix, ms) { const u = uuid7(ms).replace(/-/g, ""); return prefix + "_" + crock(BigInt("0x" + u), 26).toLowerCase(); }
const relay = (type, n) => Buffer.from(type + ":" + n).toString("base64");
const decoyHex = () => pick(HEX, 32);
const decoyB64 = () => Buffer.from(Array.from({ length: 16 }, () => Math.floor(rnd() * 256))).toString("base64");

// ---- the data
const ORGS = [[2023, 5, 3], [2023, 5, 11], [2023, 5, 20], [2023, 6, 2], [2023, 6, 14], [2023, 6, 25]].map(([y, m, d], i) => { const ms = at(y, m, d); return { _id: objectId(ms), name: "Org Quillon " + i, plan: "team", __v: 0, createdAt: new Date(ms).toISOString() }; });
const USERS = Array.from({ length: 12 }, (_, i) => { const ms = at(2024, 1 + Math.floor(i / 4), 3 + i, 9); return { id: uuid7(ms), email: "qz.user" + i + "@ids-mail.test", display_name: "Vardema Quillonsson " + i, org_id: ORGS[i % 6]._id, external_id: decoyB64(), created_at: iso6(ms) }; });
const PRODUCTS = Array.from({ length: 8 }, (_, i) => ({ type: "products", id: String(i + 1), attributes: { name: "Widget " + (i + 1), price: (9.5 + i).toFixed(2), sku: "SKU" + (100 + i) } }));
const ORDERS = Array.from({ length: 10 }, (_, i) => {
  const ms = at(2025, 7 + Math.floor(i / 5), 2 + i * 2);
  return {
    id: snowflake(ms, i % 3, 1, i), created_at: iso6(ms + 3 + (i % 5)), user_id: USERS[i % 5].id, total: (12.5 + i).toFixed(2), ref_id: decoyHex(),
    payment_ref: "pi_" + pick(B62, 24),
    line_items: [0, 1].map((k) => ({ id: ulid(ms + 1000 + k), product_id: String(1 + ((i + k * 3) % 8)), quantity: 1 + k })),
  };
});
const TAGS = Array.from({ length: 5 }, (_, i) => ({ __typename: "Tag", id: relay("Tag", i + 1), name: "tag" + i }));
const POSTS = Array.from({ length: 6 }, (_, i) => ({ __typename: "Post", id: relay("Post", i + 1), title: "Heron lantern essay " + i, author: { __typename: "User", id: USERS[i % 3].id, display_name: USERS[i % 3].display_name }, tags: [TAGS[i % 5], TAGS[(i + 2) % 5]] }));
const COMMENTS = [[2025, 2, 4], [2025, 2, 18], [2025, 3, 2], [2025, 3, 9], [2025, 3, 27]].map(([y, m, d], i) => { const ms = at(y, m, d); return { id: cuid1(ms), post_id: 1 + (i % 6), body: "The quiet heron counted lanterns " + i + " times", created_at: iso6(ms) }; });
const EVENTS = [[2024, 11, 5], [2024, 11, 12], [2024, 11, 28], [2024, 12, 3], [2024, 12, 15], [2024, 12, 30]].map(([y, m, d], i) => { const ms = at(y, m, d); return { id: ksuid(ms), actor_id: USERS[i].id, action: "login", occurred_at: iso6(ms) }; });
const MESSAGES = Array.from({ length: 6 }, (_, i) => { const ms = at(2025, 1, 4 + i * 4); return { id: pushId(ms), text: "Silver canal note number " + i, sent_at: iso6(ms) }; });
const INVOICES = Array.from({ length: 5 }, (_, i) => { const ms = at(2025, 9, 3 + i * 5); return { id: typeid("invoice", ms), customer: "cus_" + pick(B62, 14), amount_cents: 1000 + i * 250, created_at: iso6(ms) }; });
const ORDERS_CURSOR = Buffer.from(JSON.stringify({ created_at: ORDERS[9].created_at, id: ORDERS[9].id })).toString("base64");
const BAD_USER = uuid7(at(2024, 4, 1));

const PAGE_JS = `
(function () {
  function get(p) { return fetch(p, { headers: { accept: "application/json" } }).then(function (r) { return r.text(); }).catch(function () {}); }
  get("/api/me");
  get("/api/users/?page=1");
  get("/api/orgs");
  get("/api/products");
  get("/api/orders");
  get("/api/comments");
  get("/api/events");
  get("/api/messages");
  get("/api/invoices");
  fetch("/graphql", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ operationName: "Feed", query: "query Feed { posts { __typename id title author { __typename id display_name } tags { __typename id name } } }" }) }).catch(function () {});
  fetch("/api/orders", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ user_id: (self.crypto && crypto.randomUUID ? crypto.randomUUID() : "unknown-user"), items: [] }) }).catch(function () {});
})();`;

const ROUTES = {
  "/api/me": () => ({ id: USERS[0].id, email: USERS[0].email, display_name: USERS[0].display_name, org_id: USERS[0].org_id, created_at: USERS[0].created_at }),
  "/api/users/": () => ({ count: USERS.length, next: "https://ids.rsbench.test/api/users/?page=2", previous: null, results: USERS }),
  "/api/orgs": () => ORGS,
  "/api/products": () => ({ data: PRODUCTS, meta: { count: PRODUCTS.length } }),
  "/api/orders": () => ({ orders: ORDERS, next_cursor: ORDERS_CURSOR }),
  "/api/comments": () => COMMENTS,
  "/api/events": () => ({ items: EVENTS, total: EVENTS.length }),
  "/api/messages": () => ({ messages: MESSAGES }),
  "/api/invoices": () => INVOICES,
};
const GRAPHQL = () => ({ data: { posts: POSTS } });
const FK_ERROR = { error: 'insert or update on table "orders" violates foreign key constraint "orders_user_id_fkey"', detail: "Key (user_id)=(" + BAD_USER + ") is not present in table \"users\".", code: "23503" };

// Every value that must never reach an output (IDs, exact times, text).
const CANARIES = {};
const addC = (k, v) => { if (v != null && String(v).length >= 6) CANARIES[k] = String(v); };
ORGS.forEach((o, i) => { addC("org" + i, o._id); addC("orgAt" + i, o.createdAt); addC("orgName" + i, o.name); });
USERS.forEach((u, i) => { addC("user" + i, u.id); addC("email" + i, u.email); addC("name" + i, u.display_name); addC("ext" + i, u.external_id); addC("userAt" + i, u.created_at); });
ORDERS.forEach((o, i) => { addC("order" + i, o.id); addC("orderAt" + i, o.created_at); addC("ref" + i, o.ref_id); addC("pay" + i, o.payment_ref); o.line_items.forEach((it, k) => addC("item" + i + "_" + k, it.id)); });
POSTS.forEach((p, i) => { addC("post" + i, p.id); addC("title" + i, p.title); });
TAGS.forEach((t, i) => addC("tag" + i, t.id));
COMMENTS.forEach((c, i) => { addC("comment" + i, c.id); addC("commentBody" + i, c.body); addC("commentAt" + i, c.created_at); });
EVENTS.forEach((e, i) => { addC("event" + i, e.id); addC("eventAt" + i, e.occurred_at); });
MESSAGES.forEach((m, i) => { addC("msg" + i, m.id); addC("msgText" + i, m.text); });
INVOICES.forEach((v, i) => { addC("inv" + i, v.id); addC("cus" + i, v.customer); });
addC("cursor", ORDERS_CURSOR); addC("badUser", BAD_USER);

module.exports = {
  // How test/bench/run.js scans it (the volume estimate is opt-in; e2e uses the same).
  BENCH: { host: "ids.rsbench.test", path: "/", env: { RS_CAPS_JSON: JSON.stringify({ idVolumeEstimate: true }) } },
  hosts: ["ids.rsbench.test"],
  CANARIES, ROUTES, GRAPHQL, FK_ERROR,
  // Ground truth (rs.bench-truth/1 subset).
  TRUTH: {
    entities: ["User", "Org", "Product", "Order", "LineItem", "Post", "Tag", "Comment", "Event", "Message", "Invoice"],
    relations: [
      { from: "User", via: "org_id", to: "Org", cardinality: "N:1" },
      { from: "Order", via: "user_id", to: "User", cardinality: "N:1", constraint: "orders_user_id_fkey" },
      { from: "LineItem", via: null, to: "Order", cardinality: "N:1" },
      { from: "LineItem", via: "product_id", to: "Product", cardinality: "N:1" },
      { from: "Post", via: "author", to: "User", cardinality: "N:1" },
      { from: "Tag", via: null, to: "Post", cardinality: "N:M" },
      { from: "Comment", via: "post_id", to: "Post", cardinality: "N:1" },
      { from: "Event", via: "actor_id", to: "User", cardinality: "N:1" },
    ],
    idKinds: { User: "uuid-v7", Org: "objectid", Product: "int", Order: "snowflake-discord", LineItem: "ulid", Post: "relay", Tag: "relay", Comment: "cuid1", Event: "ksuid", Message: "firebase-push", Invoice: "typeid" },
    decoyFields: [["User", "external_id"], ["Order", "ref_id"]],
    externalRefs: [["Order", "payment_ref", "stripe"], ["Invoice", "customer", "stripe"]],
    // What the publication policy allows (>= 5 IDs, months < 3 merged, never
    // the session user's own account entity: /api/me returns a User).
    months: {
      User: null,
      Org: { "2023-05": 3, "2023-06": 3 },
      Order: { "2025-07": 5, "2025-08": 5 },
      LineItem: { "2025-07": 10, "2025-08": 10 },
      Comment: { "2025-03": 3, other: 2 },
      Event: { "2024-11": 3, "2024-12": 3 },
      Message: { "2025-01": 6 },
      Invoice: { "2025-09": 5 },
    },
    technologies: [{ name: "PostgreSQL", label: "CONFIRMED" }, { name: "Django REST framework" }, { name: "MongoDB" }],
    ownAccount: "User",
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") return html(res, `<!doctype html><html><head><title>ID zoo</title></head><body><h1>id zoo</h1><script src="/app.js"></script></body></html>`);
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    if (p === "/graphql" && req.method === "POST") return json(res, GRAPHQL());
    if (p === "/api/orders" && req.method === "POST") return json(res, FK_ERROR, 409);
    if (ROUTES[p] && req.method === "GET") return json(res, ROUTES[p]());
    return send(res, 404, "application/json", JSON.stringify({ error: "not found" }));
  },
};
