"use strict";

// v3 M11: decoder fixes the new bench fixtures exposed (procedural twins,
// PocketBase, Next RSC, Connect, flow) - each pinned here without Electron.

const test = require("node:test");
const assert = require("node:assert");
const { shapeOf, shapeHash } = require("../../src/protocols/shapes");
const VP = require("../../src/protocols/provenance-fp");
const api = require("../../src/analyzers/api");
const prov = require("../../src/analyzers/provenance");
const N = require("../../src/datamodel/names");
const D = require("../../src/datamodel/id-decode");
const ids = require("../../src/model/ids");
const ingest = require("../../src/redact/ingest");
const reg = require("../../src/protocols/registry");

const KEY = "5a".repeat(32);
const sh = (o) => ({ hash: shapeHash(shapeOf(o, { key: KEY })), shape: shapeOf(o, { key: KEY }) });
let n = 0, t = 5000;
const req = (method, url, status, extra) => Object.assign({ requestId: String(++n), method, url, status, startedAt: (t += 10), resourceType: "fetch", mimeType: "application/json", reqHeaders: {}, respHeaders: {}, reqHeaderNames: [], respHeaderNames: [], cookiesSent: [] }, extra || {});

test("singularizer: -zes after a vowel, -ches loans, -oes, -ves, quizzes", () => {
  const got = ["sizes", "prizes", "quizzes", "buzzes", "waltzes", "boxes", "matches", "branches", "caches", "niches", "heroes", "shoes", "wolves", "knives", "archives", "viruses", "languages", "categories"].map((w) => N.singular(w));
  assert.deepStrictEqual(got, ["size", "prize", "quiz", "buzz", "waltz", "box", "match", "branch", "cache", "niche", "hero", "shoe", "wolf", "knife", "archive", "virus", "language", "category"]);
});

test("resource names: BaaS record containers name the collection, not 'records'", () => {
  assert.strictEqual(N.resourceOf("/api/collections/posts/records/{id}").name, "posts");
  assert.strictEqual(N.resourceOf("/api/collections/posts/records").name, "posts");
  assert.strictEqual(N.resourceOf("/v1/tables/orders/rows").name, "orders");
  assert.strictEqual(N.resourceOf("/api/items").name, "items", "a plain /items stays items");
});

test("ID kinds: PocketBase record ids are unique random ids", () => {
  assert.strictEqual(D.decodeId("k3j9x0a1b2c3d4e").kind, "pocketbase");
  assert.strictEqual(D.decodeId("abcdefghijklmno").kind, "unknown", "letters only is a word");
  assert.ok(D.UNIQUE_KIND.test("pocketbase"));
});

test("PocketBase decoder: path grammar + record envelope, identifiers only", () => {
  const body = JSON.stringify({ page: 1, perPage: 30, totalItems: 1, totalPages: 1, items: [{ id: "k3j9x0a1b2c3d4e", collectionId: "pbc_1", collectionName: "posts", created: "x", updated: "y", title: "Secret plan", author: "a1b2c3d4e5f6g7h", expand: { author: { id: "a1b2c3d4e5f6g7h" } } }] });
  const r = reg.decodeBody({ text: body, meta: { url: "https://pb.test/api/collections/posts/records?page=1&perPage=30&expand=author&filter=(title~'x')", mime: "application/json", status: 200, dir: "response" } });
  const rec = r.records.find((x) => x.kind === "pocketbase.request");
  assert.deepStrictEqual([rec.collection, rec.action, rec.list, rec.structural, rec.fields, rec.expand, rec.query], ["posts", "records", true, true, ["title", "author"], ["author"], ["page", "perPage", "expand", "filter"]]);
  assert.ok(!JSON.stringify(r).includes("Secret plan"));
});

test("route hints: declared Next routes template dynamic segments (api + capture)", () => {
  const hints = ids.routeHintsOf("rs-tree:/team/{member} | /dashboard | /docs/{slug__all}");
  assert.deepStrictEqual(hints, ["/team/{member}", "/dashboard"], "catch-alls are not hints");
  assert.strictEqual(ids.routeHintFor("/team/quillon", hints), "/team/{member}");
  assert.strictEqual(ids.routeHintFor("/dashboard", hints), null, "a literal route stays literal");
  assert.strictEqual(ids.routeHintFor("/team", hints), null);
  assert.strictEqual(ingest.maskDeclaredRoute("https://h.test/team/quillon?_rsc=1", hints), "https://h.test/team/{member}?_rsc=1");
  const tree = encodeURIComponent(JSON.stringify(["", { children: ["team", { children: [["member", "quillon", "d"], { children: ["__PAGE__", {}] }] }] }, null, null, true]));
  assert.deepStrictEqual(ingest.declaredRoutes({ "Next-Router-State-Tree": tree }), ["/team/{member}"]);
  // The API contract uses the hint for the literal path the page requested.
  const bundle = { scan: { target: "https://h.test/", config: {} }, passes: [{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, requests: [req("GET", "https://h.test/team/quillon?_rsc=a", 200, { mimeType: "text/x-component", reqHeaders: { "next-router-state-tree": "rs-tree:/team/{member}", rsc: "1" } })] } }] };
  const ops = api.run({ bundle, facts: {} }).facts.api.operations;
  assert.deepStrictEqual(ops.map((o) => o.template), ["/team/{member}"]);
  assert.ok(!JSON.stringify(ops).includes("quillon"));
});

test("provenance: an ambiguous producer is not CONFIRMED; the collection's own list is", () => {
  const W = "5f1c3b2a-9d1e-4f7c-8b6a-0e2d4c6f8a1b";
  const vp = (url) => ({ consumers: VP.consumerFps(url, {}, KEY), producers: [] });
  const requests = [
    req("GET", "https://s.test/api/widgets", 200, { respShape: sh({ items: [{ id: W, name: "a" }] }), vp: vp("https://s.test/api/widgets") }),
    req("GET", "https://s.test/api/brands", 200, { respShape: sh({ entries: [{ id: "b", widget_id: W }] }), vp: vp("https://s.test/api/brands") }),
    req("GET", "https://s.test/api/widgets/" + W, 200, { respShape: sh({ id: W }), vp: vp("https://s.test/api/widgets/" + W) }),
  ];
  const bundle = { scan: { target: "https://s.test/", config: {} }, passes: [{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, requests } }] };
  const facts = { api: api.run({ bundle, facts: {} }).facts.api };
  const P = prov.run({ bundle, facts }).facts.provenance;
  const to = (e) => /widgets\/\{/.test(e.to.op);
  const own = P.edges.find((e) => to(e) && /widgets$/.test(e.from.op));
  const other = P.edges.find((e) => to(e) && /brands$/.test(e.from.op));
  assert.strictEqual(own && own.label, "CONFIRMED", JSON.stringify(P.edges));
  assert.strictEqual(other && other.label, "INFERRED", "the brands foreign key also carried the value: an alternative, not proof");
  assert.strictEqual(other.candidates, 2);
});

test("protobuf: an empty Connect unary body is an empty message", () => {
  const r = reg.decodeBody({ text: "", meta: { url: "https://c.test/acme.v1.Svc/Delete", mime: "application/proto", status: 200, dir: "response" } });
  const rec = r.records.find((x) => x.kind === "protobuf.message");
  assert.deepStrictEqual([rec.framing, rec.service, rec.rpc, rec.schema], ["connect-unary", "acme.v1.Svc", "Delete", [{ id: "m0", fields: [] }]]);
});
