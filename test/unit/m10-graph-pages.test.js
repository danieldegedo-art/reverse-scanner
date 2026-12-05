"use strict";

// v3 M10 in-app graph: pages of the knowledge graph with a layout, filters,
// drill-in; payloads stay small and value-free.

const test = require("node:test");
const assert = require("node:assert");
const { graphPage } = require("../../src/store/graph-pages");

function graph(n) {
  const nodes = [], edges = [];
  for (let i = 0; i < n; i++) nodes.push({ id: "Endpoint:GET /x/" + i, type: i % 5 ? "Endpoint" : "Entity", key: (i % 5 ? "GET /x/" : "Thing") + i, label: i % 7 === 0 ? "CONFIRMED" : "INFERRED", b: 0.6, attrs: { method: "GET", long: "y".repeat(300) }, signals: ["s"], ev: [{ t: "req", pass: "p", id: String(i) }] });
  for (let i = 1; i < n; i++) edges.push({ from: nodes[i - 1].id, to: nodes[i].id, type: "partOf", label: "INFERRED" });
  return { nodes, edges };
}

test("pages: size, order (CONFIRMED first), layout inside the box, context neighbours", () => {
  const p = graphPage(graph(130), { pageSize: 50 });
  assert.strictEqual(p.total, 130); assert.strictEqual(p.pages, 3);
  const main = p.nodes.filter((n) => !n.neighbor);
  assert.strictEqual(main.length, 50);
  assert.ok(main.slice(0, 19).every((n) => n.label === "CONFIRMED"), "confirmed nodes first");
  assert.ok(p.nodes.every((n) => n.x >= 0 && n.x <= p.width && n.y >= 0 && n.y <= p.height));
  assert.ok(p.nodes.some((n) => n.neighbor), "neighbours outside the page give context");
  assert.ok(p.nodes[0].attrs.long.length <= 80, "attribute values are shortened");
  assert.strictEqual(graphPage(graph(130), { pageSize: 50, page: 99 }).page, 2, "page index is clamped");
});

test("filters and drill-in", () => {
  const g = graph(40);
  const ents = graphPage(g, { type: "Entity" });
  assert.ok(ents.nodes.filter((n) => !n.neighbor).every((n) => n.type === "Entity"));
  assert.deepStrictEqual(ents.types, { Entity: 8, Endpoint: 32 });
  assert.strictEqual(graphPage(g, { q: "get /x/1" }).total, 9, "1 and 11-19, without the Thing entities 10 and 15");
  const f = graphPage(g, { focus: g.nodes[10].id });
  assert.strictEqual(f.focus, g.nodes[10].id);
  assert.deepStrictEqual(f.nodes.map((n) => n.id).sort(), [g.nodes[9].id, g.nodes[10].id, g.nodes[11].id].sort());
  assert.strictEqual(graphPage(g, { focus: "nope" }).focus, null, "an unknown focus falls back to pages");
});
