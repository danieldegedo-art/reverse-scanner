"use strict";

// Knowledge-graph pages for the in-app graph view (v3 M10): the app window
// never loads the whole graph; the main process serves it in pages over
// validated IPC, each with a precomputed force layout (the Atlas layout
// code). Filters: node type, text in the key; drill-in: one node and its
// neighbourhood. Value-free by construction - the stored graph (bkg.json)
// holds identifiers, labels, beliefs and evidence references only. Pure.

const { forceLayout, W, H } = require("../report/atlas-layout");

const RANK = { CONTRADICTED: 0, CONFIRMED: 1, INFERRED: 2, UNKNOWN: 3 };
const short = (v, n) => { const s = typeof v === "string" ? v : JSON.stringify(v); return s == null ? "" : s.length > n ? s.slice(0, n - 1) + "…" : s; };

function slim(n, neighbor) {
  const attrs = {};
  for (const [k, v] of Object.entries(n.attrs || {}).slice(0, 10)) attrs[k] = short(v, 80);
  return { id: n.id, type: n.type, key: short(n.key, 140), label: n.label || "UNKNOWN", b: typeof n.b === "number" ? n.b : null, attrs, signals: (n.signals || []).slice(0, 6), ev: (n.ev || []).slice(0, 8), neighbor: !!neighbor };
}

// graph: { nodes, edges } (bkg.json). opts: { type, q, page, pageSize, focus }
function graphPage(graph, opts) {
  const o = opts || {};
  const nodes = (graph && graph.nodes) || [], edges = (graph && graph.edges) || [];
  const types = {};
  for (const n of nodes) types[n.type] = (types[n.type] || 0) + 1;
  const deg = new Map();
  for (const e of edges) { deg.set(e.from, (deg.get(e.from) || 0) + 1); deg.set(e.to, (deg.get(e.to) || 0) + 1); }
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const pageSize = Math.min(Math.max(10, o.pageSize | 0 || 60), 150);
  let main, page = 0, pages = 1, total;
  if (o.focus && byId.has(o.focus)) {
    // Drill-in: the node, then its neighbours by degree.
    const nb = new Set();
    for (const e of edges) { if (e.from === o.focus) nb.add(e.to); else if (e.to === o.focus) nb.add(e.from); }
    main = [byId.get(o.focus)].concat(Array.from(nb).map((id) => byId.get(id)).filter(Boolean).sort((a, b) => (deg.get(b.id) || 0) - (deg.get(a.id) || 0)).slice(0, pageSize - 1));
    total = main.length;
  } else {
    const q = String(o.q || "").toLowerCase();
    const list = nodes.filter((n) => (!o.type || n.type === o.type) && (!q || String(n.key).toLowerCase().includes(q)))
      .sort((a, b) => (RANK[a.label] ?? 4) - (RANK[b.label] ?? 4) || (deg.get(b.id) || 0) - (deg.get(a.id) || 0) || String(a.key).localeCompare(String(b.key)));
    total = list.length;
    pages = Math.max(1, Math.ceil(total / pageSize));
    page = Math.min(Math.max(0, o.page | 0), pages - 1);
    main = list.slice(page * pageSize, (page + 1) * pageSize);
  }
  const inMain = new Set(main.map((n) => n.id));
  // Context: neighbours of the page that are not on it (drawn smaller), capped.
  const ctx = new Set();
  if (!o.focus) for (const e of edges) {
    if (ctx.size >= 40) break;
    if (inMain.has(e.from) && !inMain.has(e.to) && byId.has(e.to)) ctx.add(e.to);
    else if (inMain.has(e.to) && !inMain.has(e.from) && byId.has(e.from)) ctx.add(e.from);
  }
  const all = main.map((n) => slim(n, false)).concat(Array.from(ctx).map((id) => slim(byId.get(id), true)));
  const ids = new Set(all.map((n) => n.id));
  const es = edges.filter((e) => ids.has(e.from) && ids.has(e.to)).slice(0, 500).map((e) => ({ from: e.from, to: e.to, type: e.type, label: e.label || "UNKNOWN" }));
  const pos = forceLayout(all.map((n) => ({ id: n.id })), es, { iterations: all.length > 100 ? 150 : 250 });
  for (const n of all) { const p = pos.get(n.id) || { x: W / 2, y: H / 2 }; n.x = p.x; n.y = p.y; }
  return { width: W, height: H, types, total, page, pages, pageSize, focus: o.focus && byId.has(o.focus) ? o.focus : null, nodes: all, edges: es };
}

module.exports = { graphPage };
