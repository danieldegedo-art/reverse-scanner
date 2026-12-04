"use strict";

// Graph layouts for the Backend Atlas (v3 M10), precomputed at build time so
// the offline page only draws. Pure and deterministic (same input -> same
// coordinates): Fruchterman-Reingold force-directed layout with a fixed
// start on a circle and linear cooling; disconnected nodes are packed on an
// outer ring. Coordinates are in a 1000 x 700 box.

const W = 1000, H = 700;

// nodes: [{ id, w? }], edges: [{ from, to }] -> Map(id -> { x, y })
function forceLayout(nodes, edges, opts) {
  const o = opts || {};
  const n = nodes.length;
  const pos = new Map();
  if (!n) return pos;
  const idx = new Map(nodes.map((x, i) => [x.id, i]));
  const E = edges.map((e) => [idx.get(e.from), idx.get(e.to)]).filter(([a, b]) => a != null && b != null && a !== b);
  const deg = new Array(n).fill(0);
  for (const [a, b] of E) { deg[a]++; deg[b]++; }
  const conn = [], iso = [];
  for (let i = 0; i < n; i++) (deg[i] ? conn : iso).push(i);
  const X = new Float64Array(n), Y = new Float64Array(n);
  const cx = W / 2, cy = H / 2;
  conn.forEach((i, k) => { const a = (2 * Math.PI * k) / Math.max(1, conn.length); X[i] = cx + 250 * Math.cos(a); Y[i] = cy + 200 * Math.sin(a); });
  const area = (W - 120) * (H - 120);
  const kk = Math.sqrt(area / Math.max(1, conn.length)) * 0.75;
  const iters = o.iterations || 250;
  let t = W / 10;
  const dx = new Float64Array(n), dy = new Float64Array(n);
  for (let it = 0; it < iters && conn.length > 1; it++) {
    dx.fill(0); dy.fill(0);
    for (let p = 0; p < conn.length; p++) for (let q = p + 1; q < conn.length; q++) {
      const i = conn[p], j = conn[q];
      let ddx = X[i] - X[j], ddy = Y[i] - Y[j];
      let d = Math.sqrt(ddx * ddx + ddy * ddy);
      if (d < 0.01) { ddx = 0.01 * (p - q); ddy = 0.01; d = 0.015; }
      const f = (kk * kk) / d;
      dx[i] += (ddx / d) * f; dy[i] += (ddy / d) * f; dx[j] -= (ddx / d) * f; dy[j] -= (ddy / d) * f;
    }
    for (const [a, b] of E) {
      const ddx = X[a] - X[b], ddy = Y[a] - Y[b];
      const d = Math.max(0.01, Math.sqrt(ddx * ddx + ddy * ddy));
      const f = (d * d) / kk;
      dx[a] -= (ddx / d) * f; dy[a] -= (ddy / d) * f; dx[b] += (ddx / d) * f; dy[b] += (ddy / d) * f;
    }
    for (const i of conn) {
      // Gravity keeps components together.
      dx[i] += (cx - X[i]) * 0.02 * kk / 50; dy[i] += (cy - Y[i]) * 0.02 * kk / 50;
      const d = Math.max(0.01, Math.sqrt(dx[i] * dx[i] + dy[i] * dy[i]));
      X[i] += (dx[i] / d) * Math.min(d, t); Y[i] += (dy[i] / d) * Math.min(d, t);
      X[i] = Math.min(W - 60, Math.max(60, X[i])); Y[i] = Math.min(H - 40, Math.max(40, Y[i]));
    }
    t = Math.max(0.5, t * (1 - 1 / iters) - 0.02);
  }
  if (conn.length === 1) { X[conn[0]] = cx; Y[conn[0]] = cy; }
  // Isolated nodes: a ring along the border.
  iso.forEach((i, k) => { const a = (2 * Math.PI * k) / Math.max(1, iso.length) - Math.PI / 2; X[i] = cx + (W / 2 - 50) * Math.cos(a); Y[i] = cy + (H / 2 - 30) * Math.sin(a); });
  for (let i = 0; i < n; i++) pos.set(nodes[i].id, { x: Math.round(X[i]), y: Math.round(Y[i]) });
  return pos;
}

module.exports = { forceLayout, W, H };
