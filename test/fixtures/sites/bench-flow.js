"use strict";

// Bench fixture "flow state machine" (v3 M11): a checkout recorded with
// Record Flow. Each page advances itself (the tool never clicks): full
// navigations and SPA route changes (history.pushState, soft steps), an API
// call per state, a loop back to the catalog, and dynamic segments (product
// and order ids). The truth is the state machine the recording walks; the
// judge compares the mined directly-follows graph with it (node / edge F1,
// graph-edit-distance similarity).

const { html, json } = require("../server");

// [path, next (null = stop), how ("nav" | "spa"), api]
const WALK = [
  ["/", "/catalog", "nav", "/api/home"],
  ["/catalog", "/catalog/product/4711", "spa", "/api/catalog"],
  ["/catalog/product/4711", "/cart", "spa", "/api/products/4711"],
  ["/cart", "/checkout/shipping", "nav", "/api/cart"],
  ["/checkout/shipping", "/checkout/payment", "nav", "/api/shipping/options"],
  ["/checkout/payment", "/checkout/review", "spa", "/api/payment/methods"],
  ["/checkout/review", "/orders/7c9e6679-7425-40de-944b-e07fc1f90ae7/confirmation", "nav", "/api/cart/summary"],
  ["/orders/7c9e6679-7425-40de-944b-e07fc1f90ae7/confirmation", "/catalog?again=1", "nav", "/api/orders/7c9e6679-7425-40de-944b-e07fc1f90ae7"],
  ["/catalog", "/catalog/product/5822", "spa", "/api/catalog"],
  ["/catalog/product/5822", null, null, "/api/products/5822"],
];
const T = (p) => p.replace(/\/\d+(?=\/|$)/g, "/{int}").replace(/\/[0-9a-f]{8}-[0-9a-f-]{27}(?=\/|$)/g, "/{uuid}");
const EDGES = [];
for (let i = 0; i + 1 < WALK.length; i++) { const e = [T(WALK[i][0]), T(WALK[i + 1][0].split("?")[0])]; if (!EDGES.some((x) => x[0] === e[0] && x[1] === e[1])) EDGES.push(e); }

// One document per full navigation; SPA states run inside it.
function pageFor(path, again) {
  // The loop back to /catalog (?again=1) continues the walk from its second visit.
  const start = again ? WALK.findIndex((w, i) => w[0] === path && i > 1) : WALK.findIndex((w) => w[0] === path);
  if (start < 0) return null;
  const chain = [];
  for (let i = start; i < WALK.length; i++) { chain.push(WALK[i]); if (WALK[i][2] !== "spa") break; }
  return `<!doctype html><html><head><title>Flow ${path}</title></head><body><h1>${path}</h1>
<script>
(function () {
  var chain = ${JSON.stringify(chain)};
  var i = 0;
  function step() {
    var s = chain[i];
    fetch(s[3], { headers: { accept: "application/json" } }).catch(function () {});
    if (!s[1]) return;
    setTimeout(function () {
      if (s[2] === "spa") { history.pushState({}, "", s[1]); i++; step(); }
      else location.href = s[1];
    }, 900);
  }
  step();
})();
</script></body></html>`;
}

module.exports = {
  hosts: ["flow.rsbench.test"],
  BENCH: { host: "flow.rsbench.test", path: "/", env: { RS_SMOKE_RECORD: "1", RS_RECORD_TEST_PLAN: "stop@14000" }, timeoutMs: 120000 },
  TRUTH: { flow: { nodes: Array.from(new Set(WALK.map((w) => T(w[0])))), edges: EDGES } },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p.startsWith("/api/")) return json(res, { ok: true, state: p.split("/")[2] });
    const page = pageFor(p, ctx.url.searchParams.get("again") === "1");
    return page ? html(res, page) : json(res, { error: "not found" }, 404);
  },
};
