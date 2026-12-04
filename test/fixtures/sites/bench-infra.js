"use strict";

// M7 infrastructure bench: one page, four back-end services behind three
// edge layers and two gateways. Every edge / gateway / runtime signal is a
// header or body the PAGE's own requests receive (observe-only).
//
//   www.rsinfra.test        page + static asset (nginx ETag), Cloudflare edge
//   api.rsinfra.test/orders Express (x-powered-by, connect.sid, Express ETag,
//                           "Cannot GET" 404s, ms-Z dates) behind Kong + Cloudflare
//   api.rsinfra.test/accounts FastAPI-like (uvicorn, 422 validation envelope,
//                           {"detail"} 404s, us+offset dates) behind Kong + Cloudflare
//   cat.rsinfra.test/api    Spring Boot (error envelope, JSESSIONID) behind
//                           Envoy, Fastly edge (x-served-by shield + edge, X-Timer)
//   app.rsinfra.test/api    Next.js API routes on Vercel (x-vercel-id edge + function)

const { html, json, send } = require("../server");

let rayN = 0;
const ray = (pop) => (0x8a1b2c3d4e5f0000 + rayN++).toString(16).padStart(16, "0").slice(-16) + "-" + pop;
const cf = (pop, cache) => ({ "cf-ray": ray(pop), "cf-cache-status": cache || "DYNAMIC", server: "cloudflare", "server-timing": "cfCacheStatus;desc=\"" + (cache || "DYNAMIC") + "\", cfOrigin;dur=" + (cache === "HIT" ? 0 : 23) });
const kong = (up) => ({ via: "1.1 kong/3.4.2", "x-kong-upstream-latency": String(up), "x-kong-proxy-latency": "1", "x-kong-request-id": "6f1e2d3c4b5a69788796a5b4c3d2e1f0" });
const cors = { "access-control-allow-origin": "*" };
const MTIME = Math.floor(Date.UTC(2026, 9, 14, 8, 30, 0) / 1000); // static assets: 2026-10
const ms = Date.UTC(2026, 10, 2, 9, 15, 30, 123);
const isoMsZ = (d) => new Date(ms + d * 3600000).toISOString();
const isoUsOff = (d) => new Date(ms + d * 3600000).toISOString().replace("Z", "") + "456+00:00";
const isoMsOff = (d) => new Date(ms + d * 3600000).toISOString().replace("Z", "+00:00");

function expressEtag(body) { return 'W/"' + Buffer.byteLength(body).toString(16) + "-" + require("crypto").createHash("sha1").update(body).digest("base64").slice(0, 27) + '"'; }

const TRUTH = {
  // service label of an endpoint (host + first path segment)
  serviceOf(host, path) {
    const h = String(host).split(":")[0], seg = String(path).split("/").filter(Boolean)[0] || "";
    if (h === "www.rsinfra.test") return "web";
    if (h === "api.rsinfra.test") return seg === "orders" ? "orders" : seg === "accounts" ? "accounts" : "api-other";
    if (h === "cat.rsinfra.test") return "catalog";
    if (h === "app.rsinfra.test") return "app";
    return "third-party";
  },
  services: ["web", "orders", "accounts", "catalog", "app"],
  // must be detected (INFERRED or CONFIRMED)
  required: ["Cloudflare", "Fastly", "Vercel", "Kong", "Envoy", "Express", "Spring", "FastAPI", "Next.js", "Nginx"],
  // true of this bench (required + what they imply / what is literally present)
  acceptable: ["Cloudflare", "Fastly", "Vercel", "Kong", "Envoy", "Express", "Spring", "FastAPI", "Next.js", "Nginx", "Node.js", "Java", "Python", "C", "React", "Webpack", "Uvicorn", "Lua", "OpenResty"],
  confirmed: ["Express"],
  edge: { "www.rsinfra.test": "cloudflare", "api.rsinfra.test": "cloudflare", "cat.rsinfra.test": "fastly", "app.rsinfra.test": "vercel" },
  gateways: { orders: "kong", accounts: "kong", catalog: "envoy" },
  pops: { "api.rsinfra.test": ["cloudflare", "FRA"], "cat.rsinfra.test": ["fastly", "FRA"] },
};

module.exports = {
  // How test/bench/run.js scans it (one load is enough; e2e uses the same).
  BENCH: { host: "www.rsinfra.test", path: "/", env: { RS_SMOKE_LOADS: "1" } },
  hosts: ["www.rsinfra.test", "api.rsinfra.test", "cat.rsinfra.test", "app.rsinfra.test"],
  TRUTH,
  handle(req, res, ctx) {
    const p = ctx.url.pathname, host = ctx.host;
    if (host === "www.rsinfra.test") {
      if (p === "/static/app.js") {
        const body = "window.__rsinfra = 1;\n";
        return send(res, 200, "application/javascript", body, Object.assign(cf("FRA", "HIT"), { etag: '"' + MTIME.toString(16) + "-" + Buffer.byteLength(body).toString(16) + '"', "cache-control": "public, max-age=3600", age: "120" }));
      }
      if (p !== "/") return send(res, 404, "text/plain", "nf", cf("FRA"));
      const api = ctx.origin("api.rsinfra.test"), cat = ctx.origin("cat.rsinfra.test"), app = ctx.origin("app.rsinfra.test");
      const urls = [api + "/orders", api + "/orders/101", api + "/orders/9001", api + "/orders/9002",
        api + "/accounts/me", api + "/accounts/42", api + "/accounts?limit=abc", api + "/accounts/9999",
        cat + "/api/items", cat + "/api/items/7", cat + "/api/items/9999", cat + "/api/items/9998",
        app + "/api/session", app + "/api/flags", app + "/api/flags/beta"];
      return html(res, `<!doctype html><html><head><title>RS infra bench</title><script src="/static/app.js"></script></head>
<body><h1>Infra bench</h1><p>Orders, accounts, catalog and flags are loaded by this page.</p>
<script>
(async function () {
  for (const u of ${JSON.stringify(urls)}) { try { await fetch(u, { credentials: "omit" }).then((r) => r.text()); } catch (e) {} }
  document.body.setAttribute("data-done", "1");
})();
</script></body></html>`, cf("FRA"));
    }
    if (host === "api.rsinfra.test") {
      if (p.startsWith("/orders")) {
        const h = Object.assign({}, cors, cf("FRA"), kong(7), { "x-powered-by": "Express" });
        if (p === "/orders" || p === "/orders/101") {
          const body = JSON.stringify(p === "/orders" ? { orders: [{ orderId: 101, createdAt: isoMsZ(0), totalCents: 1299 }, { orderId: 102, createdAt: isoMsZ(5), totalCents: 450 }], nextCursor: null } : { orderId: 101, createdAt: isoMsZ(0), updatedAt: isoMsZ(2), lineItems: [] });
          return send(res, 200, "application/json; charset=utf-8", body, Object.assign(h, { etag: expressEtag(body), "set-cookie": "connect.sid=s%3Aabc.def; Path=/; HttpOnly" }));
        }
        return send(res, 404, "text/html; charset=utf-8", "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot GET " + p + "</pre>\n</body>\n</html>\n", h);
      }
      if (p.startsWith("/accounts")) {
        const h = Object.assign({}, cors, cf("FRA"), kong(4), { server: "uvicorn", "x-process-time": "0.0042" });
        if (p === "/accounts" && ctx.url.searchParams.get("limit") === "abc") return json(res, { detail: [{ loc: ["query", "limit"], msg: "value is not a valid integer", type: "type_error.integer" }] }, 422, h);
        if (p === "/accounts/9999") return json(res, { detail: "Not Found" }, 404, h);
        return json(res, { account_id: 42, display_name: "bench", created_at: isoUsOff(0), last_login_at: isoUsOff(3), plan_tier: "free" }, 200, h);
      }
      return json(res, { detail: "Not Found" }, 404, Object.assign({}, cors, cf("FRA")));
    }
    if (host === "cat.rsinfra.test") {
      const h = Object.assign({}, cors, { "x-served-by": "cache-iad-kiad7000025-IAD, cache-fra-etou8220040-FRA", "x-cache": "MISS, MISS", "x-timer": "S" + Math.floor(Date.now() / 1000) + ".123456,VS0,VE12", server: "envoy", "x-envoy-upstream-service-time": "11", "set-cookie": "JSESSIONID=ABC123DEF456; Path=/; HttpOnly" });
      if (p === "/api/items/9999" || p === "/api/items/9998") return json(res, { timestamp: isoMsOff(0), status: 404, error: "Not Found", path: p }, 404, h);
      if (p.startsWith("/api/items")) return json(res, p === "/api/items" ? { content: [{ itemId: 7, updatedAt: isoMsOff(1) }, { itemId: 8, updatedAt: isoMsOff(2) }], totalElements: 2 } : { itemId: 7, updatedAt: isoMsOff(1), priceCents: 990 }, 200, h);
      return json(res, { timestamp: isoMsOff(0), status: 404, error: "Not Found", path: p }, 404, h);
    }
    if (host === "app.rsinfra.test") {
      const h = Object.assign({}, cors, { "x-vercel-id": "fra1::iad1::" + "k7f2q-" + Date.now() + "-0a1b2c3d4e5f", "x-vercel-cache": "MISS", server: "Vercel", "x-powered-by": "Next.js", "x-matched-path": p.startsWith("/api/flags") ? "/api/flags/[[...slug]]" : p });
      if (p === "/api/session") return json(res, { user: null, expires: null }, 200, h);
      return json(res, { flags: { beta: false, newCheckout: true } }, 200, h);
    }
    return send(res, 404, "text/plain", "nf");
  },
};
