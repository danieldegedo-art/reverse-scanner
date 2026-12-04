"use strict";

// Bench fixture "crAPI-like gateway" (v3 M11): three backend services behind
// one host, told apart by path prefix and by their own stacks:
//   /identity   Spring Boot (JSON error envelope timestamp/status/error/path)
//   /community  Go (plain-text 404s, "Content-Type: application/json" w/o charset)
//   /workshop   Django + gunicorn (Server: gunicorn, {"detail": ...} errors)
// Most operations need the session (guest 401 / 403); a few are public. The
// page calls everything as each state; TRUTH lists endpoints with their auth
// requirement and the service of each path prefix.

const { html, json, send } = require("../server");

const SESSION = { name: "crapiToken", value: "g" + "5".repeat(31) };
const VEHICLES = ["0f6a1c2e-6d7b-4e8f-9a0b-1c2d3e4f5a6b", "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"];
const POSTS = ["WJ3sJvy8Cn", "Xk4tKwz9Do", "Yl5uLxa0Ep"];
const ORDERS = [5001, 5002, 5003];
const MECHANICS = ["TRAC_JHN", "TRAC_MLK", "TRAC_RYN"];

// [method, path(s) called, truth template, service, auth]
const OPS = [
  ["GET", ["/identity/api/v2/user/dashboard"], "/identity/api/v2/user/dashboard", "identity", true],
  ["GET", ["/identity/api/v2/vehicle/vehicles"], "/identity/api/v2/vehicle/vehicles", "identity", true],
  ["GET", VEHICLES.map((v) => "/identity/api/v2/vehicle/" + v + "/location"), "/identity/api/v2/vehicle/{uuid}/location", "identity", true],
  ["GET", ["/identity/api/v2/user/videos"], "/identity/api/v2/user/videos", "identity", true],
  ["GET", ["/identity/api/v2/user/preferences"], "/identity/api/v2/user/preferences", "identity", true],
  ["POST", ["/identity/api/auth/login"], "/identity/api/auth/login", "identity", false],
  ["GET", ["/community/api/v2/community/posts/recent?limit=30&offset=0"], "/community/api/v2/community/posts/recent", "community", false],
  ["GET", POSTS.map((p) => "/community/api/v2/community/posts/" + p), "/community/api/v2/community/posts/{id}", "community", false],
  ["GET", ["/community/api/v2/community/posts/mine"], "/community/api/v2/community/posts/mine", "community", true],
  ["POST", ["/community/api/v2/coupon/validate-coupon"], "/community/api/v2/coupon/validate-coupon", "community", true],
  ["GET", ["/community/api/v2/community/notifications"], "/community/api/v2/community/notifications", "community", true],
  ["GET", ["/workshop/api/shop/products"], "/workshop/api/shop/products", "workshop", false],
  ["GET", ["/workshop/api/shop/orders/all"], "/workshop/api/shop/orders/all", "workshop", true],
  ["GET", ORDERS.map((o) => "/workshop/api/shop/orders/" + o), "/workshop/api/shop/orders/{int}", "workshop", true],
  ["GET", MECHANICS.map((m) => "/workshop/api/mechanic/service_requests/" + m), "/workshop/api/mechanic/service_requests/{id}", "workshop", true],
  ["GET", ["/workshop/api/shop/cart"], "/workshop/api/shop/cart", "workshop", true],
  ["GET", ["/workshop/api/mechanic/"], "/workshop/api/mechanic", "workshop", true],
];

const PAGE_JS = `
(function () {
  function j(r) { return r.json().catch(function () { return null; }); }
  function get(p) { return fetch(p, { headers: { accept: "application/json" } }).then(j).catch(function () { return null; }); }
  function post(p) { return fetch(p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: "", email: "" }) }).catch(function () {}); }
  var base = { id: "/identity/api", co: "/community/api/v2", ws: "/workshop/api" };
  get(base.id + "/v2/user/dashboard"); get(base.id + "/v2/user/videos"); get(base.id + "/v2/user/preferences");
  get(base.id + "/v2/vehicle/vehicles").then(function (vs) { (vs || []).concat(${JSON.stringify(VEHICLES.slice(1).map((u) => ({ uuid: u })))}).slice(0, 3).forEach(function (v) { get(base.id + "/v2/vehicle/" + v.uuid + "/location"); }); });
  post(base.id + "/auth/login");
  get(base.co + "/community/posts/recent?limit=30&offset=0").then(function (b) { ((b && b.posts) || []).forEach(function (p) { get(base.co + "/community/posts/" + p.id); }); });
  get(base.co + "/community/posts/mine"); get(base.co + "/community/notifications"); post(base.co + "/coupon/validate-coupon");
  get(base.ws + "/shop/products"); get(base.ws + "/shop/cart");
  get(base.ws + "/shop/orders/all").then(function (b) { ((b && b.orders) || []).forEach(function (o) { get(base.ws + "/shop/orders/" + o.id); }); });
  get(base.ws + "/mechanic/").then(function (b) { ((b && b.mechanics) || []).forEach(function (m) { get(base.ws + "/mechanic/service_requests/" + m.mechanic_code); }); });
})();`;

function bodyFor(service, path) {
  if (service === "identity") {
    if (/dashboard/.test(path)) return { id: 7, name: "R", email_verified: true, available_credit: 100, role: "ROLE_USER", video_url: null, vehicles: [] };
    if (/vehicles$/.test(path)) return [{ uuid: VEHICLES[0], status: "ACTIVE", model: { model: "Model", fueltype: 1 }, year: 2020 }];
    if (/location$/.test(path)) return { carId: VEHICLES[0], vehicleLocation: { id: 3, latitude: "x", longitude: "y" }, fullName: "x" };
    if (/videos/.test(path)) return [{ id: 1, video_name: "v", conversion_params: "-v codec h264" }];
    return { theme: "dark", locale: "en" };
  }
  if (service === "community") {
    if (/recent/.test(path)) return { posts: POSTS.map((p) => ({ id: p, title: "t", CreatedAt: "2024-01-01T00:00:00Z", author: { nickname: "n", vehicleid: VEHICLES[0] } })), next_offset: 30 };
    if (/mine/.test(path)) return { posts: [] };
    if (/notifications/.test(path)) return { notifications: [{ id: 1, kind: "comment", read: false }] };
    return { id: POSTS[0], title: "t", content: "c", comments: [], authorid: 7, CreatedAt: "2024-01-01T00:00:00Z" };
  }
  if (/products/.test(path)) return { products: [{ id: 1, name: "Seat", price: "10.00", image_url: "/i.png" }], credit: 100 };
  if (/orders\/all/.test(path)) return { orders: ORDERS.map((o) => ({ id: o, status: "delivered", quantity: 1, product: { id: 1, name: "Seat" } })) };
  if (/orders\/\d+/.test(path)) return { order: { id: ORDERS[0], status: "delivered", quantity: 1, product: { id: 1 } }, payment: { transaction_id: "tx" } };
  if (/service_requests/.test(path)) return { service_requests: [{ id: 1, problem_details: "x", vehicle: { vin: "v" } }] };
  if (/cart/.test(path)) return { items: [], total: "0.00" };
  return { mechanics: MECHANICS.map((m, i) => ({ id: i + 1, mechanic_code: m })) };
}

module.exports = {
  hosts: ["gateway.rsbench.test"],
  BENCH: { host: "gateway.rsbench.test", path: "/", env: { RS_SEED_NAME: "Bench" } },
  TRUTH: {
    endpoints: OPS.map(([method, , template, , auth]) => ({ method, template, exercisedBy: "load", auth: method === "POST" ? undefined : auth ? "required" : "none" })),
    services: { "/identity": "identity", "/community": "community", "/workshop": "workshop" },
    apiStyle: "rest-json",
  },
  sessionState() {
    return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: SESSION.name, value: SESSION.value, domain: "gateway.rsbench.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname.replace(/\/$/, "");
    const authed = String(req.headers.cookie || "").split(/;\s*/).includes(SESSION.name + "=" + SESSION.value);
    if (p === "") return html(res, `<!doctype html><html><head><title>crAPI</title></head><body><h1>crAPI</h1><script src="/app.js"></script></body></html>`);
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    const svc = (/^\/(identity|community|workshop)\//.exec(p + "/") || [])[1];
    if (!svc) return send(res, 404, "text/plain", "404 page not found");
    const op = OPS.find(([m, paths]) => m === req.method && paths.some((x) => x.split("?")[0].replace(/\/$/, "") === p));
    // Spring Security's default response headers on the identity service.
    const stack = svc === "identity" ? { "x-content-type-options": "nosniff", "x-xss-protection": "0", "cache-control": "no-cache, no-store, max-age=0, must-revalidate", pragma: "no-cache", expires: "0", "x-frame-options": "DENY" } : svc === "workshop" ? { server: "gunicorn", "x-frame-options": "DENY", vary: "Accept, Cookie" } : {};
    if (!op) {
      if (svc === "community") return send(res, 404, "text/plain", "404 page not found");
      if (svc === "workshop") return json(res, { detail: "Not found." }, 404, stack);
      return json(res, { timestamp: "2024-01-01T00:00:00.000+00:00", status: 404, error: "Not Found", path: p }, 404, stack);
    }
    if (req.method === "POST" && !op[4]) return json(res, { message: "Invalid Credentials" }, 400, stack);
    if (op[4] && !authed) {
      if (svc === "identity") return json(res, { timestamp: "2024-01-01T00:00:00.000+00:00", status: 401, error: "Unauthorized", path: p }, 401, stack);
      if (svc === "workshop") return json(res, { detail: "Authentication credentials were not provided." }, 401, stack);
      return send(res, 401, "application/json", JSON.stringify({ message: "Invalid Token" }), stack);
    }
    if (req.method === "POST") return json(res, { message: "Invalid Coupon Code" }, 422, stack);
    const body = bodyFor(svc, p);
    if (svc === "community") return send(res, 200, "application/json", JSON.stringify(body), stack);
    return json(res, body, 200, stack);
  },
};
