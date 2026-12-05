#!/usr/bin/env node
"use strict";

// Digital twin (v3 M10 extension, decision D10 - opt-in): an offline,
// stateless mock of the decoded API, for building or testing a client
// against the reconstruction without touching the real site.
//
//   node tools/twin.js <scanDir | openapi.json> [--port 4010] [--host 127.0.0.1]
//
// It serves every decoded first-party operation of openapi.json on the
// loopback interface. Responses are SYNTHESIZED from the decoded schemas
// (src/api/openapi.js exampleOf: user@example.com, 0, "string" ...) -
// never observed values, which the decode does not hold anyway. An
// operation whose decoded auth requirement is CONFIRMED answers 401 when
// the request carries no Authorization header or cookie. Every response
// says it is a twin (X-RS-Twin header). The twin never makes a request.

const fs = require("fs");
const path = require("path");
const http = require("http");
const { exampleOf } = require("../src/api/openapi");

function loadDoc(p) {
  const file = fs.existsSync(p) && fs.statSync(p).isDirectory() ? path.join(p, "openapi.json") : p;
  return JSON.parse(fs.readFileSync(file, "utf-8"));
}

// "/api/users/{userId}/orders" -> RegExp
function matcher(template) {
  const re = "^" + template.split("/").map((s) => (/^\{[^}]+\}$/.test(s) ? "[^/]+" : s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))).join("/") + "/?$";
  return new RegExp(re);
}

function routesOf(doc) {
  const routes = [];
  for (const [p, item] of Object.entries(doc.paths || {})) for (const [method, op] of Object.entries(item)) {
    if (!/^(get|put|post|delete|patch|head|options)$/.test(method)) continue;
    const statuses = Object.keys(op.responses || {});
    const ok = statuses.find((s) => /^2/.test(s)) || statuses.find((s) => /^\d/.test(s)) || "200";
    const authRequired = (op["x-rs-auth"] || []).some((a) => a.scheme === "enforcement" && a.enforcement && a.enforcement.required === true && a.enforcement.label === "CONFIRMED");
    const denied = statuses.find((s) => s === "401" || s === "403") || "401";
    routes.push({ method: method.toUpperCase(), template: p, re: matcher(p), ok, denied, op, authRequired, literals: p.split("/").filter((s) => s && !/^\{/.test(s)).length });
  }
  // Literal routes before templated ones (/posts/recent before /posts/{id}).
  return routes.sort((a, b) => b.literals - a.literals);
}

function bodyFor(op, status) {
  const r = (op.responses || {})[status];
  const content = r && r.content ? Object.values(r.content)[0] : null;
  if (!content || !content.schema) return status === "204" ? null : { twin: true, note: "no response body was decoded for this operation" };
  return content.example !== undefined ? content.example : exampleOf(content.schema);
}

function createTwin(doc, opts) {
  const o = opts || {};
  const routes = routesOf(doc);
  const log = o.log || (() => {});
  return http.createServer((req, res) => {
    let u; try { u = new URL(req.url, "http://twin.local"); } catch (e) { res.writeHead(400); return res.end(); }
    const r = routes.find((x) => x.method === req.method && x.re.test(u.pathname));
    const send = (status, body) => {
      const text = body == null ? "" : JSON.stringify(body, null, 2);
      res.writeHead(Number(status) || 200, { "content-type": "application/json", "x-rs-twin": "synthesized from a decode; not the real service", "access-control-allow-origin": "*", "cache-control": "no-store" });
      res.end(text);
      log(req.method + " " + u.pathname + " -> " + status);
    };
    if (req.method === "OPTIONS") { res.writeHead(204, { "access-control-allow-origin": "*", "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE", "access-control-allow-headers": "*" }); return res.end(); }
    if (!r) return send(404, { twin: true, error: "no decoded operation matches " + req.method + " " + u.pathname });
    if (r.authRequired && !req.headers.authorization && !req.headers.cookie) return send(r.denied, bodyFor(r.op, r.denied) || { twin: true, error: "authentication required (decoded: CONFIRMED)" });
    // Drain a request body (never stored).
    req.on("data", () => {}); req.on("end", () => send(r.ok, bodyFor(r.op, r.ok)));
  });
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (!args[0]) { console.error("usage: node tools/twin.js <scanDir | openapi.json> [--port 4010] [--host 127.0.0.1]"); process.exit(2); }
  const doc = loadDoc(args[0]);
  const port = parseInt(args[args.indexOf("--port") + 1] || "", 10) || 4010;
  const host = args.includes("--host") ? args[args.indexOf("--host") + 1] : "127.0.0.1";
  if (!/^(127\.\d+\.\d+\.\d+|localhost|::1)$/.test(host)) { console.error("The twin only listens on the loopback interface."); process.exit(2); }
  const srv = createTwin(doc, { log: (l) => console.log("[twin] " + l) });
  srv.listen(port, host, () => console.log("[twin] " + routesOf(doc).length + " decoded operation(s) of " + ((doc.info && doc.info.title) || "the decode") + " on http://" + host + ":" + port + " - synthesized responses only; the real site is never contacted."));
}

module.exports = { createTwin, routesOf, loadDoc };
