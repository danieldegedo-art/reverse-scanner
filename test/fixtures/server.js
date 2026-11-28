"use strict";

// Zero-dependency fixture server for end-to-end tests.
//
// One HTTP listener (and optionally one HTTPS listener) serves many synthetic
// "sites", routed by the Host header. In test mode Electron maps every *.test
// hostname to 127.0.0.1 (host-resolver-rules), so e.g. news.rsfix.test and
// pay.rspay.test are genuinely different sites (cross-origin, out-of-process
// iframes) while all traffic lands here.
//
// Every request is recorded in `log`, which tests use to prove the scanner is
// observe-only (no form submissions, no logout fetches, robots honoured, ...).

const http = require("http");
const https = require("https");

function createFixtureServer({ sites, tls } = {}) {
  const log = [];
  const probes = [];
  const byHost = new Map();
  for (const site of sites || []) for (const h of site.hosts) byHost.set(h.toLowerCase(), site);
  const ports = { http: null, https: null };
  const servers = [];
  const sockets = new Set();

  const origin = (host, proto) => {
    const p = proto || "http";
    return p + "://" + host + ":" + ports[p];
  };

  const handler = (proto) => (req, res) => {
    const rawHost = String(req.headers.host || "");
    const host = rawHost.replace(/:\d+$/, "").toLowerCase();
    let url;
    try { url = new URL(req.url, proto + "://" + (rawHost || "localhost")); }
    catch (e) { res.writeHead(400); return res.end(); }
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      log.push({
        t: Date.now(), proto, method: req.method, host, path: url.pathname, search: url.search,
        headers: Object.assign({}, req.headers), bodyLength: body.length,
      });
      if (url.pathname === "/__rs/probe" && req.method === "POST") {
        try { probes.push({ host, path: url.search, data: JSON.parse(body.toString("utf-8")) }); } catch (e) {}
        res.writeHead(204, { "access-control-allow-origin": "*" });
        return res.end();
      }
      const site = byHost.get(host);
      if (!site) { res.writeHead(404, { "content-type": "text/plain" }); return res.end("no fixture site for host " + host); }
      const ctx = { host, url, body, proto, ports, origin, log };
      Promise.resolve()
        .then(() => site.handle(req, res, ctx))
        .catch((e) => {
          try { if (!res.headersSent) res.writeHead(500, { "content-type": "text/plain" }); res.end(String(e && e.stack || e)); } catch (_) {}
        });
    });
  };

  function listen(server) {
    // Track sockets so stop() can end long-lived responses (SSE, long-poll).
    server.on(server instanceof https.Server ? "secureConnection" : "connection", (sock) => {
      sockets.add(sock); sock.on("close", () => sockets.delete(sock));
    });
    return new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve(server.address().port));
    });
  }

  return {
    log,
    probes,
    ports,
    origin,
    url(host, path, proto) { return origin(host, proto) + (path || "/"); },
    async start() {
      const h = http.createServer(handler("http"));
      servers.push(h);
      ports.http = await listen(h);
      if (tls) {
        const s = https.createServer({ key: tls.key, cert: tls.cert }, handler("https"));
        servers.push(s);
        ports.https = await listen(s);
      }
      return this;
    },
    async stop() {
      for (const sock of sockets) { try { sock.destroy(); } catch (e) {} }
      await Promise.all(servers.map((s) => new Promise((r) => {
        try { s.closeAllConnections && s.closeAllConnections(); } catch (e) {}
        s.close(() => r());
      })));
    },
    requestsTo(host, path) {
      return log.filter((e) => e.host === host && (path == null || e.path === path));
    },
  };
}

// Small helpers for site handlers.
function send(res, status, type, body, headers) {
  res.writeHead(status, Object.assign({ "content-type": type, "cache-control": "no-store" }, headers || {}));
  res.end(body);
}
const html = (res, body, headers) => send(res, 200, "text/html; charset=utf-8", body, headers);
const json = (res, obj, status, headers) => send(res, status || 200, "application/json", JSON.stringify(obj), headers);
const js = (res, body, headers) => send(res, 200, "application/javascript", body, headers);

module.exports = { createFixtureServer, send, html, json, js };
