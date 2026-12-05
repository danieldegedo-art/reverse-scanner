"use strict";

// Tap proxy for the Docker bench (test-only). The scanner browses
// http://<id>.dockerbench.test:<port>/ (the harness maps *.test to
// 127.0.0.1); the tap forwards every request to the real target and logs
// what the browser actually exercised - method, path, status, and for JSON
// bodies the GraphQL operationName / JSON-RPC method - the R_exercised
// ground truth. Nothing here is part of the app.

const http = require("http");

function createTap(target) {
  const up = new URL(target);
  const log = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const entry = { t: Date.now(), method: req.method, path: (req.url || "/").split("?")[0], query: (req.url || "").includes("?") ? Array.from(new URL(req.url, "http://x").searchParams.keys()) : [], status: null, ct: req.headers["content-type"] || null, accept: req.headers.accept || null, dest: req.headers["sec-fetch-dest"] || null };
      if (/json/.test(entry.ct || "") && body.length && body.length < 1e6) {
        try { const v = JSON.parse(body.toString("utf-8")); const one = Array.isArray(v) ? v[0] : v; if (one && typeof one.operationName === "string") entry.graphql = one.operationName; if (one && typeof one.method === "string" && one.jsonrpc) entry.jsonrpc = one.method; if (one && typeof one.query === "string" && !entry.graphql) { const m = /^\s*(query|mutation|subscription)\s+([A-Za-z_]\w*)/.exec(one.query); if (m) entry.graphql = m[2]; } } catch (e) {}
      }
      log.push(entry);
      const headers = Object.assign({}, req.headers, { host: up.host });
      delete headers["accept-encoding"]; // plain bodies keep the tap simple
      const fwd = http.request({ host: up.hostname, port: up.port || 80, method: req.method, path: req.url, headers }, (r) => {
        entry.status = r.statusCode;
        // Redirects back to the target's own origin go through the tap.
        const h = Object.assign({}, r.headers);
        if (h.location) h.location = String(h.location).replace(up.origin, "");
        res.writeHead(r.statusCode, h);
        r.pipe(res);
      });
      fwd.on("error", (e) => { entry.status = 502; entry.error = e.code || String(e); if (!res.headersSent) res.writeHead(502); res.end(); });
      fwd.end(body);
    });
  });
  server.on("upgrade", (req, socket) => socket.destroy()); // WebSockets: not tapped (logged as attempted)
  return {
    log,
    start: () => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port))),
    stop: () => new Promise((r) => server.close(() => r())),
  };
}

module.exports = { createTap };
