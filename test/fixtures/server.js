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

  // WebSocket upgrades are routed to site.upgrade(req, socket, ctx).
  const onUpgrade = (proto) => (req, socket) => {
    const host = String(req.headers.host || "").replace(/:\d+$/, "").toLowerCase();
    let url; try { url = new URL(req.url, (proto === "https" ? "wss" : "ws") + "://" + req.headers.host); } catch (e) { socket.destroy(); return; }
    log.push({ t: Date.now(), proto, method: "UPGRADE", host, path: url.pathname, search: url.search, headers: Object.assign({}, req.headers), bodyLength: 0 });
    const site = byHost.get(host);
    if (!site || !site.upgrade) { socket.destroy(); return; }
    try { site.upgrade(req, socket, { host, url, proto, ports, origin, log }); } catch (e) { socket.destroy(); }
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
      h.on("upgrade", onUpgrade("http"));
      servers.push(h);
      ports.http = await listen(h);
      if (tls) {
        const s = https.createServer({ key: tls.key, cert: tls.cert }, handler("https"));
        s.on("upgrade", onUpgrade("https"));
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

// Minimal WebSocket server side (RFC 6455): handshake, send text, read frames.
// opts.protocol: the subprotocol to echo (Sec-WebSocket-Protocol).
function wsAccept(req, socket, onMessage, opts) {
  const key = req.headers["sec-websocket-key"];
  const accept = require("crypto").createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n" + (opts && opts.protocol ? "Sec-WebSocket-Protocol: " + opts.protocol + "\r\n" : "") + "\r\n");
  let buf = Buffer.alloc(0);
  socket.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 2) {
      const op = buf[0] & 0x0f; let len = buf[1] & 0x7f; let off = 2;
      if (len === 126) { len = buf.readUInt16BE(2); off = 4; } else if (len === 127) { len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const masked = !!(buf[1] & 0x80); const mask = masked ? buf.slice(off, off + 4) : null; if (masked) off += 4;
      if (buf.length < off + len) return;
      const payload = Buffer.from(buf.slice(off, off + len)); if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      buf = buf.slice(off + len);
      if (op === 8) { try { socket.end(); } catch (e) {} return; }
      if (op === 1 && onMessage) onMessage(payload.toString("utf-8"));
    }
  });
  socket.on("error", () => {});
  return {
    send(text) {
      const p = Buffer.from(text, "utf-8");
      const head = p.length < 126 ? Buffer.from([0x81, p.length]) : Buffer.from([0x81, 126, p.length >> 8, p.length & 0xff]);
      try { socket.write(Buffer.concat([head, p])); } catch (e) {}
    },
    sendBinary(buf) {
      const p = Buffer.from(buf);
      const head = p.length < 126 ? Buffer.from([0x82, p.length]) : Buffer.from([0x82, 126, p.length >> 8, p.length & 0xff]);
      try { socket.write(Buffer.concat([head, p])); } catch (e) {}
    },
  };
}

module.exports = { createFixtureServer, send, html, json, js, wsAccept };
