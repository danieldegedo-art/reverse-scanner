"use strict";

// Bench fixture "Connect / gRPC-web" (v3 M11): one page talks protobuf four
// ways -
//   Connect unary       POST /acme.chat.v1.RoomService/DeleteRoom   application/proto
//                       (empty response message = empty body)
//   gRPC-web (text)     POST /acme.chat.v1.RoomService/ListRooms    application/grpc-web-text
//   gRPC-web (binary)   POST /acme.billing.v1.LedgerService/GetBalance  application/grpc-web+proto
//   Connect streaming   POST /acme.metrics.v1.MetricsService/Watch  application/connect+proto
//                       (server streaming: three data frames + end-stream)
// The page ships the generated client of acme.chat.v1 (protobuf-es v2
// fileDesc) - so those methods join to declared names - but not of billing
// or metrics (wire schema only). Values (emails, names, tokens) travel only
// at runtime.

const { html, send } = require("../server");
const { roomsPbJs } = require("../../lib/proto-build");
const { makeCanaries } = require("../../lib/canary");

const C = makeCanaries("m11pb");
const vi = (n) => { const o = []; do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; o.push(b); } while (n); return Buffer.from(o); };
const len = (no, buf) => Buffer.concat([vi(no * 8 + 2), vi(buf.length), buf]);
const str = (no, s) => len(no, Buffer.from(s, "utf-8"));
const int = (no, n) => Buffer.concat([vi(no * 8), vi(n)]);
const f64 = (no) => Buffer.concat([vi(no * 8 + 1), Buffer.alloc(8, 7)]);
const frame = (buf, flags) => { const h = Buffer.alloc(5); h[0] = flags || 0; h.writeUInt32BE(buf.length, 1); return Buffer.concat([h, buf]); };

const room = (k) => len(1, Buffer.concat([str(1, "room-" + C.uuid7.slice(0, 8) + k), str(2, C.search), int(3, k % 2), len(4, Buffer.concat([str(1, C.personName), int(2, 9 + k)]))]));
const RESP = {
  "/acme.chat.v1.RoomService/ListRooms": () => Buffer.concat([room(0), room(1), str(2, "tok-" + C.uuid7)]),
  "/acme.chat.v1.RoomService/DeleteRoom": () => Buffer.alloc(0),
  "/acme.billing.v1.LedgerService/GetBalance": () => Buffer.concat([str(1, "EUR"), int(2, 125000), f64(3), len(4, Buffer.concat([int(1, 3), str(2, C.email)]))]),
};
const WATCH = [Buffer.concat([str(1, "cpu"), f64(2), int(3, 1)]), Buffer.concat([str(1, "mem"), f64(2), int(3, 2)]), Buffer.concat([str(1, "disk"), f64(2)])];

const PAGE_JS = `
(async () => {
  const seed = await (await fetch("/seed.json")).json();
  const enc = new TextEncoder();
  const vi = (n) => { const o = []; do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; o.push(b); } while (n); return o; };
  const str = (no, s) => { const b = Array.from(enc.encode(s)); return vi(no * 8 + 2).concat(vi(b.length), b); };
  const int = (no, n) => vi(no * 8).concat(vi(n));
  const frame = (m) => new Uint8Array([0, 0, 0, (m.length >> 8) & 255, m.length & 255].concat(m));
  const b64 = (u8) => btoa(String.fromCharCode.apply(null, Array.from(u8)));
  // gRPC-web text
  await (await fetch("/acme.chat.v1.RoomService/ListRooms", { method: "POST", headers: { "content-type": "application/grpc-web-text", "x-grpc-web": "1", accept: "application/grpc-web-text" }, body: b64(frame(str(1, seed.email).concat(int(2, 25)))) })).text();
  // Connect unary
  await (await fetch("/acme.chat.v1.RoomService/DeleteRoom", { method: "POST", headers: { "content-type": "application/proto", "connect-protocol-version": "1" }, body: new Uint8Array(str(1, seed.room)) })).arrayBuffer();
  // gRPC-web binary
  await (await fetch("/acme.billing.v1.LedgerService/GetBalance", { method: "POST", headers: { "content-type": "application/grpc-web+proto", "x-grpc-web": "1" }, body: frame(str(1, seed.account).concat(int(2, 1))) })).arrayBuffer();
  // Connect server streaming
  await (await fetch("/acme.metrics.v1.MetricsService/Watch", { method: "POST", headers: { "content-type": "application/connect+proto", "connect-protocol-version": "1" }, body: frame(str(1, seed.room).concat(int(2, 5))) })).arrayBuffer();
  document.title = "Connect bench done";
})();`;

module.exports = {
  hosts: ["connect.rsbench.test"],
  BENCH: { host: "connect.rsbench.test", path: "/" },
  CANARIES: { email: C.email, personName: C.personName, uuid7: C.uuid7, search: C.search },
  TRUTH: {
    protobuf: [
      { service: "acme.chat.v1.RoomService", rpc: "ListRooms", framing: "grpc-web-text", request: [[1, "string"], [2, "int64"]], response: [[1, "message"], [2, "string"]], declared: { request: ["owner_email", "page_size"], response: ["rooms", "next_page_token", "total"] } },
      { service: "acme.chat.v1.RoomService", rpc: "DeleteRoom", framing: "connect-unary", request: [[1, "string"]], response: [], declared: { request: ["id"], response: [] } },
      { service: "acme.billing.v1.LedgerService", rpc: "GetBalance", framing: "grpc-web", request: [[1, "string"], [2, "bool"]], response: [[1, "string"], [2, "int64"], [3, "fixed64"], [4, "message"]] },
      { service: "acme.metrics.v1.MetricsService", rpc: "Watch", framing: "connect-stream", serverStreaming: true, request: [[1, "string"], [2, "int64"]], response: [[1, "string"], [2, "fixed64"], [3, "int64"]] },
    ],
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") return html(res, "<!doctype html><html><head><title>Connect bench</title><script src=\"/gen/rooms_pb.js\"></script></head><body><h1>connect</h1><script src=\"/app.js\"></script></body></html>");
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    if (p === "/gen/rooms_pb.js") return send(res, 200, "application/javascript", roomsPbJs());
    if (p === "/seed.json") return send(res, 200, "application/json", JSON.stringify({ email: C.email, room: C.uuid7, account: "acct-" + C.uuid7 }));
    if (p === "/acme.metrics.v1.MetricsService/Watch") {
      res.writeHead(200, { "content-type": "application/connect+proto", "cache-control": "no-store" });
      return res.end(Buffer.concat(WATCH.map((m) => frame(m)).concat([frame(Buffer.from("{}"), 0x02)])));
    }
    const body = RESP[p];
    if (!body) return send(res, 404, "text/plain", "not found");
    const ct = String(req.headers["content-type"] || "");
    if (/grpc-web-text/.test(ct)) {
      res.writeHead(200, { "content-type": "application/grpc-web-text", "cache-control": "no-store" });
      return res.end(frame(body()).toString("base64") + frame(Buffer.from("grpc-status:0\r\n"), 0x80).toString("base64"));
    }
    if (/grpc-web/.test(ct)) {
      res.writeHead(200, { "content-type": "application/grpc-web+proto", "cache-control": "no-store" });
      return res.end(Buffer.concat([frame(body()), frame(Buffer.from("grpc-status:0\r\n"), 0x80)]));
    }
    res.writeHead(200, { "content-type": "application/proto", "cache-control": "no-store" });
    return res.end(body());
  },
};
