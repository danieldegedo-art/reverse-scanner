"use strict";

// v3 M4 real-time / BaaS / AI bench site: Socket.IO over a raw WebSocket
// (Engine.IO v4 framing), a Supabase Realtime (Phoenix v1) join with a
// postgres_changes subscription and change event, a Vercel AI SDK v5 SSE
// chat stream with a tool call, PostgREST reads (select + embed + filters +
// Content-Range), an rpc call and a rejected column, a tRPC batch query and
// mutation, a gRPC-web call (binary protobuf), and a Next.js server
// action / RSC Flight response. Personal-
// looking values (CANARIES) travel only at runtime; none may reach decoder
// records, facts.protocols or the report.

const { html, json, send, wsAccept } = require("../server");
const { makeCanaries } = require("../../lib/canary");
const { roomsPbJs } = require("../../lib/proto-build");

const C = makeCanaries("m4rt");
const ACTION_ID = "7f3a9c0b1d2e3f405162738495a6b7c8d9e0f1a2";

const TRUTH = {
  host: "rt.m4bench.test",
  sockets: {
    "/socket.io/": { protocol: "socket.io", confidence: "CONFIRMED", sent: ["join room", "chat message"], received: ["chat message", "presence"] },
    "/realtime/v1/websocket": { protocol: "supabase-realtime", confidence: "CONFIRMED", table: "public.messages", event: "INSERT", filterColumn: "room_id", columns: ["id", "room_id", "body", "created_at"] },
  },
  ai: { endpoint: "POST rt.m4bench.test/api/chat", provider: "vercel-ai-v5", tools: ["searchDocs"], argKeys: ["query", "limit"] },
  postgrest: { tables: ["messages"], embeds: ["profiles"], fk: "messages_author_id_fkey", total: 57, rpc: "search_messages", rejected: "secret_flag", filters: ["room_id.eq"] },
  trpc: { "room.list": "query", "user.me": "query", "message.send": "mutation" },
  next: { action: ACTION_ID, route: "/rooms/{roomId}", component: "LikeButton" },
  grpc: { service: "acme.chat.v1.RoomService", rpc: "ListRooms", request: [[1, "string"], [2, "int64"]], room: [[1, "string"], [2, "string"], [3, "bool"], [4, "message"]],
    declared: { request: ["owner_email:seen", "page_size:seen"], response: ["rooms:seen", "next_page_token:seen", "total:not seen"] } },
};

const page = `<!doctype html><html><head><title>Realtime bench</title><script src="/static/rooms_pb.js"></script></head><body><h1>Realtime bench</h1>
<script>
(async () => {
  const seed = await (await fetch("/seed.json")).json();
  // Socket.IO (Engine.IO v4) over a raw WebSocket
  const sio = new WebSocket("ws://" + location.host + "/socket.io/?EIO=4&transport=websocket");
  sio.onmessage = (m) => {
    const d = String(m.data);
    if (d[0] === "0") sio.send("40");
    else if (d.startsWith("40")) { sio.send('42["join room",' + JSON.stringify({ room: seed.room }) + "]"); sio.send('42["chat message",' + JSON.stringify({ text: seed.text, to: seed.email }) + "]"); }
    else if (d === "2") sio.send("3");
  };
  // Supabase Realtime (Phoenix v1 JSON)
  const sb = new WebSocket("ws://" + location.host + "/realtime/v1/websocket?apikey=anon-public&vsn=1.0.0");
  sb.onopen = () => {
    sb.send(JSON.stringify({ topic: "realtime:public:messages", event: "phx_join", payload: { config: { broadcast: { self: false }, presence: { key: "" }, postgres_changes: [{ event: "INSERT", schema: "public", table: "messages", filter: "room_id=eq." + seed.room }] }, access_token: seed.token }, ref: "1", join_ref: "1" }));
    sb.send(JSON.stringify({ topic: "phoenix", event: "heartbeat", payload: {}, ref: "2" }));
  };
  // PostgREST / Supabase REST
  const H = { apikey: "anon-public", "accept-profile": "public", prefer: "count=exact" };
  await fetch("/rest/v1/messages?select=id,body,created_at,author:profiles!messages_author_id_fkey(username,avatar_url)&room_id=eq." + encodeURIComponent(seed.room) + "&or=(body.ilike.*" + encodeURIComponent(seed.search) + "*,pinned.is.true)&order=created_at.desc&limit=20", { headers: H });
  await fetch("/rest/v1/rpc/search_messages", { method: "POST", headers: Object.assign({ "content-type": "application/json" }, H), body: JSON.stringify({ query_text: seed.search, room: seed.room }) });
  await fetch("/rest/v1/messages?select=id,secret_flag", { headers: H });
  // tRPC batch query + mutation
  await fetch("/api/trpc/room.list,user.me?batch=1&input=" + encodeURIComponent(JSON.stringify({ 0: { json: { owner: seed.email } }, 1: { json: null, meta: { values: ["undefined"] } } })));
  await fetch("/api/trpc/message.send", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ json: { room: seed.room, text: seed.text } }) });
  // gRPC-web: binary protobuf in 5-byte frames (request and response)
  const enc = new TextEncoder();
  const vi = (n) => { const o = []; do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; o.push(b); } while (n); return o; };
  const str = (no, s) => { const b = Array.from(enc.encode(s)); return vi(no * 8 + 2).concat(vi(b.length), b); };
  const pbMsg = [].concat(str(1, seed.email), vi(2 * 8), vi(20));
  const g = await fetch("/acme.chat.v1.RoomService/ListRooms", { method: "POST", headers: { "content-type": "application/grpc-web+proto", "x-grpc-web": "1" }, body: new Uint8Array([0, 0, 0, 0, pbMsg.length].concat(pbMsg)) });
  await g.arrayBuffer();
  // Next.js server action (Flight response)
  await (await fetch("/rooms/" + encodeURIComponent(seed.room), { method: "POST", headers: { "next-action": "${ACTION_ID}", accept: "text/x-component", "next-router-state-tree": encodeURIComponent(JSON.stringify(["", { children: ["rooms", { children: [["roomId", seed.room, "d"], { children: ["__PAGE__", {}] }] }] }, null, null, true])), "content-type": "text/plain;charset=UTF-8" }, body: JSON.stringify([seed.text]) })).text();
  // Vercel AI SDK v5 UI message stream
  const r = await fetch("/api/chat", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ messages: [{ role: "user", content: seed.text }] }) });
  await r.text();
  document.title = "Realtime bench done";
})();
</script></body></html>`;

// Protobuf writer (server side of the gRPC-web call).
const pbVarint = (n) => { const o = []; do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; o.push(b); } while (n); return Buffer.from(o); };
const pbLen = (no, buf) => Buffer.concat([pbVarint(no * 8 + 2), pbVarint(buf.length), buf]);
const pbStr = (no, s) => pbLen(no, Buffer.from(s, "utf-8"));
const pbInt = (no, n) => Buffer.concat([pbVarint(no * 8), pbVarint(n)]);
const pbFrame = (buf, flags) => { const h = Buffer.alloc(5); h[0] = flags || 0; h.writeUInt32BE(buf.length, 1); return Buffer.concat([h, buf]); };
function grpcRooms(res) {
  const room = (id, name, member) => pbLen(1, Buffer.concat([pbStr(1, id), pbStr(2, name), pbInt(3, member ? 1 : 0), pbLen(4, Buffer.concat([pbStr(1, C.personName), pbInt(2, 9)]))]));
  const msg = Buffer.concat([room(C.uuid7, C.search, true), room("room-2", "General chat", false), pbStr(2, "next-page-" + C.uuid7)]);
  const body = Buffer.concat([pbFrame(msg), pbFrame(Buffer.from("grpc-status:0\r\ngrpc-message:\r\n"), 0x80)]);
  res.writeHead(200, { "content-type": "application/grpc-web+proto", "cache-control": "no-store" });
  res.end(body);
}

function aiStream(res) {
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", "x-vercel-ai-ui-message-stream": "v1" });
  const frames = [
    { type: "start", messageId: "msg-1" }, { type: "start-step" },
    { type: "tool-input-available", toolCallId: "call-1", toolName: "searchDocs", input: { query: C.search, limit: 3 } },
    { type: "tool-output-available", toolCallId: "call-1", output: { hits: [{ title: C.article }] } },
    { type: "text-start", id: "t1" }, { type: "text-delta", id: "t1", delta: "Dear " + C.personName + ", " }, { type: "text-delta", id: "t1", delta: C.article }, { type: "text-end", id: "t1" },
    { type: "finish-step" }, { type: "finish" },
  ];
  res.end(frames.map((f) => "data: " + JSON.stringify(f) + "\n\n").join("") + "data: [DONE]\n\n");
}

module.exports = {
  hosts: [TRUTH.host],
  CANARIES: { email: C.email, personName: C.personName, search: C.search, uuid7: C.uuid7, username: C.username },
  TRUTH,
  upgrade(req, socket, ctx) {
    const p = ctx.url.pathname;
    if (p === "/socket.io/") {
      const ws = wsAccept(req, socket, (t) => {
        if (t === "40") ws.send('40{"sid":"' + "s".repeat(20) + '"}');
        else if (t.startsWith('42["join room"')) ws.send('42["presence",' + JSON.stringify({ online: 3, users: [{ id: 9, name: C.personName }] }) + "]");
        else if (t.startsWith('42["chat message"')) { ws.send('42["chat message",' + JSON.stringify({ text: "re: " + C.search, from: { id: 7, name: C.personName, email: C.email } }) + "]"); ws.send("2"); }
      });
      ws.send('0{"sid":"' + "e".repeat(20) + '","upgrades":[],"pingInterval":25000,"pingTimeout":20000,"maxPayload":1000000}');
      return;
    }
    if (p === "/realtime/v1/websocket") {
      const ws = wsAccept(req, socket, (t) => {
        let m; try { m = JSON.parse(t); } catch (e) { return; }
        if (m.event === "phx_join") {
          ws.send(JSON.stringify({ topic: m.topic, event: "phx_reply", payload: { status: "ok", response: { postgres_changes: [{ id: 81234567, event: "INSERT", schema: "public", table: "messages", filter: "room_id=eq." + C.uuid7 }] } }, ref: m.ref }));
          setTimeout(() => ws.send(JSON.stringify({ topic: m.topic, event: "postgres_changes", payload: { data: { schema: "public", table: "messages", commit_timestamp: "2026-01-01T00:00:00Z", type: "INSERT", columns: [{ name: "id", type: "int8" }, { name: "room_id", type: "uuid" }, { name: "body", type: "text" }, { name: "created_at", type: "timestamptz" }], record: { id: 991, room_id: C.uuid7, body: C.article, created_at: "2026-01-01T00:00:00Z" }, errors: null }, ids: [81234567] }, ref: null })), 60);
        } else if (m.event === "heartbeat") ws.send(JSON.stringify({ topic: "phoenix", event: "phx_reply", payload: { status: "ok", response: {} }, ref: m.ref }));
      });
      return;
    }
    socket.destroy();
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") return html(res, page);
    if (p === "/seed.json") return json(res, { room: C.uuid7, text: C.article, email: C.email, search: C.search, token: "public-anon-token" });
    if (p === "/rest/v1/messages") {
      if (/secret_flag/.test(ctx.url.search)) return json(res, { code: "42703", details: null, hint: null, message: "column messages.secret_flag does not exist" }, 400);
      return json(res, [{ id: 1, body: C.article, created_at: "2026-01-01T00:00:00Z", author: { username: C.username, avatar_url: null } }, { id: 2, body: C.search, created_at: "2026-01-02T00:00:00Z", author: { username: "x", avatar_url: "https://cdn.example/a.png" } }], 206, { "content-range": "0-1/57" });
    }
    if (p === "/rest/v1/rpc/search_messages") return json(res, [{ id: 1, rank: 0.9, body: C.article }]);
    if (p === "/api/trpc/room.list,user.me") return json(res, [{ result: { data: { json: [{ id: C.uuid7, name: C.search, members: 3 }] } } }, { error: { json: { message: "Not signed in " + C.email, code: -32001, data: { code: "UNAUTHORIZED", httpStatus: 401, path: "user.me" } } } }], 207);
    if (p === "/api/trpc/message.send") return json(res, { result: { data: { json: { id: 77, createdAt: "2026-01-01T00:00:00Z" }, meta: { values: { createdAt: ["Date"] } } } } });
    if (/^\/rooms\//.test(p) && req.method === "POST") {
      const flight = '0:{"a":"$@1","f":"","b":"build-7"}\n1:["$","$L2",null,{"roomId":"' + C.uuid7 + '","initialLikes":3}]\n2:I["4512",["static/chunks/app/rooms/%5BroomId%5D/page-3f2a1b0c.js"],"LikeButton"]\n3:E{"digest":"2389"}\n';
      return send(res, 200, "text/x-component", flight, { vary: "RSC, Next-Router-State-Tree, Next-Router-Prefetch", "x-action-revalidated": "[[],0,0]" });
    }
    if (p === "/api/chat") return aiStream(res);
    if (p === "/acme.chat.v1.RoomService/ListRooms" && req.method === "POST") return grpcRooms(res);
    // protobuf-es v2 generated module: the schema as fileDesc("<base64>").
    if (p === "/static/rooms_pb.js") return send(res, 200, "application/javascript", roomsPbJs(), { "cache-control": "public, max-age=600" });
    return json(res, { error: "not found" }, 404);
  },
};
