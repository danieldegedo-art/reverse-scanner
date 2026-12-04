"use strict";

// Real-time framing decoder (v3 M4 C3): WebSocket text / binary frames,
// EventSource messages, SSE bodies and Engine.IO long-polling bodies ->
// value-free message signatures for the capability map / AsyncAPI export.
//
// Protocols: Engine.IO v4 / Socket.IO v5 (open, namespaces, events, acks,
// binary placeholders), graphql-ws (graphql-transport-ws and the legacy
// subscriptions-transport-ws), SignalR JSON hub protocol (0x1E records),
// Phoenix channels v1 objects / v2 arrays incl. Supabase Realtime
// (postgres_changes -> schema / table / filter column / column types,
// broadcast, presence) and LiveView handle_event names, ActionCable (channel
// class, perform action, Turbo signed stream -> model class), STOMP
// (destinations), SockJS envelopes, Meteor DDP, Pusher / Reverb, JSON-RPC,
// MQTT (binary: packet type, topics), plain JSON event conventions
// ({type|event|action|op...: name}) and SSE event names.
//
// Record: { kind: "rt.message", proto, dir, type, name?, topic? (template:
// { s, j }, see common.tpl), ns?, keys?, fields?, tables?, columns?, n, first? }
// Value-free socket state dedupes signatures: a record is emitted the first
// time a signature is seen, when its payload shape changes (up to 4 shapes)
// and at count checkpoints (powers of two), so `n` is a lower bound of the
// signature count (the channel's exact frame totals come from the collector).

const crypto = require("crypto");
const C = require("./common");

const SIO_TYPES = ["connect", "disconnect", "event", "ack", "connect_error", "binary_event", "binary_ack"];
const MAX_SIGS = 300;

function sniff(meta, head) {
  // Frames: decoding is cheap and purely structural; every frame is tried.
  if (meta && meta.dir && (meta.dir === "sent" || meta.dir === "received") && !meta.mime) return 1;
  const u = C.urlOf(meta.url);
  const ws = [];
  if (u && /\/socket\.io\/?$|\/engine\.io\/?$/.test(u.pathname) && u.searchParams.has("EIO")) ws.push(0.9);
  if (/event-stream/i.test(meta.mime || "")) ws.push(0.6);
  if (meta.dir === "sent" || meta.dir === "received") ws.push(0.9);
  return C.score(ws);
}

const J = (s, b) => C.jsonParse(s, b);

function shapeHash(fields) {
  if (!fields || !fields.length) return "0";
  return crypto.createHash("sha1").update(JSON.stringify(fields.map((f) => [f.p, f.t]))).digest("hex").slice(0, 8);
}

function payloadInfo(v) {
  if (v === undefined) return {};
  if (v && typeof v === "object") return { keys: C.keysOf(v, 30), fields: C.fieldsOf(v, 40) };
  return { payload: C.kindOf(v) };
}

// ---- protocol recognisers: (text, ctx, st) -> sig | sig[] | null ------------

function socketio(s, ctx, st) {
  const m = /^([0-6])/.exec(s);
  if (!m) return null;
  const eio = m[1];
  const rest = s.slice(1);
  if (eio === "0") { const o = J(rest, ctx.budget); return o && typeof o === "object" && typeof o.sid === "string" ? { proto: "engine.io", type: "open", keys: C.keysOf(o), handshake: true } : null; }
  if (eio === "2" || eio === "3") return rest === "" || rest === "probe" ? { proto: "engine.io", type: eio === "2" ? "ping" : "pong" } : null;
  if (eio === "1") return rest === "" ? { proto: "engine.io", type: "close" } : null;
  if (eio === "5") return rest === "" ? { proto: "engine.io", type: "upgrade" } : null;
  if (eio === "6") return rest === "" ? { proto: "engine.io", type: "noop" } : null;
  // 4 = message: a Socket.IO packet
  const pm = /^([0-6])(?:(\d{1,4})-)?(\/[^,]{0,100},)?(\d{1,12})?/.exec(rest);
  if (!pm) return null;
  const t = +pm[1];
  const bodyText = rest.slice(pm[0].length);
  const body = bodyText === "" ? undefined : J(bodyText, ctx.budget);
  if (bodyText !== "" && body === undefined) return null;
  const ns = pm[3] ? pm[3].slice(0, -1) : "/";
  const sig = { proto: "socket.io", type: SIO_TYPES[t], ns: C.tpl(ns) };
  if (pm[4] != null) sig.ack = true;
  if (pm[2] != null) { sig.attachments = +pm[2]; st.sioPending = (st.sioPending || 0) + Math.min(+pm[2], 50); }
  if ((t === 2 || t === 5) && Array.isArray(body) && typeof body[0] === "string") {
    sig.name = C.eventName(body[0]) || "{x}";
    const args = body.slice(1);
    if (args.length === 1) Object.assign(sig, payloadInfo(args[0]));
    else if (args.length > 1) { sig.args = args.length; Object.assign(sig, payloadInfo(args[0])); }
  } else if (t === 3 || t === 6) { sig.type = SIO_TYPES[t]; if (Array.isArray(body) && body.length) Object.assign(sig, payloadInfo(body[0])); }
  else if (t === 0 || t === 4) { if (t === 0) sig.handshake = true; Object.assign(sig, payloadInfo(body)); }
  else if (body !== undefined) Object.assign(sig, payloadInfo(body));
  return sig;
}

function signalr(s, ctx, st) {
  if (s.indexOf("\u001e") < 0) return null;
  const parts = s.split("\u001e").filter(Boolean).slice(0, 50);
  const recs = parts.map((p) => J(p, ctx.budget));
  if (!recs.length || recs.some((x) => !x || typeof x !== "object" || Array.isArray(x))) return null;
  const KIND = { 1: "invocation", 2: "streamItem", 3: "completion", 4: "streamInvocation", 5: "cancelInvocation", 6: "ping", 7: "close", 8: "ack", 9: "sequence" };
  return recs.map((x) => {
    if (typeof x.protocol === "string") { st.signalr = x.protocol === "messagepack" ? "messagepack" : "json"; return { proto: "signalr", type: "handshake", name: C.eventName(x.protocol), handshake: true }; }
    if (!Object.keys(x).length) return { proto: "signalr", type: "handshakeResponse", handshake: true };
    if (x.type == null && x.error) return { proto: "signalr", type: "handshakeError", handshake: true };
    const sig = { proto: "signalr", type: KIND[x.type] || "other" };
    if (typeof x.target === "string") sig.name = C.eventName(x.target) || "{x}";
    if (Array.isArray(x.arguments)) { sig.args = x.arguments.length; if (x.arguments.length) Object.assign(sig, payloadInfo(x.arguments.find((a) => a && typeof a === "object") || x.arguments[0])); }
    if (x.type === 3 && x.result !== undefined) Object.assign(sig, payloadInfo(x.result));
    if (x.type === 3 && x.error) sig.error = true;
    return sig;
  });
}

function stomp(s, ctx) {
  const m = /^(CONNECT|STOMP|CONNECTED|SEND|SUBSCRIBE|UNSUBSCRIBE|MESSAGE|RECEIPT|ERROR|ACK|NACK|BEGIN|COMMIT|ABORT|DISCONNECT)\r?\n/.exec(s);
  if (!m) return null;
  const headEnd = s.search(/\r?\n\r?\n/);
  const head = s.slice(0, headEnd < 0 ? Math.min(s.length, 4096) : Math.min(headEnd, 4096));
  const dest = /\ndestination:([^\n\r]{1,200})/.exec(head);
  const sig = { proto: "stomp", type: m[1] };
  if (m[1] === "CONNECT" || m[1] === "STOMP" || m[1] === "CONNECTED") sig.handshake = true;
  if (dest) sig.topic = C.tpl(dest[1]);
  if (headEnd >= 0) {
    const body = s.slice(headEnd).replace(/^\r?\n\r?\n/, "").replace(/\u0000[\s\S]*$/, "");
    if (body) { const v = J(body, ctx.budget); if (v !== undefined) Object.assign(sig, payloadInfo(v)); else sig.payload = "text"; }
  }
  return sig;
}

function sockjs(s, ctx, st, dir) {
  if (s === "o") return { proto: "sockjs", type: "open", handshake: true };
  if (s === "h") return { proto: "sockjs", type: "heartbeat" };
  let inner = null;
  if (/^a\[/.test(s)) inner = J(s.slice(1), ctx.budget);
  else if (/^c\[/.test(s)) return { proto: "sockjs", type: "close" };
  else if (dir === "sent" && /^\["/.test(s)) inner = J(s, ctx.budget);
  if (!Array.isArray(inner) || !inner.every((x) => typeof x === "string")) return null;
  const out = [];
  for (const m of inner.slice(0, 20)) { const r = jsonFrame(m, ctx, st, dir); if (r) (Array.isArray(r) ? r : [r]).forEach((x) => out.push(Object.assign(x, { via: "sockjs" }))); else out.push({ proto: "sockjs", type: "message" }); }
  return out.length ? out : null;
}

const PHX_SYSTEM = /^(phx_join|phx_reply|phx_leave|phx_close|phx_error|heartbeat|presence_state|presence_diff|access_token|system|postgres_changes|broadcast)$/;
function phoenix(o, ctx, st, dir) {
  let topic, event, payload, version;
  if (Array.isArray(o) && o.length === 5 && typeof o[2] === "string" && typeof o[3] === "string") { [, , topic, event, payload] = o; version = 2; }
  else if (o && !Array.isArray(o) && typeof o.topic === "string" && typeof o.event === "string" && "payload" in o) { ({ topic, event, payload } = o); version = 1; }
  else return null;
  const proto = /^realtime:/.test(topic) ? "supabase-realtime" : /^lv:/.test(topic) ? "phoenix-liveview" : "phoenix";
  const sig = { proto, type: PHX_SYSTEM.test(event) ? event : "event", name: C.eventName(event) || "{x}", topic: proto === "phoenix-liveview" ? { s: ["lv", "{id}"], j: [0, 58] } : C.tpl(topic), v: version };
  if (event === "phx_join") sig.handshake = true;
  const p = payload && typeof payload === "object" ? payload : null;
  if (event === "phx_reply" && p) { sig.status = typeof p.status === "string" && /^(ok|error|timeout)$/.test(p.status) ? p.status : undefined; Object.assign(sig, payloadInfo(p.response)); }
  else if (event === "access_token" || event === "phx_join" && p && p.access_token) sig.keys = C.keysOf(p);
  else Object.assign(sig, payloadInfo(payload));
  // Supabase Realtime: postgres_changes subscriptions and change events.
  const cfg = p && p.config && typeof p.config === "object" ? p.config : null;
  const pcs = cfg && Array.isArray(cfg.postgres_changes) ? cfg.postgres_changes : p && p.response && Array.isArray(p.response.postgres_changes) ? p.response.postgres_changes : null;
  if (pcs) {
    sig.tables = pcs.slice(0, 20).map((c) => {
      const t = { event: typeof c.event === "string" && /^(\*|INSERT|UPDATE|DELETE)$/.test(c.event) ? (c.event === "*" ? "ALL" : c.event) : undefined, schema: C.ident(c.schema) || undefined, table: C.ident(c.table) || undefined };
      if (typeof c.filter === "string") { const fm = /^([A-Za-z_][\w]{0,62})=(eq|neq|lt|lte|gt|gte|in)\./.exec(c.filter); if (fm) { t.filterColumn = fm[1]; t.filterOp = fm[2]; } }
      return t;
    });
    if (cfg) sig.features = ["broadcast", "presence", "postgres_changes", "private"].filter((k) => cfg[k] !== undefined && cfg[k] !== false);
  }
  if (event === "postgres_changes" && p && p.data && typeof p.data === "object") {
    const d = p.data;
    const t = { schema: C.ident(d.schema) || undefined, table: C.ident(d.table) || undefined, event: typeof (d.type || d.eventType) === "string" && /^(INSERT|UPDATE|DELETE)$/.test(d.type || d.eventType) ? d.type || d.eventType : undefined };
    sig.tables = [t];
    if (Array.isArray(d.columns)) sig.columns = d.columns.slice(0, 80).map((c) => ({ name: C.ident(c && c.name) || "{x}", type: C.ident(c && c.type) || undefined }));
    const rec = d.record && typeof d.record === "object" ? d.record : d.new && typeof d.new === "object" ? d.new : null;
    if (rec) { sig.keys = C.keysOf(rec, 60); delete sig.fields; sig.fields = C.fieldsOf(rec, 60); }
  }
  if (event === "broadcast" && p && typeof p.event === "string") { sig.name = "broadcast:" + (C.eventName(p.event) || "{x}"); Object.assign(sig, payloadInfo(p.payload)); }
  if (proto === "phoenix-liveview" && event === "event" && p && typeof p.event === "string") { sig.name = C.eventName(p.event) || "{x}"; sig.handler = true; sig.uiEvent = C.eventName(p.type) || undefined; sig.keys = []; sig.fields = undefined; }
  return sig;
}

function actioncable(o, ctx, st, dir) {
  if (!o || typeof o !== "object" || Array.isArray(o)) return null;
  if (typeof o.type === "string" && /^(welcome|ping|confirm_subscription|reject_subscription|disconnect)$/.test(o.type)) {
    const id = typeof o.identifier === "string" ? J(o.identifier, ctx.budget) : null;
    return { proto: "actioncable", type: o.type, name: id && typeof id.channel === "string" ? C.eventName(id.channel) || "{x}" : undefined, handshake: o.type === "welcome" || o.type === "confirm_subscription" };
  }
  if (typeof o.identifier !== "string" || !(o.command || o.message !== undefined)) return null;
  const id = J(o.identifier, ctx.budget);
  if (!id || typeof id !== "object") return null;
  const sig = { proto: "actioncable", type: o.command ? String(o.command).replace(/[^a-z_]/gi, "").slice(0, 20) || "command" : "message", name: typeof id.channel === "string" ? C.eventName(id.channel.replace(/::/g, ".")) || "{x}" : "{x}" };
  sig.params = C.keysOf(id).filter((k) => k !== "channel");
  // Turbo::StreamsChannel: the signed stream name is base64 JSON before "--";
  // a GlobalID inside names the app and model class (the record id is dropped).
  if (typeof id.signed_stream_name === "string") {
    const mm = /^([A-Za-z0-9+/=_-]{4,400})--[0-9a-f]{8,}$/.exec(id.signed_stream_name);
    if (mm) {
      try {
        const dec = Buffer.from(mm[1], "base64").toString("utf-8");
        const g = /gid:\/\/([A-Za-z][\w-]{0,40})\/([A-Z][\w:]{0,60})\//.exec(dec);
        if (g) sig.model = { app: C.ident(g[1]) || "{x}", class: C.ident(g[2].replace(/::/g, ".")) || "{x}" };
      } catch (e) {}
    }
  }
  if (o.command === "message" && typeof o.data === "string") { const d = J(o.data, ctx.budget); if (d && typeof d.action === "string") { sig.action = C.eventName(d.action) || "{x}"; sig.handler = true; const rest = Object.assign({}, d); delete rest.action; Object.assign(sig, payloadInfo(rest)); } }
  if (o.message !== undefined) Object.assign(sig, payloadInfo(o.message));
  return sig;
}

const GQLWS = /^(connection_init|connection_ack|connection_error|connection_terminate|ka|ping|pong|subscribe|start|next|data|error|complete|stop)$/;
function graphqlws(o, ctx, st) {
  if (!o || typeof o !== "object" || Array.isArray(o) || typeof o.type !== "string" || !GQLWS.test(o.type)) return null;
  if (Object.keys(o).some((k) => !/^(type|id|payload)$/.test(k))) return null;
  const legacy = /^(start|data|ka|stop|connection_terminate|connection_error)$/.test(o.type);
  const sig = { proto: legacy ? "subscriptions-transport-ws" : /^(subscribe|next|complete|ping|pong)$/.test(o.type) ? "graphql-transport-ws" : "graphql-ws", type: o.type };
  if (/^connection_(init|ack)$/.test(o.type)) { sig.handshake = true; sig.keys = C.keysOf(o.payload); return sig; }
  const sid = o.id != null ? C.fp(String(o.id), ctx.fpKey) : null;
  st.gql = st.gql || {};
  if ((o.type === "subscribe" || o.type === "start") && o.payload && typeof o.payload === "object") {
    let nm = typeof o.payload.operationName === "string" ? o.payload.operationName : null;
    let opType = null;
    if (typeof o.payload.query === "string") { const mm = /^\s*(?:#[^\n]*\n\s*)*(query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]{0,79})?/.exec(o.payload.query.slice(0, 2000)); if (mm) { opType = mm[1]; nm = nm || mm[2] || null; } }
    sig.name = nm ? C.eventName(nm) || "{x}" : "{anonymous}";
    if (opType) sig.opType = opType;
    if (sid && Object.keys(st.gql).length < 200) st.gql[sid] = sig.name;
    sig.keys = C.keysOf(o.payload);
    return sig;
  }
  if (sid && st.gql[sid]) sig.name = st.gql[sid];
  if (o.payload && typeof o.payload === "object") { sig.keys = C.keysOf(o.payload); if (o.payload.data && typeof o.payload.data === "object") sig.fields = C.fieldsOf(o.payload.data, 40); }
  return sig;
}

function jsonrpc(o, ctx, st) {
  if (!o || typeof o !== "object" || Array.isArray(o) || o.jsonrpc !== "2.0") return null;
  st.rpc = st.rpc || {};
  const sid = o.id != null ? C.fp(String(o.id), ctx.fpKey) : null;
  if (typeof o.method === "string") {
    const nm = C.eventName(o.method) || "{x}";
    if (sid && Object.keys(st.rpc).length < 200) st.rpc[sid] = nm;
    return Object.assign({ proto: "json-rpc", type: sid ? "request" : "notification", name: nm }, payloadInfo(o.params));
  }
  const sig = { proto: "json-rpc", type: o.error ? "error" : "result", name: sid && st.rpc[sid] ? st.rpc[sid] : undefined };
  if (o.error && typeof o.error.code === "number") sig.code = o.error.code;
  else Object.assign(sig, payloadInfo(o.result));
  return sig;
}

function ddp(o) {
  if (!o || typeof o !== "object" || typeof o.msg !== "string" || !/^(connect|connected|failed|ping|pong|sub|unsub|nosub|added|changed|removed|ready|addedBefore|movedBefore|method|result|updated|error)$/.test(o.msg)) return null;
  const sig = { proto: "meteor-ddp", type: o.msg };
  if (o.msg === "connect" || o.msg === "connected") sig.handshake = true;
  const nm = o.msg === "sub" ? o.name : o.msg === "method" ? o.method : o.collection;
  if (typeof nm === "string") sig.name = C.eventName(nm) || "{x}";
  if (o.msg === "method" || o.msg === "sub") sig.handler = o.msg === "method";
  if (o.fields && typeof o.fields === "object") { sig.keys = C.keysOf(o.fields, 40); sig.fields = C.fieldsOf(o.fields, 40); }
  return sig;
}

function pusher(o, ctx) {
  if (!o || typeof o !== "object" || Array.isArray(o) || typeof o.event !== "string" || "topic" in o) return null;
  const data = typeof o.data === "string" ? J(o.data, ctx.budget) : o.data;
  const ch = typeof o.channel === "string" ? o.channel : data && typeof data.channel === "string" ? data.channel : null;
  const sys = /^pusher(_internal)?:/.test(o.event);
  if (!sys && !ch) return null;
  const sig = { proto: "pusher", type: sys ? o.event.replace(/^pusher(_internal)?:/, "") : "event", name: C.eventName(o.event.replace(/\\/g, ".")) || "{x}" };
  if (o.event === "pusher:connection_established") sig.handshake = true;
  if (ch) sig.topic = C.tpl(ch);
  if (sys) sig.keys = C.keysOf(data); else Object.assign(sig, payloadInfo(data));
  return sig;
}

function firebaseRtdb(o) {
  if (!o || typeof o !== "object" || Array.isArray(o) || (o.t !== "d" && o.t !== "c") || !o.d || typeof o.d !== "object") return null;
  const a = o.d.a, b = o.d.b && typeof o.d.b === "object" ? o.d.b : {};
  const KIND = { q: "listen", n: "unlisten", p: "put", m: "merge", d: "data", auth: "auth", gauth: "gauth", s: "stats", o: "onDisconnectPut" };
  const sig = { proto: "firebase-rtdb", type: o.t === "c" ? "control" : KIND[a] || (o.d.r != null ? "response" : "push") };
  if (o.t === "c") sig.handshake = true;
  if (typeof b.p === "string") sig.topic = C.tpl(b.p);
  if (b.d && typeof b.d === "object") sig.keys = C.keysOf(b.d, 40);
  return sig;
}

// {type|event|action|op|...: "name", ...}: the commonest custom convention.
const DISCRIMINATORS = ["type", "event", "action", "op", "cmd", "command", "kind", "e", "t", "msg", "messageType", "eventType", "name"];
function plainJson(o, ctx) {
  if (Array.isArray(o)) {
    if (o.length >= 1 && o.length <= 3 && typeof o[0] === "string" && C.eventName(o[0]) && /^[A-Za-z][\w:.-]{0,40}$/.test(o[0])) return Object.assign({ proto: "json-tuple", type: "event", name: o[0] }, payloadInfo(o[1]));
    return null;
  }
  if (!o || typeof o !== "object") return null;
  for (const k of DISCRIMINATORS) {
    const v = o[k];
    if (typeof v !== "string" || !/^[A-Za-z][\w:./-]{0,63}$/.test(v)) continue;
    const nm = C.eventName(v);
    if (!nm) continue;
    const rest = Object.assign({}, o); delete rest[k];
    const sig = { proto: "json-event", type: "event", name: nm, discriminator: k };
    for (const tk of ["channel", "topic", "room", "stream", "subject"]) if (typeof o[tk] === "string") { sig.topic = C.tpl(o[tk]); delete rest[tk]; break; }
    const inner = rest.data !== undefined && Object.keys(rest).length <= 3 ? rest.data : rest.payload !== undefined && Object.keys(rest).length <= 3 ? rest.payload : rest;
    Object.assign(sig, payloadInfo(inner));
    return sig;
  }
  return null;
}

function jsonFrame(s, ctx, st, dir) {
  const o = J(s, ctx.budget);
  if (o === undefined || o === null || typeof o !== "object") return null;
  return phoenix(o, ctx, st, dir) || actioncable(o, ctx, st, dir) || graphqlws(o, ctx, st) || jsonrpc(o, ctx, st) || ddp(o) || pusher(o, ctx) || firebaseRtdb(o) || plainJson(o, ctx);
}

function textFrame(s, ctx, st, dir, meta) {
  if (!s) return null;
  if (meta && meta.event != null) {
    // EventSource message: the event name is the message name.
    const ev = String(meta.event || "") || "message";
    const v = J(s, ctx.budget);
    const sig = { proto: "sse", type: "event", name: C.eventName(ev) || "{x}" };
    if (v !== undefined && v !== null && typeof v === "object") { const inner = plainJson(v, ctx); if (inner && ev === "message") { sig.name = inner.name; sig.discriminator = inner.discriminator; } Object.assign(sig, payloadInfo(v)); }
    else sig.payload = s === "[DONE]" ? "done" : "text";
    return sig;
  }
  const c = s.charCodeAt(0);
  if (c >= 48 && c <= 54) { const r = socketio(s, ctx, st); if (r) return r; }
  if (s.indexOf("\u001e") >= 0) { const r = signalr(s, ctx, st); if (r) return r; }
  if (c >= 65 && c <= 90 && /^[A-Z]+\r?\n/.test(s.slice(0, 16))) { const r = stomp(s, ctx); if (r) return r; }
  if (s === "o" || s === "h" || /^[ac]\[/.test(s)) { const r = sockjs(s, ctx, st, dir); if (r) return r; }
  if (c === 123 || c === 91) { const r = jsonFrame(s, ctx, st, dir); if (r) return r; if (/^\["/.test(s) && dir === "sent") { const r2 = sockjs(s, ctx, st, dir); if (r2) return r2; } }
  return null;
}

function mqtt(buf) {
  if (!buf || buf.length < 2) return null;
  const type = buf[0] >> 4;
  let i = 1, len = 0, mul = 1, k = 0;
  for (; k < 4; k++) { if (i >= buf.length) return null; const c = buf[i++]; len += (c & 127) * mul; mul *= 128; if (!(c & 128)) break; }
  if (k === 4 || i + len !== buf.length || type === 0) return null;
  const NAMES = ["", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP", "SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT", "AUTH"];
  const sig = { proto: "mqtt", type: NAMES[type] };
  const str = (j) => { if (j + 2 > buf.length) throw new Error("short"); const n = buf.readUInt16BE(j); if (j + 2 + n > buf.length) throw new Error("short"); return { s: buf.subarray(j + 2, j + 2 + n).toString("utf8"), e: j + 2 + n }; };
  try {
    if (type === 1) { const p = str(i); if (p.s !== "MQTT" && p.s !== "MQIsdp") return null; sig.version = buf[p.e]; sig.handshake = true; }
    else if (type === 3) sig.topic = C.tpl(str(i).s);
    else if (type === 8) { let j = i + 2; const ts = []; if (buf.length > j && buf[j] < 0x80 && buf.length - j > 2 && false) j++; while (j < buf.length && ts.length < 20) { const t = str(j); ts.push(C.tpl(t.s)); j = t.e + 1; } sig.topics = ts; }
  } catch (e) { return null; }
  return sig;
}

function binaryFrame(buf, ctx, st) {
  if (st.sioPending > 0) { st.sioPending--; return { proto: "socket.io", type: "attachment" }; }
  if (st.signalr === "messagepack") return { proto: "signalr", type: "messagepack" };
  return mqtt(buf) || { proto: "binary", type: "unknown" };
}

function sigKey(x) { return [x.proto, x.dir, x.type, x.name || "", C.tplString(x.topic) || "", C.tplString(x.ns) || ""].join("|"); }

// Emit / dedupe against the value-free socket state.
function emit(sigs, dir, st, out) {
  for (const s0 of sigs) {
    if (!s0) continue;
    const s = Object.assign({ kind: "rt.message", dir }, s0);
    if (s.fields && !s.fields.length) delete s.fields;
    if (s.keys && !s.keys.length) delete s.keys;
    const key = sigKey(s);
    const h = shapeHash(s.fields);
    st.sigs = st.sigs || {};
    let e = st.sigs[key];
    if (!e) {
      if (Object.keys(st.sigs).length >= MAX_SIGS) { st.overflow = (st.overflow || 0) + 1; s.n = 1; s.overflow = true; out.push(s); continue; }
      e = st.sigs[key] = { n: 0, h: [] };
    }
    e.n++;
    const newShape = !e.h.includes(h);
    if (newShape && e.h.length < 4) e.h.push(h);
    const checkpoint = (e.n & (e.n - 1)) === 0; // 1, 2, 4, 8, ...
    if (e.n === 1 || (newShape && e.h.length <= 4) || checkpoint) { s.n = e.n; if (e.n === 1) s.first = true; out.push(s); }
  }
}

// SSE body (text/event-stream) -> events.
function sseEvents(text, ctx) {
  const out = [];
  const blocks = String(text).split(/\r?\n\r?\n/);
  for (const b of blocks.slice(0, 5000)) {
    ctx.budget.take(1);
    if (!b.trim()) continue;
    let ev = null; const data = [];
    for (const line of b.split(/\r?\n/)) {
      if (line.startsWith("event:")) ev = line.slice(6).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
    }
    if (!data.length && !ev) continue;
    out.push({ event: ev, data: data.join("\n") });
  }
  return out;
}

function decode(input, ctx) {
  const meta = input.meta || {};
  const st = ctx.state || {};
  const out = [];
  const stats = { units: 0 };
  const t = ctx.transport;
  if (t === "ws-text") { stats.units = 1; const r = textFrame(String(input.text || ""), ctx, st, meta.dir, meta); emit(Array.isArray(r) ? r : [r || { proto: "unclassified", type: /^\s*[[{]/.test(String(input.text || "")) ? "json" : "text" }], meta.dir, st, out); return { records: out, state: st, stats }; }
  if (t === "ws-binary") { stats.units = 1; emit([binaryFrame(input.buf || Buffer.alloc(0), ctx, st)], meta.dir, st, out); return { records: out, state: st, stats }; }
  const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf-8") : "";
  const local = {};
  const u = C.urlOf(meta.url);
  if (u && /\/(socket|engine)\.io\/?$/.test(u.pathname) && u.searchParams.has("EIO")) {
    // Engine.IO long-polling: packets separated by 0x1E (v4).
    const packets = text.split("\u001e").slice(0, 500);
    for (const p of packets) { stats.units++; const r = socketio(p, ctx, local); emit([r ? Object.assign(r, { via: "polling" }) : null], "received", local, out); }
    return { records: out, stats };
  }
  if (/event-stream/i.test(meta.mime || "") || t === "sse") {
    for (const e of sseEvents(text, ctx)) { stats.units++; emit([textFrame(e.data, ctx, local, "received", { event: e.event || "" })].map((x) => x && Object.assign(x, { via: "sse-body" })), "received", local, out); }
    return { records: out, stats };
  }
  return { records: out, stats };
}

module.exports = { id: "realtime", version: 1, transports: ["ws-text", "ws-binary", "sse", "http-body"], sniff, decode, textFrame, sigKey };
