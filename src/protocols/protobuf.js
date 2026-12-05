"use strict";

// Protobuf wire decoder (v3 extension; feeds the partial .proto export). For
// gRPC-web / Connect / application/(x-)protobuf bodies: unwrap the framing
// (5-byte envelopes; grpc-web-text is base64), then parse the wire format
// into a VALUE-FREE schema: field numbers, wire types and the scalar type
// they imply (varint -> int64, or bool when only 0 / 1 was seen; fixed32 /
// fixed64; length-delimited -> a nested message when it parses cleanly, a
// string when it is printable UTF-8, packed varints, else bytes), repetition
// and nesting. No value is kept. Field names do not travel on the wire, so
// fields are field_<number>. Bounded: depth 8, 2,000 fields per body.
//
// Records carry the schema FLATTENED (schema: [{ id, fields: [{ no, type,
// repeated, ref }] }], ref = id of a nested message) so the registry's
// depth-limited sanitizer keeps every level; unflatten() rebuilds the tree.

const MAX_DEPTH = 8, MAX_FIELDS = 2000;

function readVarint(buf, pos) {
  let x = 0n, shift = 0n, b;
  for (let i = 0; i < 10; i++) {
    if (pos >= buf.length) return null;
    b = buf[pos++];
    x |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return { value: x, pos };
    shift += 7n;
  }
  return null;
}

function isText(sub) {
  try { const s = new TextDecoder("utf-8", { fatal: true }).decode(sub); return /^[\x09\x0a\x0d\x20-\x7e -￿]*$/.test(s); } catch (e) { return false; }
}
function isPackedVarints(sub) {
  let pos = 0, n = 0;
  while (pos < sub.length) { const v = readVarint(sub, pos); if (!v) return false; pos = v.pos; n++; }
  return n >= 2;
}

// Parse one message; null when the bytes are not a clean message.
function parseMessage(buf, depth, budget) {
  if (depth > MAX_DEPTH) return null;
  const fields = new Map();
  let pos = 0;
  while (pos < buf.length) {
    if (++budget.n > MAX_FIELDS) return null;
    const k = readVarint(buf, pos); if (!k) return null;
    pos = k.pos;
    const no = Number(k.value >> 3n), wt = Number(k.value & 7n);
    if (no < 1 || no > 536870911 || (no >= 19000 && no <= 19999)) return null;
    let entry;
    if (wt === 0) { const v = readVarint(buf, pos); if (!v) return null; pos = v.pos; entry = { type: v.value <= 1n ? "bool" : "int64" }; }
    else if (wt === 1) { if (pos + 8 > buf.length) return null; pos += 8; entry = { type: "fixed64" }; }
    else if (wt === 5) { if (pos + 4 > buf.length) return null; pos += 4; entry = { type: "fixed32" }; }
    else if (wt === 2) {
      const l = readVarint(buf, pos); if (!l) return null;
      pos = l.pos; const len = Number(l.value);
      if (len < 0 || pos + len > buf.length) return null;
      const sub = buf.subarray(pos, pos + len); pos += len;
      const nested = len ? parseMessage(sub, depth + 1, budget) : null;
      const text = isText(sub);
      // Printable text that also happens to parse as a message (a UUID often
      // does) is text, unless it starts with a control byte: the key of a
      // low-numbered field (0x08-0x1f) - a string rarely starts with one.
      if (nested && nested.fields.length && (!text || sub[0] < 0x20)) entry = { type: "message", message: nested };
      else if (text) entry = { type: "string" };
      else if (isPackedVarints(sub)) entry = { type: "packed" };
      else entry = { type: "bytes" };
    } else return null; // groups (3, 4) and invalid wire types
    const prev = fields.get(no);
    if (prev) { prev.repeated = true; mergeEntry(prev, entry); } else fields.set(no, Object.assign({ no, repeated: false }, entry));
  }
  return { fields: Array.from(fields.values()).sort((a, b) => a.no - b.no) };
}

const LEN_TYPES = new Set(["string", "bytes", "message", "packed"]);
function mergeEntry(a, b) {
  if (a.type === b.type) { if (a.type === "message") a.message = mergeMessages(a.message, b.message); return a; }
  if ((a.type === "bool" && b.type === "int64") || (a.type === "int64" && b.type === "bool")) { a.type = "int64"; return a; }
  // A short printable / packed-looking payload next to a parsed message is
  // the same message; next to opaque bytes, the field is bytes.
  if (a.type === "message" && LEN_TYPES.has(b.type)) { if (b.type === "bytes") { a.type = "bytes"; delete a.message; } return a; }
  if (b.type === "message" && LEN_TYPES.has(a.type)) { if (a.type !== "bytes") { a.type = "message"; a.message = b.message; } return a; }
  if (LEN_TYPES.has(a.type) && LEN_TYPES.has(b.type)) { a.type = "bytes"; return a; }
  a.type = "mixed"; delete a.message; return a;
}
function mergeMessages(a, b) {
  if (!a) return b; if (!b) return a;
  const m = new Map(a.fields.map((f) => [f.no, Object.assign({}, f)]));
  for (const f of b.fields) { const p = m.get(f.no); if (p) { if (f.repeated) p.repeated = true; mergeEntry(p, Object.assign({}, f)); } else m.set(f.no, Object.assign({}, f, { optional: true })); }
  for (const f of a.fields) if (!b.fields.some((x) => x.no === f.no)) m.get(f.no).optional = true;
  return { fields: Array.from(m.values()).sort((x, y) => x.no - y.no) };
}

// Tree <-> flat list (ids m0, m1, ...; m0 is the root).
function flatten(root) {
  const out = [];
  const walk = (msg) => {
    const rec = { id: "m" + out.length, fields: [] };
    out.push(rec);
    for (const f of msg.fields) {
      const x = { no: f.no, type: f.type, repeated: !!f.repeated };
      if (f.optional) x.optional = true;
      if (f.type === "message" && f.message && out.length < 200) x.ref = walk(f.message);
      else if (f.type === "message") x.type = "bytes";
      rec.fields.push(x);
    }
    return rec.id;
  };
  walk(root);
  return out;
}
function unflatten(list) {
  const byId = new Map((Array.isArray(list) ? list : []).map((m) => [m && m.id, m]));
  const build = (id, depth) => {
    const m = byId.get(id);
    if (!m || depth > MAX_DEPTH) return { fields: [] };
    return { fields: (m.fields || []).filter((f) => f && Number.isInteger(f.no)).map((f) => {
      const x = { no: f.no, type: f.ref ? "message" : f.type, repeated: !!f.repeated };
      if (f.optional) x.optional = true;
      if (f.ref) x.message = build(f.ref, depth + 1);
      return x;
    }) };
  };
  return byId.has("m0") ? build("m0", 0) : null;
}

// gRPC-web / Connect envelopes: [flags:1][length:4 BE][message]...
// flags 0x80 = trailers (gRPC-web), 0x02 = end-of-stream (Connect),
// 0x01 = compressed (not parsed).
function unframe(buf) {
  const out = [];
  let pos = 0, compressed = 0;
  while (pos + 5 <= buf.length && out.length < 50) {
    const flags = buf[pos], len = buf.readUInt32BE(pos + 1);
    if (pos + 5 + len > buf.length) return null;
    if (!(flags & 0x80) && !(flags & 0x02)) { if (flags & 0x01) compressed++; else out.push(buf.subarray(pos + 5, pos + 5 + len)); }
    pos += 5 + len;
  }
  return pos === buf.length ? { messages: out, compressed } : null;
}

const PROTO_MIME = /grpc|protobuf|\/proto\b|connect\+proto/i;

// grpc-web-text may concatenate several padded base64 chunks.
function fromBase64Chunks(s) {
  const parts = String(s).replace(/\s+/g, "").split(/(?<==)(?=[^=])/);
  return Buffer.concat(parts.map((p) => Buffer.from(p, "base64")));
}

function decodeBody(buf, mime) {
  let b = buf;
  if (/grpc-web-text/i.test(mime)) b = fromBase64Chunks(b.toString("latin1"));
  const fr = /grpc|connect\+proto/i.test(mime) ? unframe(b) : null;
  const messages = fr ? fr.messages : [b];
  let schema = null;
  for (const m of messages) {
    if (!m.length) { schema = schema || { fields: [] }; continue; }
    const p = parseMessage(m, 0, { n: 0 });
    if (!p) return null;
    schema = mergeMessages(schema, p);
  }
  if (!schema && fr && fr.compressed) return { schema: null, framed: true, messages: 0, compressed: fr.compressed };
  return schema ? { schema, framed: !!fr, messages: messages.length, compressed: fr ? fr.compressed : 0 } : null;
}

// gRPC-web / Connect method from the request path:
// "/acme.user.v1.UserService/GetUser" -> { pkg, service, full, rpc }.
// Unqualified "/Greeter/SayHello" only under gRPC / Connect framing.
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,79}$/;
function grpcName(pathname, framed) {
  const { mayPublishIdentifier } = require("../redact/publish");
  const m = /\/((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)\/([A-Za-z_]\w*)$/.exec(String(pathname || ""));
  if (!m) return null;
  const parts = m[1].split(".");
  if (parts.length < 2 && !framed) return null;
  if (!parts.every((p) => IDENT.test(p)) || !IDENT.test(m[2]) || !mayPublishIdentifier(m[1]) || !mayPublishIdentifier(m[2])) return null;
  return { pkg: parts.slice(0, -1).join(".") || null, service: parts[parts.length - 1], full: m[1], rpc: m[2] };
}

function framingOf(mime, framed) {
  if (/grpc-web-text/i.test(mime)) return "grpc-web-text";
  if (/grpc-web/i.test(mime)) return "grpc-web";
  if (/connect\+proto/i.test(mime)) return "connect-stream";
  if (/grpc/i.test(mime)) return "grpc";
  if (/^\s*application\/proto\s*(;|$)/i.test(mime)) return "connect-unary";
  return framed ? "enveloped" : "protobuf";
}

module.exports = {
  id: "protobuf", version: 1, transports: ["http-body", "http-req"],
  sniff(meta) { return PROTO_MIME.test(String(meta.mime || "")) || PROTO_MIME.test(String((meta.headers || {})["content-type"] || "")) ? 0.9 : 0; },
  decode(input, ctx) {
    const buf = input.buf || (input.text != null ? Buffer.from(String(input.text), "latin1") : null);
    const meta0 = input.meta || {};
    const mime0 = String(meta0.mime || (meta0.headers && meta0.headers["content-type"]) || "");
    // An empty unenveloped body is an empty message (Connect unary, x-protobuf).
    if ((!buf || !buf.length) && !/grpc|connect\+proto/i.test(mime0) && (meta0.dir === "request" || (meta0.status >= 200 && meta0.status < 300))) {
      let path = null; try { path = new URL(meta0.url).pathname; } catch (e) {}
      const g = grpcName(path, false);
      return { records: [Object.assign({ kind: "protobuf.message", dir: meta0.dir || "response", framing: framingOf(mime0, false), messages: 1, schema: [{ id: "m0", fields: [] }] }, g ? { service: g.full, rpc: g.rpc } : {})] };
    }
    if (!buf || !buf.length) return { records: [] };
    ctx.budget.take(Math.ceil(buf.length / 32));
    const meta = input.meta || {};
    const mime = String(meta.mime || (meta.headers && meta.headers["content-type"]) || "");
    const r = decodeBody(buf, mime);
    if (!r) return { records: [], stats: { unparsed: 1 } };
    const rec = { kind: "protobuf.message", dir: meta.dir || "response", framing: framingOf(mime, r.framed), messages: r.messages };
    // The method identity, from the raw request path (stored URLs are redacted
    // and may mask the dotted service segment): protocol identifiers only.
    let path = null; try { path = new URL(meta.url).pathname; } catch (e) {}
    const g = grpcName(path, r.framed || /grpc|connect/i.test(mime));
    if (g) { rec.service = g.full; rec.rpc = g.rpc; }
    if (r.compressed) rec.compressed = r.compressed;
    if (r.schema) rec.schema = flatten(r.schema);
    return { records: [rec] };
  },
};
module.exports.decodeBody = decodeBody;
module.exports.parseMessage = parseMessage;
module.exports.mergeMessages = mergeMessages;
module.exports.unframe = unframe;
module.exports.flatten = flatten;
module.exports.unflatten = unflatten;
module.exports.grpcName = grpcName;
