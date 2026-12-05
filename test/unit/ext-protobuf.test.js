"use strict";

// v3 extension: protobuf wire decoding (gRPC-web / Connect / x-protobuf)
// and the partial .proto export. Bytes are hand-built.

const test = require("node:test");
const assert = require("node:assert");
const reg = require("../../src/protocols/registry");
const PB = require("../../src/protocols/protobuf");
const PS = require("../../src/protocols/proto-schema");
const protocols = require("../../src/analyzers/protocols");
const { buildExports } = require("../../src/exports");

// --- tiny protobuf writer
const varint = (n) => { const out = []; let x = BigInt(n); do { let b = Number(x & 0x7fn); x >>= 7n; if (x) b |= 0x80; out.push(b); } while (x); return Buffer.from(out); };
const key = (no, wt) => varint((no << 3) | wt);
const vInt = (no, n) => Buffer.concat([key(no, 0), varint(n)]);
const vLen = (no, buf) => Buffer.concat([key(no, 2), varint(buf.length), buf]);
const vStr = (no, s) => vLen(no, Buffer.from(s, "utf-8"));
const vF32 = (no) => Buffer.concat([key(no, 5), Buffer.from([1, 2, 3, 4])]);
const frame = (buf, flags) => { const h = Buffer.alloc(5); h[0] = flags || 0; h.writeUInt32BE(buf.length, 1); return Buffer.concat([h, buf]); };

const SECRET = "tok-" + "zq81v-secret-value";
const user = (id, name, tags) => Buffer.concat([vInt(1, id), vStr(2, name), vLen(3, Buffer.concat([vStr(1, "addr-line"), vInt(2, 5)])), ...tags.map((t) => vStr(4, t)), vF32(5)]);

test("wire parser: scalars, nesting, repetition, packed, bytes; value-free", () => {
  const msg = Buffer.concat([user(1234567, SECRET, ["a-tag", "b-tag"]), vLen(6, Buffer.concat([varint(300), varint(5), varint(7)])), vLen(7, Buffer.from([0xff, 0xfe, 0x00, 0x80]))]);
  const r = PB.decodeBody(msg, "application/x-protobuf");
  const t = r.schema;
  assert.deepStrictEqual(t.fields.map((f) => [f.no, f.type, f.repeated]), [[1, "int64", false], [2, "string", false], [3, "message", false], [4, "string", true], [5, "fixed32", false], [6, "packed", false], [7, "bytes", false]]);
  assert.deepStrictEqual(t.fields[2].message.fields.map((f) => [f.no, f.type]), [[1, "string"], [2, "int64"]]);
  const flat = PB.flatten(t);
  assert.ok(!JSON.stringify(flat).includes("zq81v") && !JSON.stringify(flat).includes("1234567"), "no value in the schema");
  assert.deepStrictEqual(PB.unflatten(flat), JSON.parse(JSON.stringify(t)), "flatten / unflatten round-trip");
  assert.strictEqual(PB.decodeBody(Buffer.from("not protobuf at all {"), "application/x-protobuf"), null, "garbage is not a schema");
  assert.strictEqual(PB.decodeBody(Buffer.concat([key(3, 3)]), "application/x-protobuf"), null, "groups / invalid wire types rejected");
});

test("framing: gRPC-web trailers, grpc-web-text chunks, Connect end-stream, compressed", () => {
  const m = user(1, "x-name", []);
  const trailer = Buffer.from("grpc-status:0\r\n");
  const body = Buffer.concat([frame(m), frame(trailer, 0x80)]);
  const r = PB.decodeBody(body, "application/grpc-web+proto");
  assert.ok(r.framed && r.messages === 1 && r.schema.fields.length === 4);
  // grpc-web-text: the data frame and the trailer frame as separate padded base64 chunks
  const txt = frame(m).toString("base64") + frame(trailer, 0x80).toString("base64");
  const rt = PB.decodeBody(Buffer.from(txt, "latin1"), "application/grpc-web-text");
  assert.ok(rt && rt.schema.fields.length === 4);
  const stream = Buffer.concat([frame(m), frame(user(2, "y", ["t"])), frame(Buffer.from("{}"), 0x02)]);
  const rs = PB.decodeBody(stream, "application/connect+proto");
  assert.strictEqual(rs.messages, 2);
  assert.ok(rs.schema.fields.find((f) => f.no === 4).optional, "a field missing from one message is optional");
  const rc = PB.decodeBody(frame(Buffer.from([1, 2, 3]), 0x01), "application/grpc-web+proto");
  assert.strictEqual(rc.compressed, 1);
});

test("registry: deep nesting survives the sanitizer (flattened records)", () => {
  let inner = vInt(1, 9);
  for (let i = 0; i < 5; i++) inner = vLen(2, Buffer.concat([vInt(1, 300 + i), inner]));
  const r = reg.decodeBody({ buf: inner, meta: { mime: "application/x-protobuf", dir: "response" } });
  const rec = r.records.find((x) => x.kind === "protobuf.message");
  assert.ok(rec);
  let t = PB.unflatten(rec.schema), depth = 0;
  while (t && t.fields.find((f) => f.no === 2)) { t = t.fields.find((f) => f.no === 2).message; depth++; }
  assert.strictEqual(depth, 5);
});

function bundleWith(reqs) {
  return { scan: { target: "https://app.test/", config: {} }, passes: [{ label: "guest-primary", evidence: { role: { state: "guest", kind: "primary" }, requests: reqs } }] };
}
function grpcReq(id, path, reqMsg, resMsgs, mime) {
  const M = mime || "application/grpc-web+proto";
  const reqDecoded = reg.decodeBody({ buf: frame(reqMsg), meta: { mime: M, dir: "request" } });
  const resDecoded = reg.decodeBody({ buf: Buffer.concat(resMsgs.map((m) => frame(m)).concat([frame(Buffer.from("grpc-status:0"), 0x80)])), meta: { mime: M, dir: "response" } });
  return { requestId: id, method: "POST", url: "https://api.app.test" + path, status: 200, resourceType: "fetch", mimeType: M, reqHeaders: {}, respHeaders: {}, reqDecoded, decoded: resDecoded };
}

test("aggregation + .proto export: services, rpcs, streaming, nested messages", () => {
  const reqs = [
    grpcReq("1", "/acme.user.v1.UserService/GetUser", vInt(1, 42), [user(42, SECRET, ["t1", "t2"])]),
    grpcReq("2", "/acme.user.v1.UserService/GetUser", vInt(1, 43), [user(43, "other", [])]),
    grpcReq("3", "/acme.user.v1.UserService/WatchUsers", vStr(1, "filter-text"), [user(1, "a", []), user(2, "b", [])]),
    { requestId: "4", method: "GET", url: "https://app.test/api/v2/feed/12345", status: 200, resourceType: "fetch", mimeType: "application/x-protobuf", reqHeaders: {}, respHeaders: {}, decoded: reg.decodeBody({ buf: Buffer.concat([vStr(1, "x"), vInt(2, 7)]), meta: { mime: "application/x-protobuf", dir: "response" } }) },
  ];
  const facts = protocols.run({ bundle: bundleWith(reqs), facts: {} }).facts.protocols;
  const pb = facts.protobuf;
  assert.ok(pb);
  const get = pb.methods.find((m) => m.rpc === "GetUser");
  assert.strictEqual(get.calls, 2);
  assert.strictEqual(get.fullService, "acme.user.v1.UserService");
  assert.deepStrictEqual(get.framing, ["grpc-web"]);
  assert.ok(pb.methods.find((m) => m.rpc === "WatchUsers").serverStreaming);
  const http = pb.methods.find((m) => m.kind === "http");
  assert.strictEqual(http.template, "/api/v2/feed/{int}");
  assert.strictEqual(http.requestSeen, 0);
  const proto = pb.proto;
  assert.match(proto, /syntax = "proto3";/);
  assert.match(proto, /package acme\.user\.v1;/);
  assert.match(proto, /service UserService \{/);
  assert.match(proto, /rpc GetUser \(GetUserRequest\) returns \(GetUserResponse\);/);
  assert.match(proto, /rpc WatchUsers \(WatchUsersRequest\) returns \(stream WatchUsersResponse\);/);
  assert.match(proto, /message GetUserResponse \{[\s\S]*?message Field3 \{[\s\S]*?string field_1 = 1;[\s\S]*?Field3 field_3 = 3;[\s\S]*?repeated string field_4 = 4;[\s\S]*?fixed32 field_5 = 5;\s+\/\/ 32-bit/);
  assert.match(proto, /message GetApiV2FeedByRequest \{\n  \/\/ not observed\n\}/);
  for (const v of ["zq81v", "filter-text", "addr-line", "other", "12345"]) assert.ok(!proto.includes(v) && !JSON.stringify(facts).includes(v), "value " + v + " never published");
  // Graph: Operation partOf Endpoint, technology.
  const ops = facts.graph.nodes.filter((n) => n.type === "Operation").map((n) => n.key);
  assert.ok(ops.includes("grpc:acme.user.v1.UserService/GetUser"));
  assert.ok(facts.graph.nodes.some((n) => n.type === "Technology" && n.key === "gRPC-Web"));
  // Exports hub writes schema.partial.proto.
  const ex = buildExports({ scan: { target: "https://app.test/" }, passes: [], facts: { protocols: facts } });
  assert.strictEqual(ex.files["schema.partial.proto"], proto);
});

test("names: gRPC paths and HTTP operation names", () => {
  assert.deepStrictEqual(PS.grpcName("/helloworld.Greeter/SayHello"), { pkg: "helloworld", service: "Greeter", full: "helloworld.Greeter", rpc: "SayHello" });
  assert.strictEqual(PS.grpcName("/Greeter/SayHello"), null, "unqualified only under gRPC framing");
  assert.ok(PS.grpcName("/Greeter/SayHello", true));
  assert.strictEqual(PS.grpcName("/api/v1/users"), null);
  assert.strictEqual(PS.httpOpName("POST", "/api/v1/users/{id}/orders"), "PostApiV1UsersByOrders");
});
