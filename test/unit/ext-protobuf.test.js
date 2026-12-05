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

// ---- schema recovery from client code + join to the wire ------------------
const D = require("../../src/protocols/proto-desc");
const { roomsFileDescriptor, roomsPbJs } = require("../lib/proto-build");

test("client schema: protobuf-es v2 fileDesc, protobuf-es v1, protobuf.js", () => {
  const v2 = D.extractProtoDescriptors(roomsPbJs());
  assert.strictEqual(v2.files.length, 1);
  const f = v2.files[0];
  assert.deepStrictEqual([f.file, f.pkg, f.syntax], ["acme/chat/v1/rooms.proto", "acme.chat.v1", "proto3"]);
  const room = f.messages.find((m) => m.name === "acme.chat.v1.Room");
  assert.deepStrictEqual(room.fields.map((x) => x.name + "=" + x.no + ":" + x.type + (x.oneof ? "@" + x.oneof : "")), ["id=1:string", "name=2:string", "member=3:bool", "owner=4:message", "status=5:enum", "labels=6:message", "public_link=7:string@visibility", "invite_only=8:bool@visibility"]);
  assert.ok(f.messages.find((m) => m.name === "acme.chat.v1.Room.LabelsEntry").mapEntry);
  assert.deepStrictEqual(f.enums[0].values.map((x) => x.name), ["ROOM_STATUS_UNSPECIFIED", "ROOM_STATUS_OPEN"]);
  assert.deepStrictEqual(f.services[0].methods.map((x) => x.name + "(" + x.input + ")"), ["ListRooms(acme.chat.v1.ListRoomsRequest)", "DeleteRoom(acme.chat.v1.DeleteRoomRequest)"]);
  const v1 = D.extractProtoDescriptors('const R=n.proto3.makeMessageType("acme.chat.v1.Room",()=>[{no:1,name:"id",kind:"scalar",T:9},{no:2,name:"tags",kind:"scalar",T:9,repeated:!0},{no:4,name:"owner",kind:"message",T:O}]);const S={typeName:"acme.chat.v1.RoomService",methods:{listRooms:{name:"ListRooms",I:a,O:b,kind:c.MethodKind.Unary},watch:{name:"Watch",I:a,O:b,kind:c.MethodKind.ServerStreaming}}};');
  assert.deepStrictEqual(v1.messages[0].fields.map((x) => x.name + ":" + x.type + ":" + x.label), ["id:string:optional", "tags:string:repeated", "owner:message:optional"]);
  assert.deepStrictEqual(v1.services[0].methods.map((x) => x.name + ":" + x.serverStreaming), ["ListRooms:false", "Watch:true"]);
  const pj = D.extractProtoDescriptors('var d={nested:{acme:{nested:{Room:{fields:{id:{type:"string",id:1},tags:{rule:"repeated",type:"string",id:2},owner:{type:"Owner",id:4},labels:{keyType:"string",type:"string",id:6}}}}}}};');
  assert.deepStrictEqual(pj.messages[0].fields.map((x) => x.name + ":" + x.type + ":" + (x.typeName || "")), ["id:string:", "tags:string:", "owner:message:Owner", "labels:map:"]);
  assert.strictEqual(D.decodeFileDescriptor(Buffer.from("not a descriptor")), null);
  assert.strictEqual(D.extractProtoDescriptors('x="C' + "A".repeat(60) + '"; fileDesc').files.length, 0, "random base64 is not a descriptor");
});

test("join: declared names on observed fields, not seen, wire only, contradicted; .proto uses the names", () => {
  const roomWire = (extra) => Buffer.concat([vStr(1, "r-1"), vStr(2, "Lobby"), vInt(3, 1), vLen(4, Buffer.concat([vStr(1, "Pat"), vInt(2, 9)])), vInt(9, 77)].concat(extra || []));
  const reqs = [grpcReq("1", "/acme.chat.v1.RoomService/ListRooms", Buffer.concat([vStr(1, "x@y"), vInt(2, 20)]), [Buffer.concat([vLen(1, roomWire()), vLen(1, roomWire()), vStr(2, "next-token")])])];
  const staticFacts = { protobuf: D.extractProtoDescriptors(roomsPbJs()) };
  const pr = protocols.run({ bundle: bundleWith(reqs), facts: { static: staticFacts } }).facts.protocols;
  const pb = pr.protobuf;
  const m = pb.methods.find((x) => x.rpc === "ListRooms");
  assert.deepStrictEqual([m.descriptor.how, m.descriptor.label, m.descriptor.request, m.descriptor.response], ["declared", "CONFIRMED", "acme.chat.v1.ListRoomsRequest", "acme.chat.v1.ListRoomsResponse"]);
  const res = m.responseJoin;
  assert.deepStrictEqual(res.fields.map((f) => f.name + ":" + f.status), ["rooms:seen", "next_page_token:seen", "total:not seen"]);
  const room = res.fields[0].nested;
  assert.strictEqual(room.message, "acme.chat.v1.Room");
  const st = Object.fromEntries(room.fields.map((f) => [f.name || "field_" + f.no, f.status]));
  assert.deepStrictEqual(st, { id: "seen", name: "seen", member: "seen", owner: "seen", status: "not seen", labels: "not seen", public_link: "not seen", invite_only: "not seen", field_9: "wire only" });
  assert.deepStrictEqual(room.fields.find((f) => f.name === "owner").nested.fields.map((f) => f.name + ":" + f.status), ["display_name:seen", "user_id:seen"]);
  assert.deepStrictEqual([pb.descriptors.methodsJoined, pb.descriptors.wireOnly, pb.descriptors.contradicted], [1, 1, 0]);
  const proto = pb.proto;
  assert.match(proto, /service RoomService \{\n  rpc ListRooms \(ListRoomsRequest\) returns \(ListRoomsResponse\);  \/\/ grpc-web, 1 call\(s\)\n  rpc DeleteRoom \(DeleteRoomRequest\) returns \(DeleteRoomResponse\);  \/\/ declared in client code, not called\n\}/);
  assert.match(proto, /message Room \{[\s\S]*?message Owner \{\n    string display_name = 1;\n    int64 user_id = 2;\n  \}[\s\S]*?string id = 1;\n  string name = 2;\n  bool member = 3;\n  Room\.Owner owner = 4;\n  RoomStatus status = 5;  \/\/ not seen on the wire\n  map<string, string> labels = 6;  \/\/ not seen on the wire\n  oneof visibility \{\n    string public_link = 7;  \/\/ not seen on the wire\n    bool invite_only = 8;  \/\/ not seen on the wire\n  \}\n  int64 field_9 = 9;  \/\/ on the wire, not in the client's descriptor/);
  assert.match(proto, /enum RoomStatus \{\n  ROOM_STATUS_UNSPECIFIED = 0;\n  ROOM_STATUS_OPEN = 1;\n\}/);
  assert.match(proto, /message DeleteRoomRequest \{  \/\/ declared in client code; not observed on the wire/);
  assert.ok(!/LabelsEntry/.test(proto), "map entries print as map<,>");
  assert.ok(!/message ListRoomsRequest \{\n  int64 field_1/.test(proto), "no synthetic message where the client declares one");
  for (const v of ["x@y", "Lobby", "Pat", "next-token", "r-1"]) assert.ok(!proto.includes(v) && !JSON.stringify(pr).includes(v), v);
  // Field claims: seen + declared fields are direct.
  assert.ok(pr.graph.nodes.some((n) => n.type === "Field" && n.key === "proto:acme.chat.v1.Room.member"));
  assert.ok(pr.graph.nodes.some((n) => n.type === "Operation" && n.key === "grpc:acme.chat.v1.RoomService/DeleteRoom"));
  // Contradiction: member declared bool, sent as a string.
  const bad = [grpcReq("2", "/acme.chat.v1.RoomService/ListRooms", vInt(2, 5), [vLen(1, Buffer.concat([vStr(1, "r"), vStr(3, "yes-text")]))])];
  const pb2 = protocols.run({ bundle: bundleWith(bad), facts: { static: staticFacts } }).facts.protocols.protobuf;
  assert.strictEqual(pb2.descriptors.contradicted, 1);
  assert.match(pb2.proto, /bool member = 3;  \/\/ CONTRADICTED on the wire: seen as string/);
});

test("join by naming convention when no service is declared (INFERRED)", () => {
  const staticFacts = { protobuf: { files: [], services: [], messages: [{ name: "shop.v1.GetCartRequest", fields: [{ name: "cart_id", no: 1, type: "string", label: "optional" }], source: "protobuf-es v1" }, { name: "shop.v1.GetCartResponse", fields: [{ name: "items", no: 1, type: "message", label: "repeated" }], source: "protobuf-es v1" }] } };
  const reqs = [grpcReq("1", "/shop.v1.CartService/GetCart", vStr(1, "c-1"), [vLen(1, vStr(1, "sku"))])];
  const pb = protocols.run({ bundle: bundleWith(reqs), facts: { static: staticFacts } }).facts.protocols.protobuf;
  const m = pb.methods[0];
  assert.deepStrictEqual([m.descriptor.how, m.descriptor.label], ["naming convention", "INFERRED"]);
  assert.match(pb.proto, /rpc GetCart \(GetCartRequest\) returns \(GetCartResponse\);  \/\/ grpc-web, 1 call\(s\), joined to the client schema by naming convention \(INFERRED\)/);
  assert.match(pb.proto, /repeated bytes items = 1;  \/\/ its message type was not resolved from the code/);
});

test("schema recovery is bounded on hostile or huge scripts", () => {
  let big = "";
  for (let i = 0; i < 30000; i++) big += "var a" + i + "=\"Cg" + "x".repeat(40) + i + "\";";
  big += roomsPbJs();
  let t0 = Date.now();
  assert.strictEqual(D.extractProtoDescriptors(big).files.length, 1, "decoy base64 strings do not hide the real descriptor");
  assert.ok(Date.now() - t0 < 1000);
  t0 = Date.now();
  D.extractProtoDescriptors("var q={id:1};" + "A:{fields:{".repeat(20000));
  D.extractProtoDescriptors("newFieldList " + "x.typeName=\"a.B\",y=newFieldList([".repeat(10000));
  assert.ok(Date.now() - t0 < 1000, "unbalanced openers stay linear");
});
