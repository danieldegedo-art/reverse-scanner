"use strict";

// Hand-encoded FileDescriptorProto for the protobuf schema-recovery tests:
// acme/chat/v1/rooms.proto (package acme.chat.v1) with RoomService
// (ListRooms, DeleteRoom), nested message, enum, map field and a oneof -
// what protobuf-es v2 embeds as fileDesc("<base64>").

const varint = (n) => { const o = []; do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; o.push(b); } while (n); return Buffer.from(o); };
const tag = (no, wt) => varint(no * 8 + wt);
const len = (no, buf) => Buffer.concat([tag(no, 2), varint(buf.length), buf]);
const s = (no, str) => len(no, Buffer.from(str, "utf-8"));
const v = (no, n) => Buffer.concat([tag(no, 0), varint(n)]);

const T = { double: 1, float: 2, int64: 3, uint64: 4, int32: 5, fixed64: 6, fixed32: 7, bool: 8, string: 9, message: 11, bytes: 12, uint32: 13, enum: 14 };
// field(name, number, type, { repeated, typeName, oneof })
const field = (name, no, type, o) => { const x = o || {}; return Buffer.concat([s(1, name), v(3, no), v(4, x.repeated ? 3 : 1), v(5, T[type]), x.typeName ? s(6, x.typeName) : Buffer.alloc(0), x.oneof != null ? v(9, x.oneof) : Buffer.alloc(0)]); };
const message = (name, fields, o) => { const x = o || {}; return Buffer.concat([s(1, name)].concat(fields.map((f) => len(2, f)), (x.nested || []).map((n) => len(3, n)), x.mapEntry ? [len(7, v(7, 1))] : [], (x.oneofs || []).map((n) => len(8, s(1, n))))); };
const enumType = (name, values) => Buffer.concat([s(1, name)].concat(values.map(([n, no]) => len(2, Buffer.concat([s(1, n), v(2, no)])))));
const method = (name, input, output, ss) => Buffer.concat([s(1, name), s(2, input), s(3, output), ss ? v(6, 1) : Buffer.alloc(0)]);

function roomsFileDescriptor() {
  const room = message("Room", [
    field("id", 1, "string"), field("name", 2, "string"), field("member", 3, "bool"),
    field("owner", 4, "message", { typeName: ".acme.chat.v1.Room.Owner" }),
    field("status", 5, "enum", { typeName: ".acme.chat.v1.RoomStatus" }),
    field("labels", 6, "message", { repeated: true, typeName: ".acme.chat.v1.Room.LabelsEntry" }),
    field("public_link", 7, "string", { oneof: 0 }), field("invite_only", 8, "bool", { oneof: 0 }),
  ], { nested: [message("Owner", [field("display_name", 1, "string"), field("user_id", 2, "int64")]), message("LabelsEntry", [field("key", 1, "string"), field("value", 2, "string")], { mapEntry: true })], oneofs: ["visibility"] });
  return Buffer.concat([
    s(1, "acme/chat/v1/rooms.proto"), s(2, "acme.chat.v1"),
    len(4, message("ListRoomsRequest", [field("owner_email", 1, "string"), field("page_size", 2, "int32")])),
    len(4, message("ListRoomsResponse", [field("rooms", 1, "message", { repeated: true, typeName: ".acme.chat.v1.Room" }), field("next_page_token", 2, "string"), field("total", 3, "int32")])),
    len(4, room),
    len(4, message("DeleteRoomRequest", [field("id", 1, "string")])),
    len(4, message("DeleteRoomResponse", [])),
    len(5, enumType("RoomStatus", [["ROOM_STATUS_UNSPECIFIED", 0], ["ROOM_STATUS_OPEN", 1]])),
    len(6, Buffer.concat([s(1, "RoomService"), len(2, method("ListRooms", ".acme.chat.v1.ListRoomsRequest", ".acme.chat.v1.ListRoomsResponse")), len(2, method("DeleteRoom", ".acme.chat.v1.DeleteRoomRequest", ".acme.chat.v1.DeleteRoomResponse"))])),
    s(12, "proto3"),
  ]);
}

// A minified-looking protobuf-es v2 generated module.
function roomsPbJs() {
  return "(function(){var Kt=function(b,d){return{b:b,d:d}};window.__rooms_pb=Kt(\"" + roomsFileDescriptor().toString("base64") + "\",[]);})();\n//# fileDesc acme/chat/v1/rooms.proto\n";
}

module.exports = { roomsFileDescriptor, roomsPbJs };
