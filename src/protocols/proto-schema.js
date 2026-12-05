"use strict";

// Protobuf method aggregation and the partial .proto export (v3 extension).
// Input: protobuf.message records of src/protocols/protobuf.js (value-free
// wire schemas). Output: per method (gRPC-web / Connect "/pkg.Service/Rpc",
// or the HTTP endpoint template) the merged request / response message trees,
// and a proto3 file. What the .proto states:
//   OBSERVED   field numbers, wire types, repetition, nesting, streaming
//              (several messages in one response), service / rpc names
//              (they are the request path of gRPC-web and Connect)
//   INFERRED   scalar types inside a wire type (an int64 may be int32,
//              uint64, sint64 or an enum; fixed32 may be float) and
//              string-vs-bytes-vs-message for length-delimited fields
//   UNKNOWN    field names (never on the wire): field_<number>
// Pure.

const { mergeMessages, unflatten, grpcName } = require("./protobuf");

const camel = (s) => String(s).replace(/\{[^}]*\}/g, "By").split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join("");
function httpOpName(method, template) {
  const n = camel(method.toLowerCase()) + camel(template);
  return (/^[A-Za-z]/.test(n) ? n : "Op" + n).slice(0, 60) || "Op";
}

function createAgg() { return { methods: new Map(), truncated: false }; }

// One request: its protobuf records (request and / or response side).
function addRequest(A, o) {
  const pbs = (o.records || []).filter((x) => x && x.kind === "protobuf.message");
  if (!pbs.length) return null;
  const framed = pbs.some((x) => /grpc|connect/.test(x.framing || ""));
  // The decoder saw the raw path; the stored URL may be redacted.
  const named = pbs.find((x) => x.service && x.rpc);
  const g = (named && grpcName("/" + named.service + "/" + named.rpc, true)) || grpcName(o.pathname, framed);
  const key = g ? "grpc:" + g.full + "/" + g.rpc : "http:" + o.method + " " + o.host + o.template;
  let m = A.methods.get(key);
  if (!m) {
    if (A.methods.size >= 300) { A.truncated = true; return null; }
    m = { key, kind: g ? "grpc" : "http", pkg: g ? g.pkg : null, service: g ? g.service : null, fullService: g ? g.full : null, rpc: g ? g.rpc : httpOpName(o.method, o.template), method: o.method, host: o.host, template: o.template, framing: new Set(), calls: 0, request: null, response: null, requestSeen: 0, responseSeen: 0, clientStreaming: false, serverStreaming: false, compressed: 0, statuses: new Set(), passes: new Set() };
    A.methods.set(key, m);
  }
  m.calls++;
  if (o.status) m.statuses.add(o.status);
  if (o.pass) m.passes.add(o.pass);
  for (const x of pbs) {
    if (x.framing) m.framing.add(x.framing);
    if (x.compressed) m.compressed += x.compressed;
    const tree = x.schema ? unflatten(x.schema) : null;
    if (x.dir === "request") { m.requestSeen++; if (x.messages > 1) m.clientStreaming = true; if (tree) m.request = mergeMessages(m.request, tree); }
    else { m.responseSeen++; if (x.messages > 1) m.serverStreaming = true; if (tree) m.response = mergeMessages(m.response, tree); }
  }
  return m;
}

function finish(A) {
  return Array.from(A.methods.values()).map((m) => ({
    key: m.key, kind: m.kind, pkg: m.pkg, service: m.service, fullService: m.fullService, rpc: m.rpc, method: m.method, host: m.host, template: m.template,
    framing: Array.from(m.framing).sort(), calls: m.calls, requestSeen: m.requestSeen, responseSeen: m.responseSeen,
    clientStreaming: m.clientStreaming, serverStreaming: m.serverStreaming, compressed: m.compressed,
    statuses: Array.from(m.statuses).sort(), passes: Array.from(m.passes).sort(),
    request: m.request, response: m.response,
    fields: countFields(m.request) + countFields(m.response),
  })).sort((a, b) => b.calls - a.calls || a.key.localeCompare(b.key));
}
function countFields(t) { return t ? t.fields.reduce((n, f) => n + 1 + (f.message ? countFields(f.message) : 0), 0) : 0; }

const NOTE = {
  bool: "only 0 / 1 seen: bool, or a small int / enum",
  int64: "varint: int32, int64, uint32, uint64, sint (zigzag) or enum",
  fixed32: "32-bit: fixed32, sfixed32 or float",
  fixed64: "64-bit: fixed64, sfixed64 or double",
  bytes: "length-delimited: bytes, or a message / string not seen in clean form",
  mixed: "wire types differ across messages",
  packed: "packed varints",
};

function messageLines(name, tree, indent, out, budget) {
  const pad = "  ".repeat(indent);
  out.push(pad + "message " + name + " {");
  if (!tree || !tree.fields.length) out.push(pad + "  // " + (tree ? "empty in every observed message" : "not observed"));
  for (const f of (tree && tree.fields) || []) {
    if (budget.lines-- <= 0) { out.push(pad + "  // ... truncated"); break; }
    const fname = "field_" + f.no;
    if (f.message) {
      const sub = "Field" + f.no;
      messageLines(sub, f.message, indent + 1, out, budget);
      out.push(pad + "  " + (f.repeated ? "repeated " : "") + sub + " " + fname + " = " + f.no + ";");
      continue;
    }
    const type = f.type === "packed" ? "int64" : f.type === "mixed" ? "bytes" : f.type;
    const rep = f.repeated || f.type === "packed";
    out.push(pad + "  " + (rep ? "repeated " : "") + type + " " + fname + " = " + f.no + ";" + (NOTE[f.type] && f.type !== "int64" ? "  // " + NOTE[f.type] : ""));
  }
  out.push(pad + "}");
}

// methods: finish() output. -> proto3 text (null when nothing to write).
function renderProto(methods, opts) {
  const o = opts || {};
  if (!(methods || []).length) return null;
  const out = [];
  out.push("// schema.partial.proto - reconstructed from observed protobuf wire traffic");
  out.push("// (" + (o.tool || "Magic Backend Decoder") + (o.target ? ", " + o.target : "") + ").");
  out.push("// OBSERVED: field numbers, wire types, repetition, nesting, streaming, and the");
  out.push("//   service / rpc names gRPC-web and Connect carry in the request path.");
  out.push("// INFERRED: the scalar type within a wire type (see the per-field notes; a plain");
  out.push("//   varint is int32 / int64 / uint / sint / enum) and string vs bytes vs message.");
  out.push("// UNKNOWN: field names - they never travel on the wire (field_<number>).");
  out.push("// proto3 does not serialize default values: a field missing from every observed");
  out.push("// message may still exist. No observed value is in this file.");
  out.push("syntax = \"proto3\";");
  const pkgs = Array.from(new Set(methods.map((m) => m.pkg).filter(Boolean)));
  out.push("");
  out.push("package " + (pkgs.length === 1 ? pkgs[0] : "observed") + ";" + (pkgs.length > 1 ? "  // packages seen: " + pkgs.join(", ") : ""));
  const budget = { lines: 6000 };
  const used = new Set();
  const uniq = (n) => { let x = n, i = 2; while (used.has(x)) x = n + i++; used.add(x); return x; };
  const named = methods.map((m) => {
    return Object.assign({}, m, { reqName: uniq(m.rpc + "Request"), resName: uniq(m.rpc + "Response") });
  });
  // Services (gRPC-web / Connect).
  const services = new Map();
  for (const m of named.filter((x) => x.kind === "grpc")) {
    const k = m.fullService;
    if (!services.has(k)) services.set(k, { name: m.service, full: k, rpcs: [] });
    services.get(k).rpcs.push(m);
  }
  const svcNames = new Set();
  for (const s of services.values()) {
    let n = s.name, i = 2; while (svcNames.has(n)) n = s.name + i++; svcNames.add(n);
    out.push("");
    out.push("// observed as /" + s.full + "/<rpc>");
    out.push("service " + n + " {");
    for (const m of s.rpcs) out.push("  rpc " + m.rpc + " (" + (m.clientStreaming ? "stream " : "") + m.reqName + ") returns (" + (m.serverStreaming ? "stream " : "") + m.resName + ");  // " + m.framing.join("/") + ", " + m.calls + " call(s)" + (m.compressed ? ", " + m.compressed + " compressed message(s) not decoded" : ""));
    out.push("}");
  }
  for (const m of named) {
    out.push("");
    out.push("// " + (m.kind === "grpc" ? "/" + m.fullService + "/" + m.rpc : m.method + " " + m.host + m.template) + "  (" + m.framing.join("/") + ", " + m.calls + " call(s))");
    messageLines(m.reqName, m.requestSeen ? m.request : null, 0, out, budget);
    messageLines(m.resName, m.responseSeen ? m.response : null, 0, out, budget);
  }
  const text = out.join("\n") + "\n";
  return text.length > 256 * 1024 ? text.slice(0, 256 * 1024) + "\n// ... truncated at 256 KB\n" : text;
}

module.exports = { createAgg, addRequest, finish, renderProto, grpcName, httpOpName };
