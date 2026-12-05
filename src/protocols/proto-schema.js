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
// When the site's own JavaScript ships the schema (protobuf-es fileDesc,
// connect-es / protobuf-es v1, protobuf.js; src/protocols/proto-desc.js), the
// observed methods are JOINED to it: declared names and types per field
// number, each marked seen / not seen on the wire, wire-only fields, and
// wire-type contradictions. The rpc is matched by the service's declared
// method (CONFIRMED) or by the <Rpc>Request / <Rpc>Response naming
// convention (INFERRED).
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

// ---- descriptors recovered from client code ------------------------------
const pkgOfName = (n) => String(n).split(".").filter((x, i, a) => a.slice(0, i + 1).every((y) => /^[a-z_]/.test(y))).join(".") || null;
const parentOf = (n) => String(n).split(".").slice(0, -1).join(".");

function indexDescriptors(D) {
  const msgs = new Map(), svcs = new Map(), enums = new Map(), pkgOf = new Map(), syntaxOf = new Map();
  for (const f of (D && D.files) || []) {
    if (f.syntax) syntaxOf.set(f.pkg || "", f.syntax);
    for (const m of f.messages || []) if (!msgs.has(m.name)) { msgs.set(m.name, m); pkgOf.set(m.name, f.pkg || null); }
    for (const e of f.enums || []) if (!enums.has(e.name)) { enums.set(e.name, e); pkgOf.set(e.name, f.pkg || null); }
    for (const v of f.services || []) if (!svcs.has(v.name)) { svcs.set(v.name, v); pkgOf.set(v.name, f.pkg || null); }
  }
  for (const m of (D && D.messages) || []) if (!msgs.has(m.name)) { msgs.set(m.name, m); pkgOf.set(m.name, pkgOfName(m.name)); }
  for (const v of (D && D.services) || []) if (!svcs.has(v.name)) { svcs.set(v.name, v); pkgOf.set(v.name, pkgOfName(v.name)); }
  return { msgs, svcs, enums, pkgOf, syntaxOf, size: msgs.size + svcs.size };
}

function resolve(idx, name, pkg) {
  if (!name) return null;
  const n = String(name).replace(/^\./, "");
  if (idx.msgs.has(n)) return n;
  if (pkg && idx.msgs.has(pkg + "." + n)) return pkg + "." + n;
  const short = Array.from(idx.msgs.keys()).filter((k) => k === n || k.endsWith("." + n));
  return short.length === 1 ? short[0] : null;
}

const WIRE = { int32: "v", int64: "v", uint32: "v", uint64: "v", sint32: "v", sint64: "v", bool: "v", enum: "v", fixed64: "64", sfixed64: "64", double: "64", fixed32: "32", sfixed32: "32", float: "32", string: "len", bytes: "len", message: "len", map: "len", group: "len" };
const OBS_WIRE = { bool: "v", int64: "v", fixed64: "64", fixed32: "32", string: "len", bytes: "len", message: "len", packed: "len" };
function compatible(df, o) {
  const ow = o.message ? "len" : OBS_WIRE[o.type];
  if (!ow) return null;
  const dw = WIRE[df.type];
  if (!dw) return null;
  if (dw === ow) return true;
  // A repeated numeric field is packed on the wire (length-delimited).
  return df.label === "repeated" && dw !== "len" && ow === "len";
}

function joinTree(idx, tree, msgName, depth) {
  const d = msgName ? idx.msgs.get(msgName) : null;
  if (!d || depth > 8) return null;
  const obs = new Map(((tree && tree.fields) || []).map((f) => [f.no, f]));
  const fields = d.fields.map((df) => {
    const o = obs.get(df.no);
    const e = { no: df.no, name: df.name, declared: df.typeName || df.type, status: o ? "seen" : "not seen" };
    if (o) {
      e.wire = o.message ? "message" : o.type;
      const c = compatible(df, o);
      if (c === false) e.contradicted = true;
      const sub = df.type === "message" && o.message ? joinTree(idx, o.message, resolve(idx, df.typeName, pkgOfName(msgName)), depth + 1) : null;
      if (sub) e.nested = sub;
    }
    return e;
  });
  for (const [no, o] of obs) if (!d.fields.some((x) => x.no === no)) fields.push({ no, name: null, declared: null, wire: o.message ? "message" : o.type, status: "wire only" });
  return { message: msgName, fields: fields.sort((a, b) => a.no - b.no) };
}

// Annotates grpc methods with .descriptor / .requestJoin / .responseJoin.
function joinDescriptors(methods, D) {
  const idx = indexDescriptors(D);
  if (!idx.size) return { idx, summary: null };
  const sum = { files: ((D && D.files) || []).map((f) => f.file).slice(0, 50), messages: idx.msgs.size, enums: idx.enums.size, services: idx.svcs.size, methodsDeclared: Array.from(idx.svcs.values()).reduce((n, v) => n + v.methods.length, 0), methodsJoined: 0, fieldsSeen: 0, fieldsNotSeen: 0, wireOnly: 0, contradicted: 0, sources: Array.from(new Set([].concat(Array.from(idx.msgs.values()), Array.from(idx.svcs.values())).map((x) => x.source).filter(Boolean))) };
  const tally = (j) => { if (!j) return; for (const f of j.fields) { if (f.status === "seen") sum.fieldsSeen++; else if (f.status === "not seen") sum.fieldsNotSeen++; else sum.wireOnly++; if (f.contradicted) sum.contradicted++; if (f.nested) tally(f.nested); } };
  for (const m of methods) {
    if (m.kind !== "grpc") continue;
    const svc = idx.svcs.get(m.fullService);
    const md = svc ? svc.methods.find((x) => x.name === m.rpc) : null;
    let inN = md && md.input ? resolve(idx, md.input, m.pkg) : null, outN = md && md.output ? resolve(idx, md.output, m.pkg) : null;
    let how = md ? "declared" : null;
    if (!inN && !outN) { inN = resolve(idx, m.rpc + "Request", m.pkg); outN = resolve(idx, m.rpc + "Response", m.pkg); if (!md && (inN || outN)) how = "naming convention"; }
    if (!how) continue;
    m.descriptor = { service: svc ? svc.name : null, how, label: how === "declared" ? "CONFIRMED" : "INFERRED", source: (svc && svc.source) || ((idx.msgs.get(inN || outN) || {}).source) || null, request: inN, response: outN };
    m.requestJoin = m.requestSeen ? joinTree(idx, m.request, inN, 0) : null;
    m.responseJoin = m.responseSeen ? joinTree(idx, m.response, outN, 0) : null;
    sum.methodsJoined++; tally(m.requestJoin); tally(m.responseJoin);
  }
  return { idx, summary: sum };
}

// ---- rendering ------------------------------------------------------------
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

// Observation status per declared message: msg -> Map(no -> join field).
function observedByMessage(methods) {
  const by = new Map();
  const walkJ = (j) => {
    if (!j || !j.message) return;
    const m = by.get(j.message) || new Map();
    for (const f of j.fields) { const prev = m.get(f.no); if (!prev || (prev.status !== "seen" && f.status === "seen")) m.set(f.no, f); if (f.nested) walkJ(f.nested); }
    by.set(j.message, m);
  };
  for (const m of methods) { walkJ(m.requestJoin); walkJ(m.responseJoin); }
  return by;
}

function typeRef(typeName, pkg) {
  const t = String(typeName || "").replace(/^\./, "");
  return pkg && t.startsWith(pkg + ".") ? t.slice(pkg.length + 1) : "." + t;
}
function declType(idx, f, pkg) {
  if (f.type === "map") return f.mapTypes ? "map<" + f.mapTypes[0] + ", " + (/^[a-z]/.test(f.mapTypes[1]) ? f.mapTypes[1] : typeRef(f.mapTypes[1], pkg)) + ">" : "map<string, bytes>";
  if (f.type === "message" || f.type === "enum" || f.type === "group") {
    if (!f.typeName) return "bytes";
    const target = resolve(idx, f.typeName, pkg) ? idx.msgs.get(resolve(idx, f.typeName, pkg)) : null;
    if (target && target.mapEntry) {
      const k = target.fields.find((x) => x.no === 1), v = target.fields.find((x) => x.no === 2);
      if (k && v) return "map<" + k.type + ", " + (v.typeName ? typeRef(v.typeName, pkg) : v.type) + ">";
    }
    return typeRef(f.typeName, pkg);
  }
  return f.type;
}

function descMessageLines(idx, full, pkg, syntax, indent, out, budget, obsBy, printed) {
  const d = idx.msgs.get(full);
  if (!d || printed.has(full)) return;
  printed.add(full);
  const pad = "  ".repeat(indent);
  const obs = obsBy.get(full) || null;
  out.push(pad + "message " + full.split(".").pop() + " {" + (obs ? "" : "  // declared in client code; not observed on the wire"));
  for (const [n, nm] of idx.msgs) if (parentOf(n) === full && !nm.mapEntry) descMessageLines(idx, n, pkg, syntax, indent + 1, out, budget, obsBy, printed);
  for (const [n, e] of idx.enums) if (parentOf(n) === full) enumLines(e, indent + 1, out);
  const line = (f, ind) => {
    const e = obs ? obs.get(f.no) : null;
    const label = f.label === "repeated" && f.type !== "map" && !(f.typeName && (idx.msgs.get(resolve(idx, f.typeName, pkg)) || {}).mapEntry) ? "repeated " : syntax === "proto2" && !f.oneof ? (f.label || "optional") + " " : f.optional ? "optional " : "";
    const unresolved = (f.type === "message" || f.type === "enum") && !f.typeName;
    const note = unresolved ? "its " + f.type + " type was not resolved from the code" : !obs ? "" : !e || e.status === "not seen" ? "not seen on the wire" : e.contradicted ? "CONTRADICTED on the wire: seen as " + e.wire : "";
    out.push(pad + ind + (f.oneof ? "" : label) + declType(idx, f, pkg) + " " + f.name + " = " + f.no + ";" + (note ? "  // " + note : ""));
  };
  const doneOneof = new Set();
  for (const f of d.fields) {
    if (budget.lines-- <= 0) { out.push(pad + "  // ... truncated"); break; }
    if (f.oneof) {
      if (doneOneof.has(f.oneof)) continue;
      doneOneof.add(f.oneof);
      out.push(pad + "  oneof " + f.oneof + " {");
      for (const g of d.fields.filter((x) => x.oneof === f.oneof)) line(g, "    ");
      out.push(pad + "  }");
    } else line(f, "  ");
  }
  if (obs) for (const [no, e] of obs) if (e.status === "wire only") { const t = e.wire === "message" ? "bytes" : e.wire === "packed" ? "repeated int64" : e.wire === "mixed" ? "bytes" : e.wire; out.push(pad + "  " + t + " field_" + no + " = " + no + ";  // on the wire, not in the client's descriptor (a newer server?)"); }
  out.push(pad + "}");
}
function enumLines(e, indent, out) {
  const pad = "  ".repeat(indent);
  out.push(pad + "enum " + e.name.split(".").pop() + " {");
  for (const v of e.values.slice(0, 300)) out.push(pad + "  " + v.name + " = " + v.no + ";");
  out.push(pad + "}");
}

// methods: finish() output (joined when descriptors were recovered).
// -> proto text (null when nothing to write).
function renderProto(methods, opts) {
  const o = opts || {};
  const idx = o.descriptors || indexDescriptors(null);
  if (!(methods || []).length && !idx.size) return null;
  const out = [];
  out.push("// schema.partial.proto - reconstructed from observed protobuf wire traffic" + (idx.size ? " and the protobuf schema the site's own JavaScript ships" : ""));
  out.push("// (" + (o.tool || "Magic Backend Decoder") + (o.target ? ", " + o.target : "") + ").");
  out.push("// OBSERVED: field numbers, wire types, repetition, nesting, streaming, and the");
  out.push("//   service / rpc names gRPC-web and Connect carry in the request path.");
  out.push("// INFERRED: the scalar type within a wire type (see the per-field notes; a plain");
  out.push("//   varint is int32 / int64 / uint / sint / enum) and string vs bytes vs message.");
  out.push("// UNKNOWN: field names - they never travel on the wire (field_<number>) - unless");
  out.push("//   the client code declares them: declared names and types are printed as");
  out.push("//   declared, marked when not seen on the wire or contradicted by it.");
  out.push("// proto3 does not serialize default values: a field missing from every observed");
  out.push("// message may still exist. No observed value is in this file.");
  const budget = { lines: 8000 };
  const obsBy = observedByMessage(methods || []);
  const used = new Set(Array.from(idx.msgs.keys()).map((n) => n.split(".").pop()));
  const uniq = (n) => { let x = n, i = 2; while (used.has(x)) x = n + i++; used.add(x); return x; };
  const named = (methods || []).map((m) => Object.assign({}, m, { reqName: m.descriptor && m.descriptor.request ? null : uniq(m.rpc + "Request"), resName: m.descriptor && m.descriptor.response ? null : uniq(m.rpc + "Response") }));
  // Package sections: observed packages, then declared ones.
  const pkgs = [];
  const addPkg = (p) => { if (!pkgs.includes(p)) pkgs.push(p); };
  for (const m of named) addPkg(m.kind === "grpc" && m.pkg ? m.pkg : "");
  for (const p of idx.pkgOf.values()) addPkg(p || "");
  const multi = pkgs.length > 1;
  if (multi) out.push("// Several packages: each \"file:\" section below is one .proto file.");
  const printed = new Set();
  for (const P of pkgs) {
    const syntax = idx.syntaxOf.get(P) === "proto2" ? "proto2" : "proto3";
    if (multi) { out.push(""); out.push("// ===== file: " + (P ? P.replace(/\./g, "/") : "observed") + ".proto ====="); }
    out.push("syntax = \"" + syntax + "\";");
    out.push("");
    out.push("package " + (P || "observed") + ";");
    // Services: declared (with every declared rpc) and observed-only.
    const declared = Array.from(idx.svcs.values()).filter((v) => (idx.pkgOf.get(v.name) || "") === P);
    const obsSvc = new Map();
    for (const m of named.filter((x) => x.kind === "grpc" && (x.pkg || "") === P)) { if (!obsSvc.has(m.fullService)) obsSvc.set(m.fullService, []); obsSvc.get(m.fullService).push(m); }
    const svcNames = new Set();
    const svcName = (full) => { const b = full.split(".").pop(); let n = b, i = 2; while (svcNames.has(n)) n = b + i++; svcNames.add(n); return n; };
    const rpcLine = (m, dm) => {
      const inT = m && m.descriptor && m.descriptor.request ? typeRef(m.descriptor.request, P) : m ? m.reqName : dm && dm.input ? typeRef(dm.input, P) : (resolve(idx, dm.name + "Request", P) ? typeRef(resolve(idx, dm.name + "Request", P), P) : "bytes");
      const outT = m && m.descriptor && m.descriptor.response ? typeRef(m.descriptor.response, P) : m ? m.resName : dm && dm.output ? typeRef(dm.output, P) : (resolve(idx, dm.name + "Response", P) ? typeRef(resolve(idx, dm.name + "Response", P), P) : "bytes");
      const cs = (m && m.clientStreaming) || (dm && dm.clientStreaming), ss = (m && m.serverStreaming) || (dm && dm.serverStreaming);
      const note = m ? m.framing.join("/") + ", " + m.calls + " call(s)" + (m.compressed ? ", " + m.compressed + " compressed message(s) not decoded" : "") + (m.descriptor && m.descriptor.how === "naming convention" ? ", joined to the client schema by naming convention (INFERRED)" : "") : "declared in client code, not called";
      return "  rpc " + (m ? m.rpc : dm.name) + " (" + (cs ? "stream " : "") + inT + ") returns (" + (ss ? "stream " : "") + outT + ");  // " + note;
    };
    for (const v of declared) {
      out.push("");
      out.push("// declared in client code (" + (v.source || "descriptor") + ")" + (obsSvc.has(v.name) ? "; observed as /" + v.name + "/<rpc>" : ""));
      out.push("service " + svcName(v.name) + " {");
      const calls = obsSvc.get(v.name) || [];
      for (const dm of v.methods) out.push(rpcLine(calls.find((m) => m.rpc === dm.name) || null, dm));
      for (const m of calls.filter((x) => !v.methods.some((d) => d.name === x.rpc))) out.push(rpcLine(m, null).replace(/  \/\/ /, "  // not in the client's declaration; "));
      out.push("}");
      obsSvc.delete(v.name);
    }
    for (const [full, calls] of obsSvc) {
      out.push("");
      out.push("// observed as /" + full + "/<rpc>");
      out.push("service " + svcName(full) + " {");
      for (const m of calls) out.push(rpcLine(m, null));
      out.push("}");
    }
    // Observed messages without a declaration.
    for (const m of named.filter((x) => (x.kind === "grpc" && x.pkg ? x.pkg : "") === P)) {
      if (!m.reqName && !m.resName) continue;
      out.push("");
      out.push("// " + (m.kind === "grpc" ? "/" + m.fullService + "/" + m.rpc : m.method + " " + m.host + m.template) + "  (" + m.framing.join("/") + ", " + m.calls + " call(s))");
      if (m.reqName) messageLines(m.reqName, m.requestSeen ? m.request : null, 0, out, budget);
      if (m.resName) messageLines(m.resName, m.responseSeen ? m.response : null, 0, out, budget);
    }
    // Declared messages and enums of this package (top level; nested inside).
    const top = Array.from(idx.msgs.keys()).filter((n) => (idx.pkgOf.get(n) || "") === P && !idx.msgs.has(parentOf(n)) && !idx.msgs.get(n).mapEntry);
    if (top.length) { out.push(""); out.push("// ---- messages declared in client code" + (obsBy.size ? " (field notes: what the wire showed)" : "")); }
    // Observed ones first.
    for (const n of top.sort((a, b) => (obsBy.has(b) ? 1 : 0) - (obsBy.has(a) ? 1 : 0) || a.localeCompare(b))) {
      if (budget.lines <= 0) { out.push("// ... truncated (line budget)"); break; }
      out.push("");
      descMessageLines(idx, n, P, syntax, 0, out, budget, obsBy, printed);
    }
    for (const e of Array.from(idx.enums.values()).filter((x) => (idx.pkgOf.get(x.name) || "") === P && !idx.msgs.has(parentOf(x.name)))) { out.push(""); enumLines(e, 0, out); }
  }
  const text = out.join("\n") + "\n";
  return text.length > 512 * 1024 ? text.slice(0, 512 * 1024) + "\n// ... truncated at 512 KB\n" : text;
}

module.exports = { createAgg, addRequest, finish, renderProto, grpcName, httpOpName, indexDescriptors, joinDescriptors, joinTree, resolve };
