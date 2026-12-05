"use strict";

// Protobuf schema recovery from the site's own JavaScript (v3 M5 / ext).
// Generated client code ships the schema it was built from:
//   protobuf-es v2 / connect-es v2   fileDesc("<base64 FileDescriptorProto>")
//                                    - the full descriptor: package, messages,
//                                    field names / numbers / types, enums,
//                                    services and methods
//   protobuf-es v1 / connect-es v1   makeMessageType("pkg.Msg", () => [{ no,
//                                    name, kind, T }]) / typeName + newFieldList,
//                                    and { typeName: "pkg.Svc", methods: {...} }
//   protobuf.js (JSON / static)      fields: { name: { type, id, rule } }
// Only declarations are kept (names, numbers, types, labels): never default
// values or options. Names pass publish.mayPublishIdentifier. Bounded. Pure.

const { mayPublishIdentifier } = require("../redact/publish");

const TYPES = [null, "double", "float", "int64", "uint64", "int32", "fixed64", "fixed32", "bool", "string", "group", "message", "bytes", "uint32", "enum", "sfixed32", "sfixed64", "sint32", "sint64"];
const MAX_MESSAGES = 1500, MAX_B64 = 512 * 1024;
const ok = (s) => typeof s === "string" && s.length > 0 && s.length <= 120 && mayPublishIdentifier(s);

// Generic wire walk of a message of known schema: [{ no, wt, n | buf }].
function walk(buf) {
  const out = [];
  let pos = 0;
  const varint = () => { let x = 0, s = 0, b; do { if (pos >= buf.length) throw new Error("eof"); b = buf[pos++]; x += (b & 0x7f) * 2 ** s; s += 7; if (s > 63) throw new Error("varint"); } while (b & 0x80); return x; };
  while (pos < buf.length) {
    const k = varint(), no = Math.floor(k / 8), wt = k % 8;
    if (no < 1) throw new Error("field 0");
    if (wt === 0) out.push({ no, wt, n: varint() });
    else if (wt === 2) { const l = varint(); if (pos + l > buf.length) throw new Error("eof"); out.push({ no, wt, buf: buf.subarray(pos, pos + l) }); pos += l; }
    else if (wt === 1) { pos += 8; if (pos > buf.length) throw new Error("eof"); }
    else if (wt === 5) { pos += 4; if (pos > buf.length) throw new Error("eof"); }
    else throw new Error("wire type " + wt);
  }
  return out;
}
const str = (f) => f.buf.toString("utf-8");

function decodeField(buf) {
  const f = { name: null, no: null, type: null, label: null, typeName: null, oneof: null, proto3Optional: false };
  for (const x of walk(buf)) {
    if (x.no === 1 && x.buf) f.name = str(x);
    else if (x.no === 3 && x.wt === 0) f.no = x.n;
    else if (x.no === 4 && x.wt === 0) f.label = x.n === 3 ? "repeated" : x.n === 2 ? "required" : "optional";
    else if (x.no === 5 && x.wt === 0) f.type = TYPES[x.n] || null;
    else if (x.no === 6 && x.buf) f.typeName = str(x).replace(/^\./, "");
    else if (x.no === 9 && x.wt === 0) f.oneof = x.n;
    else if (x.no === 17 && x.wt === 0) f.proto3Optional = !!x.n;
  }
  return f;
}

function decodeMessage(buf, prefix, out, depth) {
  if (depth > 12 || out.messages.length >= MAX_MESSAGES) return;
  const parts = walk(buf);
  const nameF = parts.find((x) => x.no === 1 && x.buf);
  if (!nameF) return;
  const name = str(nameF);
  const full = prefix ? prefix + "." + name : name;
  const oneofs = parts.filter((x) => x.no === 8 && x.buf).map((x) => { const n = walk(x.buf).find((y) => y.no === 1 && y.buf); return n ? str(n) : null; });
  const opts = parts.find((x) => x.no === 7 && x.buf);
  const mapEntry = !!(opts && walk(opts.buf).some((y) => y.no === 7 && y.wt === 0 && y.n));
  const fields = parts.filter((x) => x.no === 2 && x.buf).map((x) => decodeField(x.buf)).filter((f) => ok(f.name) && Number.isInteger(f.no) && f.type).map((f) => {
    const o = { name: f.name, no: f.no, type: f.type, label: f.label };
    if (f.typeName && ok(f.typeName)) o.typeName = f.typeName;
    if (f.oneof != null && !f.proto3Optional && ok(oneofs[f.oneof])) o.oneof = oneofs[f.oneof];
    if (f.proto3Optional) o.optional = true;
    return o;
  });
  if (ok(full)) out.messages.push(Object.assign({ name: full, fields, source: "fileDesc" }, mapEntry ? { mapEntry: true } : {}));
  for (const x of parts) {
    if (x.no === 3 && x.buf) decodeMessage(x.buf, full, out, depth + 1);
    else if (x.no === 4 && x.buf) decodeEnum(x.buf, full, out);
  }
}

function decodeEnum(buf, prefix, out) {
  const parts = walk(buf);
  const n = parts.find((x) => x.no === 1 && x.buf);
  if (!n) return;
  const full = prefix ? prefix + "." + str(n) : str(n);
  const values = parts.filter((x) => x.no === 2 && x.buf).map((x) => { const v = walk(x.buf); const vn = v.find((y) => y.no === 1 && y.buf); const vno = v.find((y) => y.no === 2 && y.wt === 0); return vn && ok(str(vn)) ? { name: str(vn), no: vno ? (vno.n > 2147483647 ? vno.n - 4294967296 : vno.n) : 0 } : null; }).filter(Boolean).slice(0, 300);
  if (ok(full)) out.enums.push({ name: full, values });
}

// One serialized FileDescriptorProto -> declarations (null when not one).
function decodeFileDescriptor(buf) {
  if (!buf || buf[0] !== 0x0a) return null;
  let parts; try { parts = walk(buf); } catch (e) { return null; }
  const nameF = parts.find((x) => x.no === 1 && x.buf);
  if (!nameF || !/^[\w./-]{1,200}\.proto$/.test(str(nameF))) return null;
  const out = { file: str(nameF), pkg: null, syntax: null, messages: [], enums: [], services: [] };
  const pkgF = parts.find((x) => x.no === 2 && x.buf);
  if (pkgF && /^[A-Za-z_][\w.]{0,120}$/.test(str(pkgF))) out.pkg = str(pkgF);
  const synF = parts.find((x) => x.no === 12 && x.buf);
  if (synF && /^(proto2|proto3|editions)$/.test(str(synF))) out.syntax = str(synF);
  try {
    for (const x of parts) {
      if (x.no === 4 && x.buf) decodeMessage(x.buf, out.pkg, out, 0);
      else if (x.no === 5 && x.buf) decodeEnum(x.buf, out.pkg, out);
      else if (x.no === 6 && x.buf) {
        const s = walk(x.buf), sn = s.find((y) => y.no === 1 && y.buf);
        if (!sn) continue;
        const full = out.pkg ? out.pkg + "." + str(sn) : str(sn);
        const methods = s.filter((y) => y.no === 2 && y.buf).map((y) => {
          const m = walk(y.buf); const g = (no) => { const z = m.find((w) => w.no === no); return z ? (z.buf ? str(z).replace(/^\./, "") : z.n) : null; };
          return { name: g(1), input: g(2), output: g(3), clientStreaming: !!g(5), serverStreaming: !!g(6) };
        }).filter((m) => ok(m.name) && ok(m.input) && ok(m.output));
        if (ok(full)) out.services.push({ name: full, methods, source: "fileDesc" });
      }
    }
  } catch (e) { return out.messages.length || out.services.length ? Object.assign(out, { partial: true }) : null; }
  return out;
}

// Bracket-balanced slice starting at an opening bracket. Bounded per call
// (max) and per text (budget.left: total characters scanned), so hostile
// input of unbalanced openers cannot make the scan quadratic.
function balanced(text, i, max, budget) {
  const open = text[i], close = open === "[" ? "]" : open === "{" ? "}" : ")";
  let d = 0, q = null;
  const lim = Math.min(max || 40000, budget ? budget.left : Infinity);
  if (lim <= 0) return null;
  for (let j = i; j < text.length && j - i < lim; j++) {
    if (budget) budget.left--;
    const c = text[j];
    if (q) { if (c === "\\") j++; else if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === "`") q = c;
    else if (c === open) d++;
    else if (c === close && --d === 0) return text.slice(i, j + 1);
  }
  return null;
}

const SCALAR_T = { 1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32", 6: "fixed64", 7: "fixed32", 8: "bool", 9: "string", 12: "bytes", 13: "uint32", 15: "sfixed32", 16: "sfixed64", 17: "sint32", 18: "sint64" };

// protobuf-es v1 field list: [{no:1,name:"id",kind:"scalar",T:9}, ...]
function esV1Fields(list) {
  const out = [];
  const re = /\{\s*no\s*:\s*(\d+)\s*,\s*name\s*:\s*["']([\w$]+)["']\s*,\s*kind\s*:\s*["'](scalar|message|enum|map)["']([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}/g;
  let m;
  while ((m = re.exec(list)) && out.length < 500) {
    const rest = m[4];
    const t = /\bT\s*:\s*(\d+)/.exec(rest);
    const type = m[3] === "scalar" ? (t && SCALAR_T[t[1]]) || "scalar" : m[3];
    const f = { name: m[2], no: Number(m[1]), type, label: /\brepeated\s*:\s*(!0|true)/.test(rest) ? "repeated" : "optional" };
    const oneof = /\boneof\s*:\s*["']([\w$]+)["']/.exec(rest);
    if (oneof) f.oneof = oneof[1];
    if (/\bopt\s*:\s*(!0|true)/.test(rest)) f.optional = true;
    if (ok(f.name)) out.push(f);
  }
  return out;
}

// protobuf.js JSON / static descriptors: fields:{id:{type:"string",id:1},...}
function pbjsFields(block) {
  const out = [];
  const re = /["']?([A-Za-z_$][\w$]*)["']?\s*:\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}/g;
  let m;
  while ((m = re.exec(block.slice(1, -1))) && out.length < 500) {
    const body = m[2];
    const ty = /["']?type["']?\s*:\s*["']([\w.]+)["']/.exec(body), id = /["']?id["']?\s*:\s*(\d+)/.exec(body);
    if (!ty || !id) continue;
    const kt = /["']?keyType["']?\s*:\s*["'](\w+)["']/.exec(body);
    const rule = /["']?rule["']?\s*:\s*["'](repeated|required|optional)["']/.exec(body);
    const scalar = Object.values(SCALAR_T).includes(ty[1]);
    const f = { name: m[1], no: Number(id[1]), type: kt ? "map" : scalar ? ty[1] : "message", label: rule ? rule[1] : "optional" };
    if (!scalar && !kt) f.typeName = ty[1];
    if (kt) f.mapTypes = [kt[1], ty[1]];
    if (ok(f.name) && (!f.typeName || ok(f.typeName))) out.push(f);
  }
  return out;
}

// -> { files: [fileDesc decodes], messages: [...], services: [...] }
function extractProtoDescriptors(src) {
  const text = String(src || "");
  const out = { files: [], messages: [], services: [] };
  if (text.length < 40) return out;
  const scan = { left: 4 * 1024 * 1024 }; // bracket-matching budget per script
  const seenFiles = new Set();
  // 1. protobuf-es v2: base64 FileDescriptorProto string literals. Byte 0 is
  // 0x0a (field 1, the file name), so the base64 starts "C" + [g-v]; the
  // decode cap counts only those candidates.
  {
    const re = /["'`](C[g-v][A-Za-z0-9+/]{36,}={0,2})["'`]/g;
    let m, n = 0;
    while ((m = re.exec(text)) && n < 300) {
      if (m[1].length > MAX_B64) continue;
      // Cheap prefix check before a full decode: the first field must be a
      // file name ending in ".proto".
      const head = Buffer.from(m[1].slice(0, 348), "base64");
      if (head[0] !== 0x0a || head[1] > 127 || head.length < 2 + head[1] || !/\.proto$/.test(head.subarray(2, 2 + head[1]).toString("latin1"))) continue;
      n++;
      const fd = decodeFileDescriptor(Buffer.from(m[1], "base64"));
      if (fd && !seenFiles.has(fd.file)) { seenFiles.add(fd.file); out.files.push(fd); }
    }
  }
  // 2. protobuf-es v1: makeMessageType("pkg.Msg", () => [...]) and typeName + newFieldList.
  if (/makeMessageType|newFieldList/.test(text)) {
    const re = /(?:makeMessageType\(\s*|typeName\s*=\s*)["']([A-Za-z_][\w.]{1,120})["']/g;
    let m;
    while ((m = re.exec(text)) && out.messages.length < MAX_MESSAGES) {
      const near = text.slice(m.index, m.index + 600);
      const k = near.search(/makeMessageType\(\s*["'][^"']+["']\s*,|newFieldList\(/);
      if (k < 0) continue;
      const lb = text.indexOf("[", m.index + k);
      if (lb < 0 || lb - (m.index + k) > 120) continue;
      const list = balanced(text, lb, 60000, scan);
      if (!list) { if (scan.left <= 0) break; continue; }
      const fields = esV1Fields(list);
      if (fields.length && ok(m[1])) out.messages.push({ name: m[1], fields, source: "protobuf-es v1" });
    }
    // Services: { typeName: "pkg.Svc", methods: { x: { name: "GetX", I: ..., O: ..., kind: ... } } }
    const sre = /typeName\s*:\s*["']([A-Za-z_][\w.]{1,120})["']\s*,\s*methods\s*:\s*\{/g;
    while ((m = sre.exec(text)) && out.services.length < 200) {
      const block = balanced(text, m.index + m[0].length - 1, 40000, scan);
      if (!block) { if (scan.left <= 0) break; continue; }
      const methods = [];
      const mre = /name\s*:\s*["']([A-Za-z_]\w*)["']\s*,\s*I\s*:\s*([\w$.]+)\s*,\s*O\s*:\s*([\w$.]+)\s*,\s*kind\s*:\s*([\w$.]+)/g;
      let x;
      while ((x = mre.exec(block)) && methods.length < 200) {
        // MethodKind: Unary 0, ServerStreaming 1, ClientStreaming 2, BiDiStreaming 3.
        const kw = x[4].split(".").pop();
        const k = /BiDi|^3$/.test(kw) ? 3 : /ClientStreaming|^2$/.test(kw) ? 2 : /ServerStreaming|^1$/.test(kw) ? 1 : 0;
        methods.push({ name: x[1], input: null, output: null, clientStreaming: k === 2 || k === 3, serverStreaming: k === 1 || k === 3 });
      }
      if (methods.length && ok(m[1])) out.services.push({ name: m[1], methods, source: "protobuf-es v1" });
    }
  }
  // 3. protobuf.js descriptors: <Name>:{fields:{...}} (JSON or object literal).
  if (/fields["']?\s*:\s*\{/.test(text) && /["']?id["']?\s*:\s*\d/.test(text)) {
    const re = /["']?([A-Z][\w$]*)["']?\s*:\s*\{\s*(?:["']?oneofs["']?\s*:\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*,\s*)?["']?fields["']?\s*:\s*\{/g;
    let m;
    while ((m = re.exec(text)) && out.messages.length < MAX_MESSAGES) {
      const block = balanced(text, m.index + m[0].length - 1, 40000, scan);
      if (!block) { if (scan.left <= 0) break; continue; }
      const fields = pbjsFields(block);
      if (fields.length && ok(m[1])) out.messages.push({ name: m[1], fields, source: "protobuf.js" });
    }
  }
  return out;
}

module.exports = { decodeFileDescriptor, extractProtoDescriptors, TYPES };
