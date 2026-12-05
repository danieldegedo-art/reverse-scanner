"use strict";

// Hand-assembled WebAssembly binaries for the WASM analysis tests (unit and
// e2e): a wasm-bindgen / Rust module with SQLite-style exports, a producers
// section, target features, a name section and one data segment holding a
// planted value that must never be read.

const uleb = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return Buffer.from(o); };
const name = (s) => Buffer.concat([uleb(Buffer.byteLength(s)), Buffer.from(s)]);
const vec = (items) => Buffer.concat([uleb(items.length)].concat(items));
const section = (id, payload) => Buffer.concat([Buffer.from([id]), uleb(payload.length), payload]);
const custom = (nm, payload) => section(0, Buffer.concat([name(nm), payload]));
const HEADER = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const func = (mod, nm) => Buffer.concat([name(mod), name(nm), Buffer.from([0x00]), uleb(0)]);
const exp = (nm, kind, idx) => Buffer.concat([name(nm), Buffer.from([kind]), uleb(idx)]);
const DATA_SECRET = "dz" + "9-embedded-data-value";

function rustModule() {
  return Buffer.concat([
    HEADER,
    section(1, vec([Buffer.from([0x60, 0x00, 0x00])])),
    section(2, vec([func("wbg", "__wbg_log_1a2b"), func("__wbindgen_placeholder__", "__wbindgen_describe"), Buffer.concat([name("env"), name("memory"), Buffer.from([0x02, 0x01]), uleb(17), uleb(256)])])),
    section(3, vec([uleb(0), uleb(0), uleb(0)])),
    section(7, vec([exp("__wbindgen_malloc", 0, 2), exp("sqlite3_open", 0, 3), exp("sqlite3_exec", 0, 4), exp("memory", 2, 0)])),
    section(10, vec([Buffer.from([0x02, 0x00, 0x0b]), Buffer.from([0x02, 0x00, 0x0b]), Buffer.from([0x02, 0x00, 0x0b])])),
    section(11, vec([Buffer.concat([Buffer.from([0x00, 0x41, 0x00, 0x0b]), name(DATA_SECRET)])])),
    custom("name", Buffer.concat([Buffer.from([0x01]), (() => { const p = vec(["_ZN4core3fmt5write17h0123456789abcdefE", "_ZN5alloc3vec3Vec4push17hfedcba9876543210E", "_ZN3std2io5stdio6_print17h00112233445566aaE"].map((n, i) => Buffer.concat([uleb(i), name(n)]))); return Buffer.concat([uleb(p.length), p]); })()])),
    custom("producers", vec([Buffer.concat([name("language"), vec([Buffer.concat([name("Rust"), name("")])])]), Buffer.concat([name("processed-by"), vec([Buffer.concat([name("rustc"), name("1.80.0 (abc 2024-07-21)")]), Buffer.concat([name("wasm-bindgen"), name("0.2.93")])])])])),
    custom("target_features", vec([Buffer.concat([Buffer.from("+"), name("simd128")]), Buffer.concat([Buffer.from("+"), name("bulk-memory")])])),
  ]);
}


module.exports = { uleb, name, vec, section, custom, HEADER, func, exp, DATA_SECRET, rustModule };
