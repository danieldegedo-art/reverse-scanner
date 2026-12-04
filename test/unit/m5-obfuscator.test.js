"use strict";

// v3 M5 (D12): obfuscator.io string-array decoding - plain / base64 / RC4
// variants, old (count) and new (checksum) rotations; the decoded calls
// feed the normal AST decoder. Nothing from the sample is executed.

const test = require("node:test");
const assert = require("node:assert");
const OBF = require("../../src/analyzers/js/ast/obfuscator");
const { analyzeText } = require("../../src/analyzers/js/ast");

const STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
const encB64 = (s) => Array.from(Buffer.from(s, "utf8").toString("base64"), (c) => OBF.OBF_B64[STD.indexOf(c)]).join("");
const encRc4 = (s, key) => { const bin = OBF.rc4(Buffer.from(s, "utf8").toString("latin1"), key); return encB64Bin(bin); };
const encB64Bin = (bin) => Array.from(Buffer.from(bin, "latin1").toString("base64"), (c) => OBF.OBF_B64[STD.indexOf(c)]).join("");
const rotRight = (a, k) => a.slice(a.length - k).concat(a.slice(0, a.length - k));

// The original string table (index offset 0x1a5); entries 0 and 2 feed the checksum.
const S = ["3210xQ", "/api/v2/orders", "56abc", "POST", "/api/v2/orders/", "/items", "x-client-version", "GET"];

function newStyle(variant) {
  const enc = (s, i) => (variant === "plain" ? s : variant === "base64" ? encB64(s) : encRc4(s, "k" + i));
  const stored = rotRight(S.map(enc), 3);
  const key = (i) => (variant === "rc4" ? ",'k" + i + "'" : "");
  const target = parseInt(S[0]) / 1 + -parseInt(S[2]) / 2;
  const decBody = variant === "plain" ? "" : "if(_0x3c4d.initialized===undefined){var _0x8=function(_0x9){const _0xa='" + OBF.OBF_B64 + "';return _0xa;};" + (variant === "rc4" ? "var _0xr=function(_0xs,_0xk){for(var _0xi=0x0;_0xi<0x100;_0xi++){}return _0xi%0x100;};" : "") + "_0x3c4d.initialized=!![];}";
  return "function _0x4e5f(){const _0x1a=" + JSON.stringify(stored) + ";_0x4e5f=function(){return _0x1a;};return _0x4e5f();}" +
    "function _0x3c4d(_0x2,_0x3){const _0x4=_0x4e5f();return _0x3c4d=function(_0x5,_0x6){_0x5=_0x5-0x1a5;let _0x7=_0x4[_0x5];" + decBody + "return _0x7;},_0x3c4d(_0x2,_0x3);}" +
    "(function(_0xb,_0xc){const _0xd=_0x3c4d,_0xe=_0xb();while(!![]){try{const _0xf=parseInt(_0xd(0x1a5" + key(0) + "))/0x1+-parseInt(_0xd(0x1a7" + key(2) + "))/0x2;if(_0xf===_0xc)break;else _0xe['push'](_0xe['shift']());}catch(_0x10){_0xe['push'](_0xe['shift']());}}}(_0x4e5f," + target + "));" +
    "function load(){const _0x11=_0x3c4d;return fetch(_0x11(0x1a6" + key(1) + "),{'method':_0x11(0x1a8" + key(3) + "),'headers':{[_0x11(0x1ab" + key(6) + ")]:'1'}});}" +
    "function one(id){const _0x12=_0x3c4d;return fetch(_0x12(0x1a9" + key(4) + ")+id+_0x12(0x1aa" + key(5) + "),{'method':_0x12(0x1ac" + key(7) + ")});}";
}

function oldStyle() {
  const stored = rotRight(S, 5);
  return "var _0x1a2b=" + JSON.stringify(stored) + ";(function(_0x2d8f05,_0x4b81bb){var _0x4d74cb=function(_0x32719f){while(--_0x32719f){_0x2d8f05['push'](_0x2d8f05['shift']());}};_0x4d74cb(++_0x4b81bb);}(_0x1a2b,0x5));" +
    "var _0x3c4d=function(_0x2,_0x3){_0x2=_0x2-0x0;var _0x7=_0x1a2b[_0x2];return _0x7;};" +
    "fetch(_0x3c4d('0x1'),{'method':_0x3c4d('0x3')});";
}

const api = (r) => (r.api || []).map((a) => (a.method || "?") + " " + a.template).sort();

for (const variant of ["plain", "base64", "rc4"]) test("new-style checksum rotation, " + variant + " strings: decoded calls reach the API decoder", () => {
  const src = newStyle(variant);
  assert.ok(OBF.looksObfuscated(src));
  const r = analyzeText(src, {});
  assert.strictEqual(r.deobfuscated.status, "decoded", JSON.stringify(r.deobfuscated));
  assert.strictEqual(r.deobfuscated.rotation, "checksum");
  assert.strictEqual(r.deobfuscated.variant, variant);
  assert.deepStrictEqual(api(r), ["GET /api/v2/orders/{p}/items", "POST /api/v2/orders"].sort(), JSON.stringify(r.api));
});

test("old-style count rotation (push / shift n times)", () => {
  const r = analyzeText(oldStyle(), {});
  assert.strictEqual(r.deobfuscated.rotation, "count");
  assert.deepStrictEqual(api(r), ["POST /api/v2/orders"]);
});

test("not obfuscated: untouched; adversarial: bounded", () => {
  const r = analyzeText("fetch('/api/x',{method:'POST'})", {});
  assert.strictEqual(r.deobfuscated, undefined);
  const big = "var _0xaaaa=" + JSON.stringify(Array.from({ length: 5000 }, (_, i) => "s" + i)) + ";(function(a,t){while(!![]){try{const v=parseInt(_0xd(0x1))/0x1;if(v===t)break;else a['push'](a['shift']());}catch(e){a['push'](a['shift']());}}}(_0xaaaa,0x7));var _0xd=function(i){i=i-0x0;return _0xaaaa[i];};";
  const t0 = Date.now(); const r2 = analyzeText(big, {}); assert.ok(Date.now() - t0 < 5000);
  assert.ok(r2.deobfuscated && /unsolved|no-calls|decoded/.test(r2.deobfuscated.status));
});
