"use strict";

// obfuscator.io string-array decoding (v3 M5, decision D12). Obfuscated
// bundles hide every string (endpoints, methods, keys) behind calls like
// _0x3c4d(0x1a6) into a rotated, encoded string array. This module finds
//   - the string array (a literal array, or a function returning one),
//   - the decoder function (index offset; plain / base64 / RC4 variant) and
//     its aliases,
//   - the rotation: the old "push(shift()) n times" form, or the newer
//     checksum loop (while(!![]) { try { if (<expr> === target) break; ...
//     push(shift()) } }) - <expr> is evaluated by a tiny arithmetic
//     interpreter (numbers, + - * / %, unary -, parseInt of decoder calls),
// and returns a SHADOW SOURCE in which every decoder call with literal
// arguments is replaced by its string literal, so the normal extractors
// read the real endpoints. Nothing from the site is executed. Bounded:
// array <= 20,000 strings, <= 20,000 replacements, rotation tries <= array
// length. Pure.

const OBF_B64 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=";
const MAX_ARRAY = 20000, MAX_CALLS = 20000;

// Quick text test before any AST work.
function looksObfuscated(text) {
  const s = String(text || "");
  return /\b_0x[0-9a-f]{4,6}\b/.test(s) && /\[\s*['"]push['"]\s*\]|\.push\(/.test(s) && /\[\s*['"]shift['"]\s*\]|\.shift\(/.test(s);
}

function obfB64(str) {
  let out = "", bc = 0, bs = 0, buf;
  for (let i = 0; i < str.length; i++) {
    buf = OBF_B64.indexOf(str.charAt(i));
    if (buf < 0 || buf === 64) continue;
    bs = bc % 4 ? bs * 64 + buf : buf;
    if (bc++ % 4) out += String.fromCharCode(255 & (bs >> ((-2 * bc) & 6)));
  }
  return out;
}
function utf8(bin) { try { return decodeURIComponent(Array.from(bin, (c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2)).join("")); } catch (e) { return bin; } }
function rc4(bin, key) {
  const s = []; let j = 0, out = "";
  for (let i = 0; i < 256; i++) s[i] = i;
  for (let i = 0; i < 256; i++) { j = (j + s[i] + key.charCodeAt(i % key.length)) % 256; [s[i], s[j]] = [s[j], s[i]]; }
  let i = 0; j = 0;
  for (let y = 0; y < bin.length; y++) { i = (i + 1) % 256; j = (j + s[i]) % 256; [s[i], s[j]] = [s[j], s[i]]; out += String.fromCharCode(bin.charCodeAt(y) ^ s[(s[i] + s[j]) % 256]); }
  return out;
}

const isStrArray = (n) => n && n.type === "ArrayExpression" && n.elements.length >= 5 && n.elements.length <= MAX_ARRAY && n.elements.every((e) => e && e.type === "Literal" && typeof e.value === "string");
const numOf = (n) => (n && n.type === "Literal" ? (typeof n.value === "number" ? n.value : typeof n.value === "string" && /^0x[0-9a-f]+$|^\d+$/i.test(n.value) ? parseInt(n.value, n.value.startsWith("0x") ? 16 : 10) : null) : n && n.type === "UnaryExpression" && n.operator === "-" ? (numOf(n.argument) != null ? -numOf(n.argument) : null) : null);

function deobfuscate(text, ast, walk, opts) {
  const o = opts || {};
  const deadline = o.deadline || Date.now() + 3000;
  const src = String(text);
  // 1. String array: the largest literal string array (var / const / in a function).
  let arr = null;
  walk.full(ast, (n) => {
    if (n.type === "VariableDeclarator" && n.id.type === "Identifier" && isStrArray(n.init) && (!arr || n.init.elements.length > arr.values.length)) arr = { name: n.id.name, values: n.init.elements.map((e) => e.value), node: n };
  });
  if (!arr) return null;
  // The array may be wrapped in a function returning it (newer versions).
  let arrFn = null;
  walk.full(ast, (n) => {
    if (n.type === "FunctionDeclaration" && n.id && n.start <= arr.node.start && n.end >= arr.node.end) arrFn = n.id.name;
  });
  const arrRefs = new Set([arr.name].concat(arrFn ? [arrFn] : []));
  // 2. Decoder: a function using the array with an index offset (p = p - N).
  let dec = null;
  const isDecoderBody = (fn) => {
    let offset = null, uses = false, b64 = false, isRc4 = false;
    walk.full(fn, (n) => {
      if (n.type === "Identifier" && arrRefs.has(n.name)) uses = true;
      if (n.type === "AssignmentExpression" && n.operator === "=" && n.right.type === "BinaryExpression" && n.right.operator === "-" && n.left.type === "Identifier" && n.right.left.type === "Identifier" && n.right.left.name === n.left.name && numOf(n.right.right) != null && offset == null) offset = numOf(n.right.right);
      if (n.type === "Literal" && n.value === OBF_B64) b64 = true;
      if (n.type === "BinaryExpression" && n.operator === "%" && (numOf(n.right) === 256)) isRc4 = true;
    });
    return uses && offset != null ? { offset, variant: isRc4 ? "rc4" : b64 ? "base64" : "plain" } : null;
  };
  walk.full(ast, (n) => {
    if (dec) return;
    let name = null, fn = null;
    if (n.type === "FunctionDeclaration" && n.id && n.id.name !== arrFn) { name = n.id.name; fn = n; }
    else if (n.type === "VariableDeclarator" && n.id.type === "Identifier" && n.init && /Function/.test(n.init.type)) { name = n.id.name; fn = n.init; }
    if (!fn || n === arr.node) return;
    const d = isDecoderBody(fn);
    if (d) dec = Object.assign({ name }, d);
  });
  if (!dec) return null;
  // Aliases: const _0xd = _0x3c4d (also inside the rotation IIFE).
  const names = new Set([dec.name]);
  walk.full(ast, (n) => { if (n.type === "VariableDeclarator" && n.id.type === "Identifier" && n.init && n.init.type === "Identifier" && names.has(n.init.name)) names.add(n.id.name); });
  const values = arr.values.slice();
  const decodeAt = (vals, idx, key) => {
    const s = vals[idx - dec.offset];
    if (typeof s !== "string") return null;
    if (dec.variant === "plain") return s;
    const bin = obfB64(s);
    if (dec.variant === "base64") return utf8(bin);
    return key == null ? null : utf8(rc4(utf8(bin), String(key)));
  };
  // 3. Rotation.
  let rotation = 0, rotationKind = "none";
  walk.full(ast, (n) => {
    if (rotationKind !== "none" || n.type !== "CallExpression" || n.arguments.length !== 2 || !/FunctionExpression/.test(n.callee.type)) return;
    const [a0, a1] = n.arguments;
    if (!(a0.type === "Identifier" && arrRefs.has(a0.name)) || numOf(a1) == null) return;
    const target = numOf(a1);
    let checksum = null;
    walk.full(n.callee, (m) => { if (!checksum && m.type === "IfStatement" && m.test.type === "BinaryExpression" && /^===?$/.test(m.test.operator)) checksum = m.test.left.type === "Identifier" ? null : m.test.left; });
    // The checksum is usually stored in a const first: if (_0xf === target).
    if (!checksum) walk.full(n.callee, (m) => { if (!checksum && m.type === "VariableDeclarator" && m.init && m.init.type === "BinaryExpression" && src.slice(m.init.start, m.init.end).includes("parseInt")) checksum = m.init; });
    if (checksum) {
      const ev = (vals, e, depth) => {
        if (depth > 60) throw new Error("depth");
        switch (e.type) {
          case "Literal": return typeof e.value === "number" ? e.value : NaN;
          case "UnaryExpression": { const v = ev(vals, e.argument, depth + 1); return e.operator === "-" ? -v : e.operator === "+" ? +v : NaN; }
          case "BinaryExpression": { const l = ev(vals, e.left, depth + 1), r = ev(vals, e.right, depth + 1); return e.operator === "+" ? l + r : e.operator === "-" ? l - r : e.operator === "*" ? l * r : e.operator === "/" ? l / r : e.operator === "%" ? l % r : NaN; }
          case "CallExpression": {
            if (e.callee.type === "Identifier" && e.callee.name === "parseInt" && e.arguments[0] && e.arguments[0].type === "CallExpression") {
              const c = e.arguments[0];
              const idx = numOf(c.arguments[0]); if (idx == null) return NaN;
              const sv = decodeAt(vals, idx, c.arguments[1] && c.arguments[1].type === "Literal" ? c.arguments[1].value : null);
              return sv == null ? NaN : parseInt(sv, 10);
            }
            return NaN;
          }
          default: return NaN;
        }
      };
      const vals = values.slice();
      for (let r = 0; r <= vals.length; r++) {
        if (Date.now() > deadline) break;
        let v = NaN; try { v = ev(vals, checksum, 0); } catch (e) { v = NaN; }
        if (v === target) { rotation = r; rotationKind = "checksum"; values.splice(0, values.length, ...vals); return; }
        vals.push(vals.shift());
      }
      rotationKind = "checksum-unsolved";
    } else {
      // Old form: helper(++count) runs push(shift()) count times.
      let pushes = false; walk.full(n.callee, (m) => { if (m.type === "Literal" && (m.value === "push" || m.value === "shift")) pushes = true; if (m.type === "MemberExpression" && m.property && (m.property.name === "push" || m.property.name === "shift")) pushes = true; });
      if (pushes) { rotation = target % values.length; for (let i = 0; i < rotation; i++) values.push(values.shift()); rotationKind = "count"; }
    }
  });
  if (rotationKind === "checksum-unsolved") return { status: "rotation-unsolved", variant: dec.variant, strings: arr.values.length, replaced: 0, text: null };
  // 4. Replace decoder calls that have literal arguments.
  const reps = [];
  walk.full(ast, (n) => {
    if (reps.length >= MAX_CALLS || n.type !== "CallExpression" || n.callee.type !== "Identifier" || !names.has(n.callee.name)) return;
    const idx = numOf(n.arguments[0]); if (idx == null) return;
    const key = n.arguments[1] && n.arguments[1].type === "Literal" ? n.arguments[1].value : null;
    const s = decodeAt(values, idx, key);
    if (typeof s === "string") reps.push([n.start, n.end, JSON.stringify(s)]);
  });
  if (!reps.length) return { status: "no-calls", variant: dec.variant, strings: arr.values.length, replaced: 0, text: null };
  reps.sort((a, b) => a[0] - b[0]);
  let out = "", at = 0;
  for (const [s, e, lit] of reps) { if (s < at) continue; out += src.slice(at, s) + lit; at = e; }
  out += src.slice(at);
  return { status: "decoded", variant: dec.variant, rotation: rotationKind, strings: arr.values.length, replaced: reps.length, text: out };
}

module.exports = { deobfuscate, looksObfuscated, obfB64, rc4, OBF_B64 };
