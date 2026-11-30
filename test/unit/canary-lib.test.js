"use strict";

// The canary sweep must find planted values in every encoding it claims.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const { makeCanaries, variants, sweep, luhnComplete, ibanWithCheck } = require("../lib/canary");
const PII = require("../../src/analyzers/content/pii");

test("canaries are valid (Luhn card, mod-97 IBAN) and detected by the PII counter", () => {
  const c = makeCanaries("t1");
  const counts = PII.countPii(JSON.stringify({ a: c.email, b: c.card, d: c.iban, e: c.phone }), "json");
  assert.ok(counts.email >= 1 && counts.card === 1 && counts.iban === 1 && counts.phone === 1, JSON.stringify(counts));
  assert.ok(luhnComplete("400077412093155"));
  assert.match(ibanWithCheck("DE", "370400440532099999"), /^DE\d{2}370400440532099999$/);
});

test("sweep finds canaries raw, URL-encoded, base64, hex, JSON-escaped, gzipped and as shingles", () => {
  const c = makeCanaries("t2");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-sweep-"));
  const enc = variants(c.email);
  assert.ok(enc.length >= 6, enc.length + " variants");
  fs.writeFileSync(path.join(dir, "a.txt"), "x " + encodeURIComponent(c.email));
  fs.writeFileSync(path.join(dir, "b.json.gz"), zlib.gzipSync(Buffer.from("{\"v\":\"" + Buffer.from(c.phone).toString("hex") + "\"}")));
  fs.writeFileSync(path.join(dir, "c.txt"), "... " + c.article.split(" ").slice(2, 9).join(" ") + " ...");
  const hits = sweep({ canaries: c, dirs: [dir], texts: { stdout: "token " + Buffer.from(c.card).toString("base64") } });
  const names = new Set(hits.map((h) => h.canary));
  for (const n of ["email", "phone", "article", "card"]) assert.ok(names.has(n), n + " not detected: " + JSON.stringify(hits));
  assert.deepStrictEqual(sweep({ canaries: c, dirs: [], texts: { clean: "nothing personal here" } }), []);
});
