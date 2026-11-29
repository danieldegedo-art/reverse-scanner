"use strict";

// M1 secret-detection fixes. Every secret-shaped fixture is assembled from
// fragments at runtime (GitHub push protection blocks committed key literals).

const test = require("node:test");
const assert = require("node:assert");
const s = require("../../lib/secrets");

const J = (...p) => p.join("");

test("different secrets with the same mask stay separate findings", () => {
  const a = J("sk", "_live_", "AAAA1111bbbb2222cccc3333dd");
  const b = J("sk", "_live_", "AAAA9999zzzz8888yyyy7777dd");
  assert.strictEqual(s.maskValue(a), s.maskValue(b), "precondition: masks collide");
  const f = s.dedupe(s.scanText('x="' + a + '"; y="' + b + '";', "t.js")).filter((x) => x.patternId === "stripe_secret_key");
  assert.strictEqual(f.length, 2);
});

test("short generic secrets in one source are not collapsed", () => {
  const f = s.scanText('password: "Ab1!xyz9", passwd: "Zq7@mnb2"', "c.js").filter((x) => x.patternId === "generic_assignment");
  assert.strictEqual(f.length, 2);
});

test("the same secret in several places becomes one finding with all locations", () => {
  const k = J("sk", "_live_", "QQQQ1111wwww2222eeee3333rr");
  const all = s.scanText('a="' + k + '"', "one.js").concat(s.scanText('b="' + k + '"', "two.js"));
  const d = s.dedupe(all).filter((x) => x.patternId === "stripe_secret_key");
  assert.strictEqual(d.length, 1);
  assert.deepStrictEqual(d[0].locations, ["one.js", "two.js"]);
  assert.strictEqual(d[0].occurrences, 2);
});

test("neighbouring secrets never leak into another finding's context", () => {
  const p1 = J("Correct", "Horse", "Battery", "Staple");
  const p2 = J("s3cr3tP@", "ssw0rd!x");
  const f = s.scanText('cfg={password:"' + p1 + '",secret:"' + p2 + '",apiKey=' + J("Zz9", "unquotedValue42") + "}", "c.js");
  const blob = JSON.stringify(f);
  assert.ok(f.length >= 2);
  assert.ok(!blob.includes(p1), "first password never appears");
  assert.ok(!blob.includes(p2), "second password never appears");
  assert.ok(!blob.includes("ssw0rd"), "no fragment of the second password");
  assert.ok(!blob.includes("unquotedValue42"), "unquoted assignment value scrubbed");
});

test("context window never ends on a partial neighbouring token", () => {
  const filler = "x".repeat(30);
  const p1 = J("Zebra", "Quantum", "Lantern", "Harbor9");
  const k = J("sk", "_live_", "MMMM1111nnnn2222oooo3333pp");
  const f = s.scanText(filler + 'k="' + k + '";pw="' + p1 + '"', "c.js").find((x) => x.patternId === "stripe_secret_key");
  assert.ok(!/Zebr|Quant|Lante|Harbo/.test(f.context), "partial neighbour not shown: " + f.context);
});

test("OpenAI pattern does not match Anthropic keys or CSS class names", () => {
  const ant = J("sk-ant-", "api03-", "A".repeat(60), "b".repeat(33), "AA");
  const f = s.scanText('k="' + ant + '"', "a.js");
  assert.ok(f.some((x) => x.patternId === "anthropic_key"), "anthropic detected");
  assert.ok(!f.some((x) => x.patternId === "openai_key"), "not reported as OpenAI");
  const css = s.scanText(".sk-fading-circle .sk-circle-bounce-delay-element-number-twelve{}", "a.css");
  assert.ok(!css.some((x) => x.patternId === "openai_key"));
  // Pseudo-random body (a low-entropy fabricated value is suppressed by M7).
  const proj = J("sk-", "proj-", require("crypto").createHash("sha512").update("fixture").digest("base64url").slice(0, 60));
  assert.ok(s.scanText('k="' + proj + '"', "o.js").some((x) => x.patternId === "openai_key"), "project key detected");
});

test("PEM detection covers PGP and ENCRYPTED keys; distinct blocks stay distinct", () => {
  const BEGIN = (t) => "-----" + "BEGIN " + t + "-----";
  const END = (t) => "-----" + "END " + t + "-----";
  const pgp = BEGIN("PGP PRIVATE KEY BLOCK") + "\nAAAA\n" + END("PGP PRIVATE KEY BLOCK");
  const enc = BEGIN("ENCRYPTED PRIVATE KEY") + "\nBBBB\n" + END("ENCRYPTED PRIVATE KEY");
  const rsa1 = BEGIN("RSA PRIVATE KEY") + "\nCCCC\n" + END("RSA PRIVATE KEY");
  const rsa2 = BEGIN("RSA PRIVATE KEY") + "\nDDDD\n" + END("RSA PRIVATE KEY");
  const f = s.dedupe(s.scanText([pgp, enc, rsa1, rsa2].join("\n"), "k.txt")).filter((x) => x.patternId === "private_key_block");
  assert.strictEqual(f.length, 4);
});

test("JWT with alg:none (empty signature) is detected", () => {
  const h = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify({ sub: "123", role: "admin" })).toString("base64url");
  const f = s.scanText('t="' + h + "." + p + '."', "t.js");
  assert.ok(f.some((x) => x.patternId === "jwt"));
});

test("findings never contain a raw value or the fingerprint salt", () => {
  const k = J("sk", "_live_", "RRRR1111ssss2222tttt3333uu");
  const f = s.scanText('const k="' + k + '"', "x.js");
  assert.ok(!JSON.stringify(f).includes(k));
  assert.ok(f.every((x) => /^[0-9a-f]{20}$/.test(x.fp)));
});
