"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { createSecretBox } = require("../../src/sessions/secretbox");
const { createSessionManager } = require("../../src/sessions/store");

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "rs-sess-"));
const STATE = { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: "sid", value: "v1", domain: "x.test", hostOnly: true, path: "/", secure: true }], origins: [{ origin: "https://x.test", localStorage: { k: "v" }, sessionStorage: {} }] };

test("secret box: safeStorage with basic_text on Linux counts as unavailable", () => {
  const fake = { isEncryptionAvailable: () => true, getSelectedStorageBackend: () => "basic_text", encryptString: (s) => Buffer.from(s), decryptString: (b) => b.toString() };
  const box = createSecretBox({ safeStorage: fake });
  if (process.platform === "linux") assert.strictEqual(box.kind, "memory");
  const real = createSecretBox({ safeStorage: Object.assign({}, fake, { getSelectedStorageBackend: () => "gnome_libsecret" }) });
  assert.strictEqual(real.kind, "safeStorage");
  assert.strictEqual(real.decrypt(real.encrypt("abc")), "abc");
});

test("session manager: create, export (encrypted), list metadata without values, remove", () => {
  const dir = tmp();
  const m = createSessionManager(dir, createSecretBox({ testPlaintext: true }));
  const rec = m.create({ name: "Sub", label: "subscriber" });
  assert.match(rec.partition, /^persist:rs-sess-[a-f0-9]+$/);
  m.saveExport(rec.id, STATE);
  const listed = m.list()[0];
  assert.deepStrictEqual([listed.cookieCount, listed.cookieNames, listed.origins], [1, ["sid"], ["https://x.test"]]);
  assert.ok(!fs.readFileSync(path.join(dir, "sessions", "index.json"), "utf-8").includes("v1"), "index holds no cookie values");
  assert.deepStrictEqual(m.loadExport(rec.id), STATE);
  m.remove(rec.id);
  assert.strictEqual(m.list().length, 0);
  assert.ok(!fs.existsSync(path.join(dir, "sessions", rec.id + ".enc")));
});

test("legacy plaintext session file is migrated and deleted; kept when encryption is unavailable", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "session_state.json"), JSON.stringify(STATE));
  const m = createSessionManager(dir, createSecretBox({ testPlaintext: true }));
  const r = m.migrateLegacy();
  assert.ok(r.migrated && !fs.existsSync(path.join(dir, "session_state.json")));
  assert.strictEqual(m.list()[0].name, "migrated session");
  const dir2 = tmp();
  fs.writeFileSync(path.join(dir2, "session_state.json"), JSON.stringify(STATE));
  const m2 = createSessionManager(dir2, createSecretBox({}));
  const r2 = m2.migrateLegacy();
  assert.ok(!r2.migrated && fs.existsSync(path.join(dir2, "session_state.json")));
});

test("install salt is stable across manager instances when it can be stored", () => {
  const dir = tmp();
  const a = createSessionManager(dir, createSecretBox({ testPlaintext: true })).installSalt();
  const b = createSessionManager(dir, createSecretBox({ testPlaintext: true })).installSalt();
  assert.ok(a.stable && b.stable && a.salt.equals(b.salt));
  const c = createSessionManager(tmp(), createSecretBox({})).installSalt();
  assert.strictEqual(c.stable, false);
});
