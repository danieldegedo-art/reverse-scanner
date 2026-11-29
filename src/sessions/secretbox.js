"use strict";

// SecretBox: at-rest encryption for saved sessions and the install salt.
//
//  - "safeStorage": Electron safeStorage (macOS Keychain / Windows DPAPI /
//    Linux libsecret|kwallet). Linux's "basic_text" fallback uses a hardcoded
//    key - that is obfuscation, not encryption, so it counts as UNAVAILABLE.
//  - "test-plaintext": test mode only (RS_TEST_PLAINTEXT_SESSIONS=1); clearly
//    prefixed so it can never be mistaken for encrypted data.
//  - "memory": nothing is persisted; sessions live for this run only.

const PLAIN_PREFIX = "RSPLAIN1:";

function createSecretBox(opts) {
  const o = opts || {};
  if (o.testPlaintext) {
    return {
      kind: "test-plaintext", persistent: true, encrypted: false,
      encrypt: (s) => Buffer.from(PLAIN_PREFIX + s, "utf-8"),
      decrypt: (b) => { const s = Buffer.from(b).toString("utf-8"); if (!s.startsWith(PLAIN_PREFIX)) throw new Error("not a test-plaintext blob"); return s.slice(PLAIN_PREFIX.length); },
    };
  }
  const ss = o.safeStorage;
  let available = false, backend = null;
  try {
    available = !!(ss && ss.isEncryptionAvailable());
    if (available && process.platform === "linux" && typeof ss.getSelectedStorageBackend === "function") {
      backend = ss.getSelectedStorageBackend();
      if (backend === "basic_text" || backend === "unknown") available = false;
    }
  } catch (e) { available = false; }
  if (available) {
    return {
      kind: "safeStorage", backend, persistent: true, encrypted: true,
      encrypt: (s) => ss.encryptString(s),
      decrypt: (b) => ss.decryptString(Buffer.from(b)),
    };
  }
  return {
    kind: "memory", backend, persistent: false, encrypted: false,
    encrypt: () => { throw new Error("encryption unavailable: sessions are kept in memory for this run only"); },
    decrypt: () => { throw new Error("encryption unavailable"); },
  };
}

module.exports = { createSecretBox, PLAIN_PREFIX };
