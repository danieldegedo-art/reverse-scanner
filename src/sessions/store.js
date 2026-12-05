"use strict";

// Named, encrypted sessions.
//
// <stateDir>/sessions/index.json   non-secret metadata only (name, label,
//                                  partition, counts, cookie NAMES, origins)
// <stateDir>/sessions/<id>.enc     SecretBox-encrypted export (cookie values,
//                                  storage) used by the cookie-restore fallback
// <stateDir>/keys/install-salt.enc SecretBox-encrypted fingerprint salt
//
// Every session also owns a persistent Electron partition
// ("persist:rs-sess-<id>") where the operator logs in; scans run inside it
// (highest fidelity: cookies, all-origin storage, IndexedDB, service workers).
//
// The legacy plaintext session_state.json is imported and then deleted -
// unless encryption is unavailable, in which case it is left untouched and
// the UI says so. Electron-free (the SecretBox is injected) for unit tests.

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const LABELS = ["free", "subscriber", "custom"];
const SITES = require("./sites");

function createSessionManager(stateDir, box) {
  const dir = path.join(stateDir, "sessions");
  const indexFile = path.join(dir, "index.json");
  const legacyFile = path.join(stateDir, "session_state.json");
  const memory = new Map(); // id -> export, when the box is not persistent
  const ensure = () => fs.mkdirSync(dir, { recursive: true });

  function readIndex() {
    try { return JSON.parse(fs.readFileSync(indexFile, "utf-8")); } catch (e) { return { version: 1, sessions: [] }; }
  }
  function writeIndex(idx) { ensure(); fs.writeFileSync(indexFile, JSON.stringify(idx, null, 2)); try { fs.chmodSync(indexFile, 0o600); } catch (e) {} }
  function metaFromExport(exp) {
    return {
      savedAt: exp.savedAt || null,
      cookieCount: (exp.cookies || []).length,
      cookieNames: (exp.cookies || []).map((c) => String(c.name).slice(0, 128)).slice(0, 60),
      origins: (exp.origins || []).map((o) => o.origin),
      uncapturedOrigins: exp.uncapturedOrigins || [],
    };
  }

  const api = {
    box,
    dir,
    legacyFile,
    list() { return readIndex().sessions.map((s) => Object.assign({ encrypted: !!box.encrypted, storage: box.kind }, s)); },
    get(id) { return readIndex().sessions.find((s) => s.id === id) || null; },
    create(opts) {
      const o = opts || {};
      const name = String(o.name || "session").trim().slice(0, 64) || "session";
      const label = LABELS.includes(o.label) ? o.label : "custom";
      const id = o.id || crypto.randomBytes(6).toString("hex");
      // A saved login belongs to a site (registrable domain); the login URL is
      // kept without query or fragment (they can carry tokens or e-mails).
      const loginUrl = o.loginUrl ? SITES.safeLoginUrl(o.loginUrl) : null;
      const site = o.site || (o.loginUrl ? SITES.siteOf(o.loginUrl) : o.loginHost ? SITES.siteOf(o.loginHost) : null);
      const rec = { id, name, label, partition: "persist:rs-sess-" + id, createdAt: new Date().toISOString(), savedAt: null, cookieCount: 0, cookieNames: [], origins: [], uncapturedOrigins: [], loginHost: o.loginHost || null, loginUrl, site, sites: site ? [site] : [], expiredAt: null, check: null };
      const idx = readIndex();
      idx.sessions = idx.sessions.filter((s) => s.id !== id).concat([rec]);
      writeIndex(idx);
      return rec;
    },
    // Save the cookie/storage export (encrypted) and refresh the metadata:
    // the sites it belongs to (cookie domains, the pages the login went
    // through), never a value. A fresh login clears the expired flag.
    saveExport(id, exp, info) {
      const i = info || {};
      const idx = readIndex();
      const rec = idx.sessions.find((s) => s.id === id);
      if (!rec) throw new Error("unknown session " + id);
      Object.assign(rec, metaFromExport(exp));
      const sites = SITES.sitesOfExport(exp, [rec.loginUrl, i.finalUrl].filter(Boolean));
      rec.site = SITES.primarySite(rec.loginUrl, i.finalUrl) || rec.site || sites[0] || null;
      rec.sites = Array.from(new Set([rec.site].concat(sites, rec.sites || []).filter(Boolean))).slice(0, 20);
      rec.expiredAt = null;
      if (i.check) rec.check = { verdict: i.check.verdict, reason: i.check.reason, at: new Date().toISOString() };
      if (box.persistent) { ensure(); const f = path.join(dir, id + ".enc"); fs.writeFileSync(f, box.encrypt(JSON.stringify(exp))); try { fs.chmodSync(f, 0o600); } catch (e) {} }
      else memory.set(id, exp);
      writeIndex(idx);
      return rec;
    },
    rename(id, name) {
      const n = String(name || "").trim().slice(0, 64);
      if (!n) throw new Error("empty name");
      const idx = readIndex();
      const rec = idx.sessions.find((s) => s.id === id);
      if (!rec) throw new Error("unknown session " + id);
      rec.name = n;
      writeIndex(idx);
      return rec;
    },
    markExpired(id, expired) {
      const idx = readIndex();
      const rec = idx.sessions.find((s) => s.id === id);
      if (!rec) return null;
      rec.expiredAt = expired ? new Date().toISOString() : null;
      writeIndex(idx);
      return rec;
    },
    forSite(url) { return SITES.matchSessions(api.list(), url); },
    loadExport(id) {
      if (memory.has(id)) return memory.get(id);
      const f = path.join(dir, id + ".enc");
      if (!fs.existsSync(f)) return null;
      try { return JSON.parse(box.decrypt(fs.readFileSync(f))); } catch (e) { return null; }
    },
    remove(id) {
      const idx = readIndex();
      idx.sessions = idx.sessions.filter((s) => s.id !== id);
      writeIndex(idx);
      memory.delete(id);
      try { fs.unlinkSync(path.join(dir, id + ".enc")); } catch (e) {}
    },
    // Import a v1/v2 state file (legacy migration, test seeding).
    importState(file, opts) {
      const exp = JSON.parse(fs.readFileSync(file, "utf-8"));
      const rec = api.create(opts);
      api.saveExport(rec.id, exp);
      return api.get(rec.id);
    },
    // Legacy plaintext file -> encrypted named session, then deleted.
    migrateLegacy() {
      if (!fs.existsSync(legacyFile)) return { migrated: false };
      if (!box.persistent) return { migrated: false, reason: "encryption unavailable - legacy plaintext session left in place" };
      const rec = api.importState(legacyFile, { name: "migrated session", label: "custom" });
      try { fs.unlinkSync(legacyFile); } catch (e) {}
      return { migrated: true, session: rec };
    },
    // Fingerprint salt, stable per install when it can be stored encrypted.
    installSalt() {
      const kdir = path.join(stateDir, "keys");
      const f = path.join(kdir, "install-salt.enc");
      if (box.persistent) {
        // An existing salt that no longer decrypts (keychain reset) is replaced,
        // and that is reported: every fingerprint changes from here on.
        let rotated = false;
        if (fs.existsSync(f)) {
          try { return { salt: Buffer.from(box.decrypt(fs.readFileSync(f)), "hex"), stable: true, rotated: false }; } catch (e) { rotated = true; }
        }
        const salt = crypto.randomBytes(32);
        try { fs.mkdirSync(kdir, { recursive: true }); fs.writeFileSync(f, box.encrypt(salt.toString("hex"))); fs.chmodSync(f, 0o600); return { salt, stable: !rotated, rotated }; } catch (e) {}
        return { salt, stable: false, rotated };
      }
      return { salt: crypto.randomBytes(32), stable: false };
    },
  };
  return api;
}

module.exports = { createSessionManager, LABELS };
