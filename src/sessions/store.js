"use strict";

// Saved Session State file (load / save / clear / summary). Electron-free so
// it can be unit tested; the app passes in its state directory.

const fs = require("fs");
const path = require("path");

function createSessionStore(stateDir) {
  const file = path.join(stateDir, "session_state.json");
  const ensureDir = () => { if (!fs.existsSync(stateDir)) fs.mkdirSync(stateDir, { recursive: true }); };
  return {
    file,
    has() { return fs.existsSync(file); },
    load() {
      if (!fs.existsSync(file)) return null;
      try { return JSON.parse(fs.readFileSync(file, "utf-8")); } catch (e) { return null; }
    },
    save(state) {
      ensureDir();
      fs.writeFileSync(file, JSON.stringify(state, null, 2));
      try { fs.chmodSync(file, 0o600); } catch (e) {}
    },
    importFrom(src) { ensureDir(); fs.copyFileSync(src, file); try { fs.chmodSync(file, 0o600); } catch (e) {} },
    clear() { try { if (fs.existsSync(file)) fs.unlinkSync(file); } catch (e) {} },
    summary() {
      const s = this.load();
      if (!s) return { present: false };
      return {
        present: true,
        cookieCount: (s.cookies || []).length,
        cookieNames: (s.cookies || []).map((c) => c.name).slice(0, 60),
        origins: (s.origins || []).map((o) => o.origin),
        savedAt: s.savedAt || null,
      };
    },
  };
}

module.exports = { createSessionStore };
