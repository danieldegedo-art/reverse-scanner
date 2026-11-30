"use strict";

// Chrome DevTools Protocol helpers.
//
// cdpSend() never throws and never hangs: it resolves to the result, or to
// { __error } / { __timeout }. CdpMux wraps one webContents.debugger and
// fans raw events out to listeners as { method, params, sessionId }
// (sessionId "" = the page's root session). Child-target multiplexing
// (out-of-process iframes, workers) builds on this in the capture engine.

function withTimeout(p, ms, fallback) {
  let t;
  return Promise.race([
    Promise.resolve(p).finally(() => clearTimeout(t)),
    new Promise((r) => { t = setTimeout(() => r(fallback), ms); }),
  ]);
}

// The timeout timer is cleared once the command answers (thousands of CDP
// calls per pass would otherwise keep thousands of live timers).
function cdpSend(dbg, method, params, timeoutMs, sessionId) {
  let t;
  return Promise.race([
    Promise.resolve().then(() => (sessionId ? dbg.sendCommand(method, params || {}, sessionId) : dbg.sendCommand(method, params || {})))
      .catch((e) => ({ __error: e && e.message || String(e) }))
      .finally(() => clearTimeout(t)),
    new Promise((r) => { t = setTimeout(() => r({ __timeout: true }), timeoutMs || 8000); }),
  ]);
}

function cdpStatus(res) {
  if (!res) return "failed: no result";
  if (res.__timeout) return "timeout";
  if (res.__error) return "failed: " + res.__error;
  return "ok";
}
const cdpOk = (res) => cdpStatus(res) === "ok";

class CdpMux {
  constructor(webContents) {
    this.wc = webContents;
    this.dbg = webContents.debugger;
    this.listeners = [];
    this.attached = false;
    this.detachReason = null;
  }

  attach() {
    this.dbg.attach("1.3");
    this.attached = true;
    this.dbg.on("message", (_e, method, params, sessionId) => {
      for (const fn of this.listeners) { try { fn({ method, params: params || {}, sessionId: sessionId || "" }); } catch (e) {} }
    });
    this.dbg.on("detach", (_e, reason) => { this.attached = false; this.detachReason = reason; });
  }

  on(fn) { this.listeners.push(fn); }

  send(method, params, opts) {
    const o = opts || {};
    return cdpSend(this.dbg, method, params, o.timeoutMs, o.sessionId);
  }

  detach() {
    if (!this.attached) return;
    try { this.dbg.detach(); } catch (e) {}
    this.attached = false;
  }
}

module.exports = { withTimeout, cdpSend, cdpStatus, cdpOk, CdpMux };
