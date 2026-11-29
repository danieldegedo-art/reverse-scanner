"use strict";

// The ONE path for requests the scanner itself makes (never the page):
// robots.txt, opt-in metadata files, source maps, opt-in lazy chunks.
//
//  - Listed BEFORE it is sent: rs.active {id, url, purpose, credentials},
//    then rs.activeDone {id, status, bytes, error, ...}, so a timeout or a
//    network error is still listed as a request the tool made.
//  - Credentials: "omit" (default; no cookies sent, none stored) or "session"
//    (only where the operator opted in, e.g. "fetch source maps with session").
//  - Redirects are followed manually (at most 5) and only to hosts that
//    `allowHost(host)` accepts; anything else is refused and recorded.
//  - The download is aborted once `maxBytes` is exceeded (not just discarded).
//  - `Retry-After` is returned so callers can back off.
// Electron is required lazily so the pure modules around it load in unit tests.

const { redactUrl } = require("../redact/mask");

let nextId = 1;

function parseRetryAfter(v) {
  if (v == null) return null;
  const s = String(Array.isArray(v) ? v[0] : v).trim();
  if (/^\d{1,6}$/.test(s)) return Math.min(Number(s), 3600) * 1000;
  const t = Date.parse(s);
  return Number.isFinite(t) ? Math.max(0, Math.min(t - Date.now(), 3600 * 1000)) : null;
}

function headerValue(headers, name) {
  if (!headers) return null;
  for (const k of Object.keys(headers)) if (k.toLowerCase() === name) return headers[k];
  return null;
}

// opts: { url, ses, timeoutMs, maxBytes, credentials: "omit"|"session",
//         allowHost(host) -> bool, purpose, emitScan, maxRedirects }
// Resolves { status, body, bytes, truncated, redirects[], retryAfterMs, id }.
// Rejects with an Error (also journaled via rs.activeDone).
function toolFetch(opts) {
  const o = Object.assign({ timeoutMs: 10000, maxBytes: 512 * 1024, credentials: "omit", maxRedirects: 5 }, opts || {});
  const id = "t" + (nextId++);
  const emit = typeof o.emitScan === "function" ? o.emitScan : () => {};
  const allowHost = typeof o.allowHost === "function" ? o.allowHost : () => true;
  emit("rs.active", { id, url: redactUrl(o.url), purpose: o.purpose || "?", credentials: o.credentials, status: null });
  const done = (rec) => emit("rs.activeDone", Object.assign({ id }, rec));
  const { net } = require("electron");
  return new Promise((resolve, reject) => {
    let request, settled = false;
    const redirects = [];
    const finish = (err, res) => {
      if (settled) return; settled = true; clearTimeout(to);
      if (err) { done({ status: res && res.status != null ? res.status : null, error: err.message, redirects }); reject(err); }
      else { done({ status: res.status, bytes: res.bytes, truncated: !!res.truncated, redirects, retryAfterMs: res.retryAfterMs }); resolve(Object.assign(res, { redirects, id })); }
    };
    try {
      // `credentials` supersedes useSessionCookies: "omit" sends no cookies and
      // no HTTP auth; "include" uses the session's. no-store keeps tool fetches
      // out of the (possibly live) partition's HTTP cache.
      request = net.request({ url: o.url, session: o.ses, credentials: o.credentials === "session" ? "include" : "omit", redirect: "manual", cache: "no-store" });
    } catch (e) { const err = e instanceof Error ? e : new Error(String(e)); done({ status: null, error: err.message, redirects }); return reject(err); }
    const to = setTimeout(() => { try { request.abort(); } catch (e) {} finish(new Error("timeout")); }, o.timeoutMs);
    request.on("redirect", (statusCode, method, redirectUrl) => {
      let host = null; try { host = new URL(redirectUrl).hostname.toLowerCase(); } catch (e) {}
      redirects.push({ status: statusCode, to: redactUrl(redirectUrl) });
      if (!host || !allowHost(host) || redirects.length > o.maxRedirects) {
        try { request.abort(); } catch (e) {}
        return finish(new Error(redirects.length > o.maxRedirects ? "too many redirects" : "redirect to a host outside scope refused (" + (host || "?") + ")"), { status: statusCode });
      }
      try { request.followRedirect(); } catch (e) { finish(e); }
    });
    request.on("response", (response) => {
      const chunks = []; let size = 0, truncated = false;
      const retryAfterMs = parseRetryAfter(headerValue(response.headers, "retry-after"));
      response.on("data", (c) => {
        if (truncated) return;
        size += c.length;
        if (size <= o.maxBytes) chunks.push(c);
        else {
          truncated = true;
          const keep = o.maxBytes - (size - c.length);
          if (keep > 0) chunks.push(c.slice(0, keep));
          size = o.maxBytes;
          try { request.abort(); } catch (e) {}
          finish(null, { status: response.statusCode, body: Buffer.concat(chunks).toString("utf-8"), bytes: size, truncated: true, retryAfterMs });
        }
      });
      response.on("end", () => finish(null, { status: response.statusCode, body: Buffer.concat(chunks).toString("utf-8"), bytes: size, truncated, retryAfterMs }));
      response.on("error", (e) => finish(e instanceof Error ? e : new Error(String(e)), { status: response.statusCode }));
    });
    request.on("abort", () => { if (!settled) finish(new Error("aborted")); });
    request.on("error", (e) => finish(e instanceof Error ? e : new Error(String(e))));
    request.end();
  });
}

module.exports = { toolFetch, parseRetryAfter };
