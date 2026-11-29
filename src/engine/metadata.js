"use strict";

// Opt-in (off by default): public metadata files of the target origin.
// GET only, from an empty cookie-less partition, target origin only, 512 KB
// cap per file, every request listed as tool-made. Sensitive paths (/.git,
// /.env, backups, admin, actuator...) are forced browsing and are NEVER
// requested. Only parsed facts are kept (counts, field presence, dates,
// supported OAuth response types / PKCE methods).

const { toolFetch } = require("./toolfetch");
const { redactUrl } = require("../redact/mask");
const { FILES, parse } = require("./metadata-parse");

async function fetchMetadata(ctx, targetUrl, emitScan) {
  const origin = new URL(targetUrl).origin;
  const { session } = require("electron");
  const ses = session.fromPartition("rs-metadata");
  const host = new URL(targetUrl).hostname.toLowerCase();
  try { await ses.clearStorageData(); } catch (e) {}
  const results = [];
  for (const f of FILES) {
    if (ctx.signal && ctx.signal.aborted) break;
    const url = origin + f.path;
    const rec = { kind: f.kind, url: redactUrl(url), status: null, bytes: 0, error: null };
    try {
      const res = await toolFetch({ url, ses, timeoutMs: 10000, maxBytes: 512 * 1024, credentials: "omit", allowHost: (h) => h === host, purpose: "opt-in public metadata file (" + f.kind + ")", emitScan });
      rec.status = res.status; rec.bytes = res.bytes; rec.truncated = !!res.truncated;
      // A soft-404 HTML page is not the file.
      const html = /^\s*<(!doctype|html)/i.test(res.body) && f.kind !== "humans.txt";
      Object.assign(rec, parse(f.kind, html ? "" : res.body, res.status));
      if (html && res.status < 300) rec.softNotFound = true;
    } catch (e) { rec.error = e.message; }
    results.push(rec);
    emitScan("rs.metadata", rec);
    await new Promise((r) => setTimeout(r, 250));
  }
  return results;
}

module.exports = { fetchMetadata, parse, FILES };
