"use strict";

// Pure helpers used by the capture pipeline (unit tested in Node).

const { safeKey } = require("../redact/mask");

function ctLower(ct) { return String(ct || "").toLowerCase(); }

// Request-body key names. Bodies are only parsed into keys for content types
// whose structure is known (JSON, urlencoded forms, multipart). Anything else
// (text/plain tokens, base64 blobs ending in "==", binary) yields NO keys -
// v1 parsed any body containing "=" as a query string, so a raw token became
// a printed "key". Every key passes through safeKey().
function extractPostKeys(postData, contentType) {
  const ct = ctLower(contentType);
  const out = { keys: [], bodyType: null };
  if (postData == null || postData === "") return out;
  const body = String(postData);
  const looksJson = /^\s*[{[]/.test(body);
  if (/json/.test(ct) || (!ct && looksJson)) {
    out.bodyType = "json";
    try {
      const obj = JSON.parse(body);
      const first = Array.isArray(obj) ? obj[0] : obj;
      if (first && typeof first === "object") out.keys = Object.keys(first).slice(0, 30).map(safeKey);
      // Nested key paths (depth <= 3), names only: amount / price / card fields.
      const paths = [];
      const walk = (o, pre, d) => { if (!o || typeof o !== "object" || d > 3 || paths.length >= 60) return; for (const k of Object.keys(o).slice(0, 40)) { const pth = pre ? pre + "." + k : k; paths.push(safeKey(pth)); walk(Array.isArray(o[k]) ? o[k][0] : o[k], pth, d + 1); } };
      walk(first, "", 1);
      out.paths = paths.slice(0, 60);
    } catch (e) { out.bodyType = "json-unparseable"; }
    return out;
  }
  if (/application\/x-www-form-urlencoded/.test(ct)) {
    out.bodyType = "form";
    try { out.keys = Array.from(new URLSearchParams(body).keys()).slice(0, 30).map(safeKey); } catch (e) {}
    return out;
  }
  if (/multipart\/form-data/.test(ct)) {
    out.bodyType = "multipart";
    const re = /content-disposition:[^\r\n]*?\bname="([^"\r\n]{1,100})"/gi;
    const keys = []; let m;
    while ((m = re.exec(body)) !== null && keys.length < 30) keys.push(safeKey(m[1]));
    out.keys = keys;
    return out;
  }
  out.bodyType = ct ? ct.split(";")[0].trim() : "unknown";
  return out;
}

function topLevelKeys(text) {
  try {
    let o = JSON.parse(text);
    if (Array.isArray(o)) o = o.find((x) => x && typeof x === "object" && !Array.isArray(x)) || null;
    if (o && typeof o === "object") {
      const keys = Object.keys(o);
      const collapsed = mapKeyCollapse(keys);
      return collapsed ? [collapsed] : keys.slice(0, 30).map(safeKey);
    }
  } catch (e) {}
  return [];
}

// The LAST sourceMappingURL reference wins (per the source map spec); earlier
// occurrences are often string literals inside tooling code. CSS uses the
// /*# sourceMappingURL=... */ form.
function findSourceMapRef(text, kind) {
  if (!text) return null;
  const re = /[#@]\s*sourceMappingURL=([^\s'"`]+)/g;
  let m, last = null;
  while ((m = re.exec(text)) !== null) last = m[1];
  if (!last) return null;
  if (kind === "css" || /\*\/$/.test(last)) last = last.replace(/\*\/$/, "");
  return last || null;
}

// Decode a data: URI (base64 or percent-encoded). Returns { ok, text, error }.
function decodeDataUri(uri, maxBytes) {
  const m = /^data:([^,]*?),(.*)$/s.exec(String(uri || ""));
  if (!m) return { ok: false, error: "not a data: URI" };
  const meta = m[1], payload = m[2];
  try {
    const buf = /;base64$/i.test(meta) ? Buffer.from(payload, "base64") : Buffer.from(decodeURIComponent(payload), "utf-8");
    if (maxBytes && buf.length > maxBytes) return { ok: false, error: "inline map exceeds " + maxBytes + " bytes" };
    return { ok: true, text: buf.toString("utf-8"), bytes: buf.length };
  } catch (e) {
    return { ok: false, error: "decode failed: " + e.message };
  }
}

function headerValue(headers, name) {
  if (!headers) return null;
  const want = name.toLowerCase();
  for (const k of Object.keys(headers)) if (k.toLowerCase() === want) return headers[k];
  return null;
}


// ID-keyed maps ({"<uid>": {...}, ...}) put user IDs, e-mails or dates into
// "key names". When at least 5 keys exist and at least 70% look like IDs,
// e-mails or dates, the map collapses to one value-free marker.
const ID_LIKE_KEY = /^(?:\d{3,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{20,}|[^@\s]+@[^@\s]+\.[a-z]{2,}|\d{4}-\d{2}-\d{2}(?:T[\d:.]+Z?)?)$/i;
function mapKeyCollapse(keys) {
  const ks = (keys || []).map(String);
  if (ks.length < 5) return null;
  const idLike = ks.filter((k) => ID_LIKE_KEY.test(k)).length;
  if (idLike / ks.length < 0.7) return null;
  const kind = ks.every((k) => /^\d+$/.test(k)) ? "int" : ks.some((k) => /@/.test(k)) ? "email" : ks.some((k) => /^\d{4}-\d{2}-\d{2}/.test(k)) ? "date" : "id";
  return "{map:" + kind + " keys=" + ks.length + "}";
}

module.exports = { mapKeyCollapse, extractPostKeys, topLevelKeys, findSourceMapRef, decodeDataUri, headerValue };
