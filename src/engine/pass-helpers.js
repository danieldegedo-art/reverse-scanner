"use strict";

// Pure helpers of the capture pass (v3 M9 split of src/engine/pass.js): URL
// and header signals, storage value reduction, secret-scan gating, in-page
// probe sources. No Electron, no capture state - unit-testable.

const { redactUrl } = require("../redact/mask");

const SECRET_PARAM_NAME = /(key|token|secret|password|passwd|sig|signature|access|code|auth|session|jwt|credential)/i;
const MAX_URL_SCAN = 64 * 1024;

function urlNeedsSecretScan(raw) {
  const s = String(raw || "");
  if (!s || /^(data|blob|about|chrome|devtools):/i.test(s)) return false;
  if (s.length > MAX_URL_SCAN) return true; // scanned in the worker (bounded), never here
  let u; try { u = new URL(s); } catch (e) { return false; }
  for (const k of u.searchParams.keys()) if (SECRET_PARAM_NAME.test(k)) return true;
  if (u.hash && u.hash.indexOf("=") > 0) return true;
  return /%[0-9A-Fa-f]{2}/.test(u.pathname + u.search);
}

// Storage key of a frame: Storage.getStorageKey (current CDP) with the
// deprecated Storage.getStorageKeyForFrame as a fallback (older Chromium).
async function storageKeyOf(mux, frameId, timeoutMs) {
  const r = await mux.send("Storage.getStorageKey", { frameId }, { timeoutMs });
  if (r && r.storageKey) return r;
  return mux.send("Storage.getStorageKeyForFrame", { frameId }, { timeoutMs });
}

function safeKeyName(k) { return require("../redact/mask").safeKey(String(k == null ? "" : k).slice(0, 200)); }

function reduceValue(base, value) {
  const { valueShape } = require("../redact/mask");
  const { fingerprint } = require("../analyzers/secrets/patterns");
  const v = value == null ? "" : String(value);
  const shape = valueShape(v);
  const out = Object.assign({}, base, { length: v.length, shape, fp: fingerprint("storage|" + v) });
  // Numbers stay readable only when they look like counters (meters across
  // loads): at most 4 digits, or a counter-named key. Longer numbers are IDs
  // or phone numbers.
  const name = String(base.key || base.name || "");
  if (shape === "number" && (v.replace(/^-/, "").length <= 4 || (/(count|counter|views?|visits?|meter|remaining|left|limit|quota|articles?|reads?|clicks?|page|step|level|attempts?)/i.test(name) && v.length <= 9))) out.num = Number(v);
  else if (shape === "boolean") out.bool = /^true$/i.test(v);
  return out;
}

// Security / privacy signals that need RAW request URLs (computed before
// redaction; only enums, booleans, hosts and counts are kept):
//   consent   Google Consent Mode gcs / gcd values
//   oauth     authorize-request shape (response_type, PKCE method, state, nonce, redirect host)
//   redirects off-site absolute values of return / redirect parameters
//   pixelPii  e-mail / sha256-hex values sent to third-party hosts (counts)
//   referer   a token-bearing Referer sent to a third-party host
const REDIRECT_PARAM = /^(success_url|cancel_url|return_url|returnurl|return_to|returnto|redirect|redirect_uri|redirect_url|redirecturl|next|continue|callback|goto|dest|destination|target|back_url)$/i;

function urlSignals(raw, headers, target) {
  let u; try { u = new URL(raw); } catch (e) { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  const { registrableDomain } = require("../shared/psl");
  const treg = target ? registrableDomain(target.hostname) : null;
  const thirdParty = treg && registrableDomain(u.hostname) !== treg;
  const out = {};
  const q = u.searchParams;
  if (/(google-analytics\.com|analytics\.google\.com|googletagmanager\.com|doubleclick\.net|google\.[a-z.]+\/(pagead|ccm))/.test(u.hostname + u.pathname) && (q.has("gcs") || q.has("gcd"))) {
    out.consent = { host: u.hostname, gcs: /^G[0-9]{3}$/.test(q.get("gcs") || "") ? q.get("gcs") : null, gcd: /^[0-9a-z]{1,24}$/i.test(q.get("gcd") || "") ? q.get("gcd") : null };
  }
  if (/(\/authorize|\/oauth2?\/(v\d+\/)?auth|\/connect\/authorize|\/protocol\/openid-connect\/auth|\/o\/oauth2)/i.test(u.pathname) && (q.has("response_type") || q.has("client_id"))) {
    const rt = String(q.get("response_type") || "");
    let rh = null; try { rh = q.get("redirect_uri") ? new URL(q.get("redirect_uri")).host : null; } catch (e) {}
    out.oauth = { host: u.hostname, path: u.pathname.slice(0, 80), responseType: /^[a-z_ ]{1,40}$/.test(rt) ? rt : rt ? "(other)" : null, pkce: q.has("code_challenge"), pkceMethod: /^(S256|plain)$/i.test(q.get("code_challenge_method") || "") ? q.get("code_challenge_method") : q.has("code_challenge") ? "plain (default)" : null, state: q.has("state"), nonce: q.has("nonce"), redirectHost: rh, scopeOpenid: /\bopenid\b/.test(q.get("scope") || "") };
  }
  const redirects = [];
  for (const [k, v] of q) {
    if (!REDIRECT_PARAM.test(k) || !/^(https?:)?\/\//i.test(v)) continue;
    let h = null; try { h = new URL(v, "https://x.invalid").hostname; } catch (e) {}
    if (h && treg && registrableDomain(h) !== treg && registrableDomain(h) !== registrableDomain(u.hostname)) redirects.push({ param: k.slice(0, 40), host: h });
  }
  if (redirects.length) out.redirects = redirects.slice(0, 5);
  if (thirdParty) {
    let email = 0, hex = 0;
    for (const [, v] of q) { let d = v; try { d = decodeURIComponent(v); } catch (e) {} if (/^[^@\s]{1,64}@[^@\s]{1,253}\.[a-z]{2,24}$/i.test(d)) email++; else if (/^[0-9a-f]{64}$/i.test(d)) hex++; }
    if (email || hex) out.pixelPii = { host: u.hostname, email, sha256Hex: hex };
    const ref = headers.Referer || headers.referer;
    if (ref && /[?&#](token|code|session|sid|key|sig|auth|access_token|id_token)=/i.test(ref)) out.refererToken = { host: u.hostname };
  }
  if (q.has("callback") || q.has("jsonp")) out.jsonpParam = true;
  const az = headers.Authorization || headers.authorization;
  if (az) { const sch = /^\s*([A-Za-z-]{2,20})\s/.exec(String(az)); out.authScheme = sch && /^(Bearer|Basic|Token|Digest|Negotiate|NTLM|ApiKey|DPoP|AWS4-HMAC-SHA256|HMAC|MAC)$/i.test(sch[1]) ? sch[1] : "(other)"; }
  let urlEmail = 0; for (const [, v] of q) { let dd = v; try { dd = decodeURIComponent(v); } catch (e) {} if (/^[^@\s]{1,64}@[^@\s]{1,253}\.[a-z]{2,24}$/i.test(dd)) urlEmail++; }
  if (urlEmail) out.urlEmail = urlEmail;
  return Object.keys(out).length ? out : null;
}

// Static-analysis results are journaled with chunk paths redacted (endpoints
// are redacted in the worker already).
function redactStatic(st) {
  if (!st || !st.manifest) return st;
  const { redactRef } = require("../analyzers/js/extractors");
  const m = Object.assign({}, st.manifest, { chunks: (st.manifest.chunks || []).slice(0, 200).map((c) => redactRef(c)), chunkCount: (st.manifest.chunks || []).length, manifests: (st.manifest.manifests || []).map((c) => redactRef(c)) });
  return Object.assign({}, st, { manifest: m });
}

function libraryProbeSource() {
  const probes = require("../analyzers/js/retire").funcProbes();
  return "(() => { const out = []; for (const p of " + JSON.stringify(probes) + ") { try { let v = window; for (const k of p.path.split('.')) { if (v == null) break; v = v[k]; } if (typeof v === 'string' && /^[0-9][0-9a-z._-]{0,30}$/i.test(v)) out.push({ lib: p.lib, path: p.path, version: v }); } catch (e) {} } return out; })()\n//# sourceURL=__rs_scanner__/lib-probe.js";
}

// Key names of a JSON WebSocket / SSE payload (names only, through safeKey).
// Arrays use their first plain-object element (Phoenix v2 frames are
// ["join","ref","topic","event",{...}]); ID-keyed maps collapse to "{map}".
function jsonKeys(s) {
  const { safeKey } = require("../redact/mask");
  const { mapKeyCollapse } = require("../shared/capture-helpers");
  let o; try { o = JSON.parse(s); } catch (e) { return []; }
  if (Array.isArray(o)) o = o.find((x) => x && typeof x === "object" && !Array.isArray(x)) || null;
  if (!o || typeof o !== "object") return [];
  const keys = Object.keys(o);
  const collapsed = mapKeyCollapse(keys);
  if (collapsed) return [collapsed];
  return keys.slice(0, 20).map((k) => safeKey(String(k).slice(0, 60)));
}

module.exports = { urlNeedsSecretScan, storageKeyOf, safeKeyName, reduceValue, urlSignals, redactStatic, libraryProbeSource, jsonKeys, SECRET_PARAM_NAME, MAX_URL_SCAN };
