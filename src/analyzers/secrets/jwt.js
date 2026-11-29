"use strict";

// Offline JWT / JWE analyzer. Runs where the raw token is (the body worker)
// and returns STRUCTURE only: algorithm, key id, issuer host, timing,
// claim names with types, values only for a short non-PII allowlist, flags.
// Never the subject, e-mail, names, the signature or the token itself.

const PII = new Set(["email", "phone_number", "phone", "name", "given_name", "family_name", "middle_name", "nickname", "address", "birthdate", "upn", "ip", "preferred_username", "picture"]);
const ENTITLE = /^(role|roles|plan|tier|premium|entitlements?|groups|permissions|scope|scp|subscription|subscription_status|access|features|products)$/i;
const VALUE_OK = new Set(["role", "token_use", "scope", "scp", "amr", "acr", "plan", "tier", "subscription_status", "typ", "azp_type", "aal"]);

function part(seg) {
  if (!seg || seg.length > 22000) return null;
  try { return JSON.parse(Buffer.from(seg, "base64url").toString("utf-8")); } catch (e) { return null; }
}
const host = (u) => { try { return new URL(String(u)).host; } catch (e) { return String(u).slice(0, 40).replace(/[^\w.-]/g, "_"); } };
const iso = (n) => (typeof n === "number" && Number.isFinite(n) ? new Date(n * 1000).toISOString() : null);
const typeOf = (v) => (Array.isArray(v) ? "array" : v === null ? "null" : typeof v);
const safeValue = (v) => {
  if (Array.isArray(v)) return v.slice(0, 6).map((x) => String(x).slice(0, 40)).filter((x) => /^[\w:./ -]{1,40}$/.test(x));
  const s = String(v); return /^[\w:./ ,-]{1,60}$/.test(s) ? s.slice(0, 60) : "(" + typeOf(v) + ", len " + s.length + ")";
};

function analyzeJwt(token, nowMs) {
  const parts = String(token).split(".");
  const now = (nowMs || Date.now()) / 1000;
  const header = part(parts[0]);
  if (!header || typeof header !== "object") return { ok: false, reason: "header not decodable" };
  const out = { ok: true, kind: parts.length === 5 ? "JWE" : "JWS", alg: header.alg != null ? String(header.alg).slice(0, 20) : null, typ: header.typ ? String(header.typ).slice(0, 20) : null,
    kid: header.kid ? String(header.kid).slice(0, 32) : null, jku: !!header.jku, x5u: !!header.x5u, jwk: !!header.jwk, enc: header.enc ? String(header.enc).slice(0, 20) : null, flags: [] };
  if (out.kind === "JWE") return out; // encrypted payload: header only
  const p = part(parts[1]);
  if (!p || typeof p !== "object") { out.payload = "not decodable"; return out; }
  out.issHost = p.iss ? host(p.iss) : null;
  out.aud = p.aud == null ? null : Array.isArray(p.aud) ? p.aud.slice(0, 5).map(host) : [host(p.aud)];
  out.exp = iso(p.exp); out.iat = iso(p.iat); out.nbf = iso(p.nbf);
  out.expired = typeof p.exp === "number" ? p.exp < now : null;
  out.lifetimeSec = typeof p.exp === "number" && typeof p.iat === "number" ? p.exp - p.iat : null;
  out.claims = Object.keys(p).slice(0, 60).map((k) => ({ name: String(k).slice(0, 60), type: typeOf(p[k]), len: typeof p[k] === "string" ? p[k].length : Array.isArray(p[k]) ? p[k].length : null }));
  out.values = {};
  for (const k of Object.keys(p)) if (VALUE_OK.has(k)) out.values[k] = safeValue(p[k]);
  out.pii = Object.keys(p).filter((k) => PII.has(k));
  out.entitlementClaims = Object.keys(p).filter((k) => ENTITLE.test(k));
  const sig = parts[2] || "";
  if (/^none$/i.test(out.alg || "") || !sig) out.flags.push("unsigned (alg:none or empty signature)");
  if (p.exp == null) out.flags.push("non-expiring (no exp)");
  if (out.lifetimeSec != null && out.lifetimeSec > 30 * 86400) out.flags.push("very long-lived (> 30 days)");
  else if (out.lifetimeSec != null && out.lifetimeSec > 86400) out.flags.push("long-lived (> 24 h)");
  if (out.pii.length) out.flags.push("PII claim(s) present: " + out.pii.join(", "));
  if (out.entitlementClaims.length) out.flags.push("entitlement claim(s): " + out.entitlementClaims.join(", "));
  if (/supabase/i.test(String(p.iss || "")) || (p.role && /^(anon|service_role|authenticated)$/.test(String(p.role)) && p.ref)) {
    out.supabaseRole = String(p.role || "");
    if (out.supabaseRole === "service_role") out.flags.push("Supabase service_role key (bypasses row-level security)");
    else if (out.supabaseRole === "anon") out.flags.push("Supabase anon key (public by design)");
  }
  return out;
}

module.exports = { analyzeJwt };
