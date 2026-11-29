"use strict";

// Pure parsers for the opt-in public metadata files (no Electron). Only
// parsed facts are kept: counts, field presence, dates, supported OAuth
// response types / PKCE methods.

const FILES = [
  { path: "/robots.txt", kind: "robots" },
  { path: "/.well-known/security.txt", kind: "security.txt" },
  { path: "/.well-known/openid-configuration", kind: "openid-configuration" },
  { path: "/humans.txt", kind: "humans.txt" },
  { path: "/ads.txt", kind: "ads.txt" },
  { path: "/.well-known/apple-app-site-association", kind: "apple-app-site-association" },
  { path: "/.well-known/assetlinks.json", kind: "assetlinks.json" },
  { path: "/.well-known/gpc.json", kind: "gpc.json" },
];

function parse(kind, body, status) {
  const out = { present: status >= 200 && status < 300 && body.length > 0 };
  if (!out.present) return out;
  if (kind === "robots") {
    out.disallow = (body.match(/^\s*disallow\s*:\s*\S/gim) || []).length;
    out.allow = (body.match(/^\s*allow\s*:\s*\S/gim) || []).length;
    out.sitemaps = (body.match(/^\s*sitemap\s*:/gim) || []).length;
    out.userAgents = (body.match(/^\s*user-agent\s*:/gim) || []).length;
    out.disallowsAll = /^\s*user-agent\s*:\s*\*\s*$[\s\S]{0,200}?^\s*disallow\s*:\s*\/\s*$/im.test(body);
    out.interesting = Array.from(new Set((body.match(/^\s*disallow\s*:\s*(\S{1,120})/gim) || []).map((l) => l.replace(/^\s*disallow\s*:\s*/i, "")).filter((p) => /(admin|internal|api|private|staff|debug|backup|test|premium|paywall|subscri)/i.test(p)))).slice(0, 15);
  } else if (kind === "security.txt") {
    out.contact = /^\s*contact\s*:/im.test(body);
    const ex = /^\s*expires\s*:\s*(.+)$/im.exec(body);
    out.expires = ex ? ex[1].trim().slice(0, 40) : null;
    const t = ex ? Date.parse(ex[1].trim()) : NaN;
    out.expired = Number.isFinite(t) ? t < Date.now() : null;
    out.signed = /BEGIN PGP SIGNED MESSAGE/.test(body);
    out.policy = /^\s*policy\s*:/im.test(body);
  } else if (kind === "openid-configuration") {
    try {
      const j = JSON.parse(body);
      out.issuerHost = (() => { try { return new URL(j.issuer).host; } catch (e) { return null; } })();
      out.responseTypes = (j.response_types_supported || []).slice(0, 12).map(String);
      out.pkceMethods = (j.code_challenge_methods_supported || []).slice(0, 6).map(String);
      out.grantTypes = (j.grant_types_supported || []).slice(0, 12).map(String);
      out.implicit = out.responseTypes.some((r) => /\btoken\b/.test(r));
      out.noS256 = !out.pkceMethods.includes("S256");
    } catch (e) { out.parseError = true; }
  } else if (kind === "ads.txt") {
    out.lines = (body.match(/^[^#\s][^\n]{3,}$/gm) || []).length;
  } else if (/json$/.test(kind) || kind === "apple-app-site-association") {
    try { const j = JSON.parse(body); out.keys = Object.keys(Array.isArray(j) ? (j[0] || {}) : j).slice(0, 10); if (kind === "gpc.json") out.gpc = j.gpc === true; } catch (e) { out.parseError = true; }
  }
  return out;
}

module.exports = { FILES, parse };
