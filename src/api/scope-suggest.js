"use strict";

// Cross-domain first-party API hosts (v3 M9 scope lock). Some targets serve
// their API from another registrable domain (shop.test -> shopapi.io). The
// scope is never widened automatically: hosts with page-made evidence that
// they belong to the target are SUGGESTED, with the signals, and the
// operator decides (Scope settings). Pure.
//
// Signals (all from requests the page itself made):
//   credentialed-cors  the host answers the target's origin with
//                      Access-Control-Allow-Origin = that origin and
//                      Access-Control-Allow-Credentials: true          strong
//   session-auth       the page sent it an Authorization header or
//                      cookies in a session state                       medium
//   name-affinity      its registrable domain contains the target's
//                      brand label (>= 4 characters)                    weak
//   code-reference     first-party code references the host             medium
// A host is suggested with one strong signal, or two others.

const { registrableDomain } = require("../shared/psl");

// Well-known third-party services: never suggested.
const KNOWN_THIRD_PARTY = new Set(["google-analytics.com", "googletagmanager.com", "google.com", "googleapis.com", "gstatic.com", "doubleclick.net", "facebook.com", "facebook.net", "stripe.com", "stripe.network", "paypal.com", "segment.io", "segment.com", "sentry.io", "datadoghq.com", "datadoghq.eu", "newrelic.com", "nr-data.net", "hotjar.com", "intercom.io", "auth0.com", "okta.com", "cloudflare.com", "cloudflareinsights.com", "amplitude.com", "mixpanel.com", "launchdarkly.com", "statsig.com", "optimizely.com", "posthog.com", "algolia.net", "algolianet.com", "twitter.com", "linkedin.com", "tiktok.com", "hubspot.com", "zendesk.com", "recaptcha.net", "hcaptcha.com", "piano.io", "tinypass.com"]);

function brandOf(reg) { const l = String(reg || "").split(".")[0]; return l && l.length >= 4 ? l.toLowerCase() : null; }

// samples: from src/analyzers/api.js sampleOf; target: URL; codeHosts: Set of
// hosts referenced in first-party code; isFirstParty(host) -> bool.
function suggestFirstParty(samples, target, codeHosts, isFirstParty) {
  if (!target) return [];
  const treg = registrableDomain(target.hostname), brand = brandOf(treg);
  const origin = target.origin.toLowerCase();
  const by = new Map();
  for (const s of samples || []) {
    const host = s.host.replace(/:\d+$/, "");
    if (isFirstParty(host)) continue;
    const reg = registrableDomain(host) || host;
    if (reg === treg || KNOWN_THIRD_PARTY.has(reg)) continue;
    const x = by.get(host) || { host, registrableDomain: reg, count: 0, signals: new Set() };
    x.count++;
    const h = s.respHeaders || {};
    if (String(h["access-control-allow-origin"] || "").toLowerCase() === origin && /^true$/i.test(String(h["access-control-allow-credentials"] || ""))) x.signals.add("credentialed-cors");
    if (s.authScheme || (s.state && s.state !== "guest" && (s.cookiesSent || []).length)) x.signals.add("session-auth");
    by.set(host, x);
  }
  for (const h of codeHosts || []) { const x = by.get(h); if (x) x.signals.add("code-reference"); }
  for (const x of by.values()) if (brand && x.registrableDomain.split(".")[0].includes(brand)) x.signals.add("name-affinity");
  const out = [];
  for (const x of by.values()) {
    const sig = Array.from(x.signals).sort();
    const strong = sig.includes("credentialed-cors");
    if (!(strong || sig.length >= 2)) continue;
    out.push({ host: x.host, registrableDomain: x.registrableDomain, count: x.count, signals: sig, strength: strong && sig.length >= 2 ? "strong" : strong || sig.length >= 3 ? "medium" : "weak", note: "suggested only: not added to the scope; add it under Scope if it belongs to the target" });
  }
  return out.sort((a, b) => b.signals.length - a.signals.length || b.count - a.count || a.host.localeCompare(b.host)).slice(0, 20);
}

module.exports = { suggestFirstParty, KNOWN_THIRD_PARTY };
