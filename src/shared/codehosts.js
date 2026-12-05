"use strict";

// The site's own code hosts (pure; unit tested). Large apps serve their own
// JavaScript from a separate asset domain (claude.ai from
// assets-proxy.anthropic.com, many sites from a cloudfront / CDN name). A host
// counts as the site's own code host when the page's own scripts mostly come
// from it: at least 10 scripts and a quarter of all scripts the page loaded,
// and it is not a public CDN or a known vendor (payments, analytics, bot
// protection, CAPTCHAs, tag managers). Code hosts are only READ (code files,
// source maps, lazily loaded chunks; cookie-less); no data address on them
// is ever called by the tool.

const { registrableDomain } = require("../shared/psl");

// Public CDNs and vendors whose scripts are never "the site's own code".
const NOT_OWN = /(^|\.)(cdnjs\.cloudflare\.com|cloudflare\.com|cloudflareinsights\.com|jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|googleapis\.com|gstatic\.com|google\.com|googletagmanager\.com|google-analytics\.com|googlesyndication\.com|doubleclick\.net|youtube\.com|ytimg\.com|facebook\.net|facebook\.com|fbcdn\.net|twitter\.com|twimg\.com|linkedin\.com|licdn\.com|code\.jquery\.com|skypack\.dev|esm\.sh|esm\.run|polyfill\.io|stripe\.com|stripecdn\.com|stripe\.network|paypal\.com|paypalobjects\.com|braintreegateway\.com|adyen\.com|klarna\.com|paddle\.com|chargebee\.com|recurly\.com|hcaptcha\.com|recaptcha\.net|arkoselabs\.com|funcaptcha\.com|px-cloud\.net|px-cdn\.net|perimeterx\.net|datadome\.co|captcha-delivery\.com|kasada\.io|segment\.com|segment\.io|cdn\.segment\.com|sentry-cdn\.com|sentry\.io|datadoghq-browser-agent\.com|datadoghq\.com|newrelic\.com|nr-data\.net|intercom\.io|intercomcdn\.com|hotjar\.com|fullstory\.com|mixpanel\.com|amplitude\.com|heap\.io|optimizely\.com|growthbook\.io|launchdarkly\.com|statsig\.com|onetrust\.com|cookielaw\.org|cookiebot\.com|didomi\.io|usercentrics\.eu|tinypass\.com|piano\.io|zephr\.com|poool\.fr|cxense\.com|chartbeat\.com|parsely\.com|outbrain\.com|taboola\.com)$/i;

const isScript = (r) => r && (r.resourceType === "script" || /javascript|ecmascript/i.test(String(r.mimeType || "")));
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return null; } };

// requests: one or more passes' request records -> [{ host, scripts, share }]
function detectCodeHosts(requests, targetHost, opts) {
  const o = Object.assign({ minScripts: 10, minShare: 0.25 }, opts || {});
  const th = String(targetHost || "").replace(/:\d+$/, "").toLowerCase();
  const reg = registrableDomain(th);
  const byHost = new Map();
  let total = 0, own = 0;
  for (const r of requests || []) {
    if (!isScript(r)) continue;
    const h = hostOf(r.url);
    if (!h) continue;
    total++;
    if (h === th || registrableDomain(h) === reg) { own++; continue; }
    byHost.set(h, (byHost.get(h) || 0) + 1);
  }
  const out = [];
  for (const [host, n] of byHost) {
    if (NOT_OWN.test(host)) continue;
    const share = total ? n / total : 0;
    // A host that clearly carries the page's code, or the only real code
    // host of a page that serves no script from its own domain.
    if ((n >= o.minScripts && share >= o.minShare) || (own === 0 && n >= 5 && share >= 0.5)) out.push({ host, scripts: n, share: Math.round(share * 100) / 100 });
  }
  return out.sort((a, b) => b.scripts - a.scripts).slice(0, 5);
}

// Hosts that count as the site's own for code analysis: the operator's
// declared extra hosts plus the detected code hosts of the scan.
function ownHostsOf(bundle) {
  const sc = (bundle && bundle.scan) || {};
  const extra = (sc.config && sc.config.scope && sc.config.scope.extraFirstPartyHosts) || [];
  // Scans from before code-host detection carry no list: detect it from
  // the recorded requests (the same rule the scan uses).
  let list = sc.codeHosts;
  if (!Array.isArray(list)) {
    let th = null; try { th = new URL(sc.target).hostname; } catch (e) { th = null; }
    list = th ? detectCodeHosts(((bundle && bundle.passes) || []).filter((p) => !/^leak-/.test(p.label || "")).flatMap((p) => (p.evidence && p.evidence.requests) || []), th) : [];
  }
  const code = list.map((x) => (typeof x === "string" ? x : x.host));
  return Array.from(new Set(extra.concat(code).map((h) => String(h).toLowerCase())));
}

module.exports = { detectCodeHosts, ownHostsOf, NOT_OWN };
