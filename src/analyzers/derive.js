"use strict";

// Shared, pure derivations over captured evidence: first/third-party
// classification, third-party catalog, payment-flow stage labelling, API
// endpoint grouping. Used by the analyzers and the report renderers so both
// always agree.

const { registrableDomain } = require("../shared/psl");
const { redactUrl } = require("../redact/mask");

// Registrable domain (eTLD+1) from the Public Suffix List. Kept under the v1
// name for compatibility.
function regDomain(host) { return registrableDomain(host); }

const THIRD_PARTY_CATALOG = [
  [/(^|\.)stripe\.com$|(^|\.)stripe\.network$/i, "Stripe (payments)"],
  [/(^|\.)paypal\.com$|(^|\.)paypalobjects\.com$/i, "PayPal (payments)"],
  [/(^|\.)braintreegateway\.com$|(^|\.)braintree-api\.com$/i, "Braintree (payments)"],
  [/(^|\.)adyen\.com$|(^|\.)adyenpayments\.com$/i, "Adyen (payments)"],
  [/(^|\.)checkout\.com$/i, "Checkout.com (payments)"],
  [/(^|\.)paddle\.com$/i, "Paddle (payments)"],
  [/(^|\.)chargebee\.com$/i, "Chargebee (billing)"],
  [/(^|\.)recurly\.com$/i, "Recurly (billing)"],
  [/(^|\.)zuora\.com$/i, "Zuora (billing)"],
  [/(^|\.)cybersource\.com$/i, "CyberSource (payments)"],
  [/(^|\.)squareup\.com$|(^|\.)squarecdn\.com$/i, "Square (payments)"],
  [/(^|\.)klarna\.com$/i, "Klarna (payments)"],
  [/(^|\.)apple-pay-gateway\.apple\.com$|(^|\.)applepay\.cdn-apple\.com$/i, "Apple Pay (payments)"],
  [/(^|\.)pay\.google\.com$/i, "Google Pay (payments)"],
  [/piano\.io$|tinypass\.com$/i, "Piano/Tinypass (paywall)"],
  [/zephr\.com$/i, "Zephr (paywall)"],
  [/poool\.|getpoool/i, "Poool (paywall)"],
  [/memberful\.com$/i, "Memberful (membership)"],
  [/(^|\.)google-analytics\.com$|(^|\.)googletagmanager\.com$|(^|\.)analytics\.google\.com$/i, "Google Analytics / GTM"],
  [/(^|\.)doubleclick\.net$|(^|\.)googlesyndication\.com$|(^|\.)googleadservices\.com$|(^|\.)g\.doubleclick/i, "Google Ads / DoubleClick"],
  [/(^|\.)facebook\.(com|net)$|(^|\.)fbcdn\.net$/i, "Facebook / Meta"],
  [/(^|\.)segment\.(com|io)$/i, "Segment (analytics)"],
  [/(^|\.)amplitude\.com$/i, "Amplitude (analytics)"],
  [/(^|\.)mixpanel\.com$/i, "Mixpanel (analytics)"],
  [/(^|\.)posthog\.com$|(^|\.)i\.posthog\.com$/i, "PostHog (analytics)"],
  [/(^|\.)plausible\.io$|(^|\.)matomo\.cloud$|(^|\.)heapanalytics\.com$|(^|\.)chartbeat\.(com|net)$|(^|\.)parsely\.com$|(^|\.)parse\.ly$|(^|\.)scorecardresearch\.com$|(^|\.)quantserve\.com$/i, "Web analytics"],
  [/(^|\.)fullstory\.com$|(^|\.)clarity\.ms$|(^|\.)logrocket\.(com|io)$|(^|\.)hotjar\.com$|(^|\.)mouseflow\.com$/i, "Session replay / heatmaps (analytics)"],
  [/(^|\.)taboola\.com$|(^|\.)outbrain\.com$|(^|\.)criteo\.(com|net)$|(^|\.)adnxs\.com$|(^|\.)pubmatic\.com$|(^|\.)rubiconproject\.com$|(^|\.)amazon-adsystem\.com$|(^|\.)bing\.com$|(^|\.)tiktok\.com$|(^|\.)ads-twitter\.com$|(^|\.)linkedin\.com$|(^|\.)licdn\.com$|(^|\.)pinterest\.com$|(^|\.)snapchat\.com$/i, "Advertising / social pixels (analytics)"],
  [/(^|\.)sentry\.io$|(^|\.)ingest\.sentry/i, "Sentry (error tracking)"],
  [/(^|\.)datadoghq\.com$|(^|\.)nr-data\.net$|(^|\.)newrelic\.com$/i, "Monitoring (analytics)"],
  [/(^|\.)jsdelivr\.net$|(^|\.)unpkg\.com$|(^|\.)cdnjs\.cloudflare\.com$/i, "Public JS CDN"],
  [/(^|\.)cloudflare(insights)?\.com$|cdn-cgi/i, "Cloudflare"],
  [/(^|\.)cloudfront\.net$/i, "AWS CloudFront (CDN)"],
  [/(^|\.)akamai(hd|zed)?\.net$/i, "Akamai (CDN)"],
  [/(^|\.)gstatic\.com$|(^|\.)googleapis\.com$/i, "Google static/APIs"],
  [/(^|\.)auth0\.com$/i, "Auth0 (identity)"],
  [/(^|\.)okta\.com$/i, "Okta (identity)"],
  [/(^|\.)firebaseio\.com$|(^|\.)firebaseapp\.com$/i, "Firebase"],
  [/(^|\.)intercom\.(io|com)$/i, "Intercom"],
];

function classifyThirdParty(host) {
  for (const [re, name] of THIRD_PARTY_CATALOG) if (re.test(host)) return name;
  return null;
}

function parseUrl(u) { try { return new URL(u); } catch (e) { return null; } }
const ru = (u) => redactUrl(u);
// host + redacted path, no query (for endpoint maps)
function hostPath(u) {
  const r = parseUrl(redactUrl(u.href || u));
  return r ? r.host + r.pathname : String(u);
}

// --- Payment / billing flow classification (observed-evidence only) ---------
// Hosts of known payment/billing providers (flag provider interaction).
const PAYMENT_HOST = /(^|\.)(stripe|paypal|paypalobjects|braintreegateway|braintree-api|paddle|adyen|adyenpayments|checkout\.com|recurly|chargebee|razorpay|squareup|klarna|afterpay|mollie|gocardless|lemonsqueezy|fastspring|2checkout|authorize\.net|zuora|cybersource|apple-pay-gateway)(\.|$)|(^|\.)buy\.tinypass\.com$|(^|\.)buy(-eu|-au|-ap)?\.piano\.io$|(^|\.)pay\.google\.com$/i;
// Third-party categories that are NOT payment and only add noise to the map.
const PAY_NOISE = /analytics|GTM|Ads|DoubleClick|Facebook|Segment|Amplitude|Mixpanel|Sentry|Monitoring|Cloudflare|CloudFront|Akamai|CDN|Intercom|static/i;
// Request types that can carry a payment/billing step. Scripts, styles, fonts,
// images, media and favicons never get a stage label.
const PAY_RESOURCE_TYPES = /^(xhr|fetch|document|websocket|eventsource)$/;
// Paths that are analytics beacons even on unknown hosts.
const ANALYTICS_PATH = /(^|\/)(collect|track|tracking|analytics|beacon|pixel|events?|batch|capture|e|t|i|log|rum)(\/|$|\.)/i;
// Lifecycle stages, matched on WHOLE tokens of host + path + observed names.
const PAYMENT_STAGES = [
  ["catalog / pricing", ["pricing", "price", "prices", "plan", "plans", "product", "products", "catalog", "tier", "tiers", "offer", "offers", "quote", "sku", "amount", "currency"], []],
  ["checkout / session", ["checkout", "cart", "basket", "purchase", "order", "orders"], ["create payment", "create checkout", "payment sheet", "checkout session"]],
  ["payment / charge", ["charge", "charges", "capture", "confirm", "pay", "transaction", "transactions", "tokenize"], ["payment intent", "payment intents", "setup intent", "setup intents", "payment method", "payment methods"]],
  ["subscription / billing", ["subscription", "subscriptions", "subscribe", "billing", "invoice", "invoices", "recurring", "renew", "renewal", "dunning", "wallet"], []],
  ["entitlement / access", ["entitlement", "entitlements", "entitle", "entitled", "unlock", "grant", "license", "licence", "membership", "premium", "paywall", "meter"], ["feature flag", "feature flags"]],
  ["webhook / callback", ["webhook", "webhooks", "callback", "ipn", "notify", "fulfil", "fulfill", "fulfillment", "fulfilment"], []],
  ["identity / customer", ["customer", "customers", "account", "me", "user", "profile", "identity", "whoami"], []],
];
const PAYMENT_RELEVANT_STAGES = new Set(PAYMENT_STAGES.slice(0, 6).map((s) => s[0]));
// Param / response key names worth listing as flow identifiers.
const PAYFLOW_ID_RE = /(token|secret|nonce|signature|\bsig\b|session|intent|customer|subscription|\bsub\b|\bprice\b|\bplan\b|product|\bprod\b|\border\b|invoice|charge|payment|idempotenc|coupon|promo|\bamount\b|currency|quantity|\bqty\b|entitlement|checkout|setup|publishable|client[_-]?secret|_id\b|\bid\b)/i;

function tokensOf(text) {
  return String(text || "").replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

function payStages(url, extra) {
  const u = parseUrl(url); if (!u) return [];
  const toks = tokensOf(u.hostname.split(".").slice(0, -1).join(" ") + " " + u.pathname + " " + (extra || ""));
  const set = new Set(toks);
  const joined = " " + toks.join(" ") + " ";
  const out = [];
  for (const [name, words, phrases] of PAYMENT_STAGES) {
    if (words.some((w) => set.has(w)) || phrases.some((p) => joined.indexOf(" " + p + " ") !== -1)) out.push(name);
  }
  return out;
}

// Classify one request for the payment map. Returns null when irrelevant.
function payClassify(r) {
  const u = parseUrl(r.url); if (!u) return null;
  const provider = PAYMENT_HOST.test(u.hostname);
  const cat = classifyThirdParty(u.hostname);
  if (!provider && cat && PAY_NOISE.test(cat)) return null;
  if (!PAY_RESOURCE_TYPES.test(r.resourceType || "")) return null;
  if (!provider && ANALYTICS_PATH.test(u.pathname)) return null;
  const qp = []; try { u.searchParams.forEach((_, k) => qp.push(k)); } catch (e) {}
  const names = (r.postKeys || []).concat(r.respSampleKeys || [], qp);
  const stages = payStages(r.url, names.join(" "));
  const relevant = stages.some((s) => PAYMENT_RELEVANT_STAGES.has(s));
  if (!relevant && !provider) return null;
  return { r, u, provider, cat, stages: stages.length ? stages : ["provider (unclassified)"], qp, names };
}


// First-party test against a target host (registrable domain, port ignored).
// Accepts a host or a URL, plus operator-declared extra first-party hosts.
function makeFirstParty(targetHost, extraHosts) {
  let th = String(targetHost || "");
  if (/^[a-z]+:\/\//i.test(th)) { try { th = new URL(th).hostname; } catch (e) {} }
  th = th.replace(/:\d+$/, "");
  const reg = regDomain(th);
  const extra = new Set((extraHosts || []).map((h) => String(h).toLowerCase()));
  return (host) => { const h = String(host || "").replace(/:\d+$/, "").toLowerCase(); return !!h && (h === th || regDomain(h) === reg || extra.has(h)); };
}

// API/data endpoints grouped by method + host + redacted path. Requests may
// carry `__pass` (the pass label): each endpoint then lists every pass that
// called it, so calls seen only by the guest, a second session or a crawl
// page are not lost.
function apiEndpoints(net, firstParty) {
  const epMap = new Map();
  (net || []).forEach((r) => {
    const u = parseUrl(r.url); if (!u) return;
    // One canonical identity (src/model/ids.js): /users/1 and /users/2 are one endpoint.
    const hp = u.host + require("../model/ids").templatePath(parseUrl(redactUrl(u.href)).pathname);
    // GraphQL operation identity (v3 M4, B4): one row per operation name.
    const op = require("./protocols").operationOf(r);
    const key = (r.method || "GET") + " " + hp + (op ? "#" + op : "");
    let e = epMap.get(key);
    if (!e) { e = { method: r.method || "GET", hp: hp + (op ? "#" + op : ""), op, path: u.pathname, id: require("../model/ids").endpointId(r.method || "GET", u.href), count: 0, statuses: new Set(), types: new Set(), params: new Set(), resourceTypes: new Set(), firstParty: firstParty(u.hostname), requestIds: [], refs: [], passes: new Set(), backstopOnly: null }; epMap.set(key, e); }
    e.count++;
    if (e.requestIds.length < 5) e.requestIds.push(r.requestId);
    if (r.__pass) { e.passes.add(r.__pass); if (e.refs.length < 5) e.refs.push({ pass: r.__pass, id: r.requestId }); }
    e.backstopOnly = (e.backstopOnly !== false) && r.source === "webRequest-backstop";
    if (r.status) e.statuses.add(r.status);
    if (r.mimeType) e.types.add(r.mimeType);
    if (r.resourceType) e.resourceTypes.add(r.resourceType);
    u.searchParams.forEach((_, k) => e.params.add(k));
    (r.postKeys || []).forEach((k) => e.params.add(k));
  });
  return Array.from(epMap.values())
    .filter((e) => Array.from(e.resourceTypes).some((t) => /^(xhr|fetch|websocket|eventsource)$/i.test(t)) || /\/api\/|\/v\d+\/|\.json($|\?)|graphql/i.test(e.path) && !Array.from(e.resourceTypes).every((t) => /^(script|stylesheet|image|font|media)$/.test(t)))
    .sort((a, b) => b.count - a.count);
}

function hostCounts(net) {
  const hosts = new Map();
  (net || []).forEach((r) => { const h = (parseUrl(r.url) || {}).host; if (h) hosts.set(h, (hosts.get(h) || 0) + 1); });
  return hosts;
}

function isFalseLike(v) { return v === false || String(v).toLowerCase() === "false"; }

module.exports = {
  regDomain, classifyThirdParty, parseUrl, hostPath, tokensOf, payStages, payClassify, makeFirstParty, apiEndpoints, hostCounts, isFalseLike,
  THIRD_PARTY_CATALOG, PAYMENT_HOST, PAYMENT_STAGES, PAYFLOW_ID_RE,
};
