"use strict";

// Report builder. Pure: takes the collected scan `data` and returns the
// structured .txt report as a string. No conclusion is emitted unless the
// underlying evidence is present in `data` (nothing is hardcoded or invented).
// Every URL is printed through redactUrl(); a capture step that failed or was
// capped is reported as NOT CAPTURED (reason), never as "none found".

const { registrableDomain } = require("./psl");
const { redactUrl } = require("./redact");

const SEV_LABEL = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };

function pad(s, n) { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); }
function line(ch) { return (ch || "=").repeat(78); }
function h1(t) { return line("=") + "\n" + t + "\n" + line("="); }
function h2(t) { return "\n" + t + "\n" + line("-"); }
function bullet(s) { return "  - " + s; }
function kv(k, v) { return "  " + pad(k + ":", 26) + (v == null ? "(unknown)" : v); }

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
  [/(^|\.)cloudflare(insights)?\.com$|cdn-cgi/i, "Cloudflare"],
  [/(^|\.)cloudfront\.net$/i, "AWS CloudFront (CDN)"],
  [/(^|\.)akamai(hd|zed)?\.net$/i, "Akamai (CDN)"],
  [/(^|\.)jsdelivr\.net$|(^|\.)unpkg\.com$|(^|\.)cdnjs\.cloudflare\.com$/i, "Public JS CDN"],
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

// Coverage helpers ----------------------------------------------------------
function stepOf(data, pass, name) {
  const cov = (data.coverage || []).find((c) => c.pass === pass);
  return cov && cov.steps ? cov.steps[name] : null;
}
function stepText(st) {
  if (!st) return "not run";
  const extra = Object.keys(st).filter((k) => k !== "status").map((k) => k + "=" + st[k]).join(", ");
  return st.status + (extra ? " (" + extra + ")" : "");
}
function notCaptured(reason) { return "  NOT CAPTURED (" + reason + ") - absence of findings here is NOT evidence of absence."; }

function isFalseLike(v) { return v === false || String(v).toLowerCase() === "false"; }

function buildReport(data) {
  const L = [];
  const push = (s) => L.push(s == null ? "" : s);
  const meta = data.meta || {};
  const scan = data.scan || {};
  const auth = data.auth || {};
  const guest = data.guest || {};
  const net = Array.isArray(data.network) ? data.network : [];
  const secrets = Array.isArray(data.secrets) ? data.secrets : [];
  const targetUrl = scan.targetUrl || auth.requestedUrl || "(unknown)";
  const targetHost = (parseUrl(targetUrl) || {}).hostname || "";
  const targetReg = regDomain(targetHost);
  const sessionApplied = !!scan.usedSession;
  const primaryLabel = auth.label || (sessionApplied ? "session" : "guest-primary");
  const passName = sessionApplied ? "SESSION" : "PRIMARY (no session - guest view)";
  const reachable = auth.reachable != null ? auth.reachable : auth.ok;
  const dom = auth.dom || {};
  const domOk = !!(auth.dom && auth.dom.ok);
  const domStep = stepOf(data, primaryLabel, "domscan");
  const domReason = "DOM scan " + (domStep ? domStep.status : (auth.dom && auth.dom.errors && auth.dom.errors[0]) || "not run");
  const dbgStep = stepOf(data, primaryLabel, "debugger");
  const netOk = !dbgStep || dbgStep.status === "ok";

  const firstParty = (host) => {
    const h = String(host || "").replace(/:\d+$/, "");
    return !!h && (h === targetHost || regDomain(h) === targetReg);
  };

  // ---------------------------------------------------------------- Header
  push(h1("REVERSE SCANNER - PAYWALL STRUCTURE & SECURITY ANALYSIS REPORT"));
  push(kv("Tool", (meta.name || "reverse-scanner") + " v" + (meta.version || "1.0.0")));
  push(kv("Generated", meta.generatedAt || new Date().toISOString()));
  push(kv("Target URL", ru(targetUrl)));
  const rs = scan.sessionRestore;
  let sessLine;
  if (sessionApplied) sessLine = "YES (" + (rs ? rs.applied + " of " + rs.total + " saved cookies applied" : "saved Session State applied") + ")";
  else if (scan.sessionPresent) sessLine = "NO - a Session State is saved but " + (rs ? "0 of " + rs.total + " cookies" : "no cookies") + " could be applied";
  else sessLine = "NO (no saved Session State)";
  push(kv("Authenticated session", sessLine));
  if (scan.sessionInfo) {
    push(kv("  Saved session cookies", scan.sessionInfo.cookieCount));
    if (scan.sessionInfo.origins && scan.sessionInfo.origins.length)
      push(kv("  Session origins", scan.sessionInfo.origins.map(ru).join(", ")));
    if (scan.sessionInfo.savedAt) push(kv("  Session saved at", scan.sessionInfo.savedAt));
  }
  push(kv("Scan started", scan.startedAt || "(unknown)"));
  push(kv("Scan finished", scan.finishedAt || "(unknown)"));
  push(kv("Duration", scan.durationMs != null ? (scan.durationMs / 1000).toFixed(1) + "s" : "(unknown)"));
  push("");
  push("SCOPE & ETHICS: This report contains only evidence observed during an");
  push("authorized scan of a target the operator is permitted to test. Findings are");
  push("passive observations (no brute force, fuzzing, or endpoint guessing was used).");
  push("Sensitive values (secrets, tokens, query values, credentials) are redacted.");
  push("Verify every finding before acting on it.");

  // ------------------------------------------------------------ 1. Summary
  push(h2("1. SCAN SUMMARY"));
  const fails = secrets.filter((s) => s.confidence === "confirmed" && !s.publicByDesign);
  const susp = secrets.filter((s) => s.confidence === "suspected");
  const hosts = new Map();
  net.forEach((r) => { const h = (parseUrl(r.url) || {}).host; if (h) hosts.set(h, (hosts.get(h) || 0) + 1); });
  push(bullet("Target reachable" + (sessionApplied ? " with session" : " (no session)") + ": " +
    (reachable ? "YES (HTTP " + (auth.status || "?") + ")" : "NO" + (auth.loadError ? " - " + auth.loadError : auth.navTimedOut ? " - navigation timed out" : auth.status == null ? " - no main document response observed" : ""))));
  push(bullet("Network requests observed: " + net.length));
  push(bullet("Distinct hosts contacted: " + hosts.size));
  const apiCount = net.filter((r) => /xhr|fetch/i.test(r.resourceType || "")).length;
  push(bullet("XHR/fetch (API-style) requests: " + apiCount));
  const pw = (auth.dom && auth.dom.paywall) || {};
  push(bullet("Paywall indicators in DOM: " + (domOk ? (pw.totalIndicators || 0) +
    (pw.providerScripts && pw.providerScripts.length ? " (+" + pw.providerScripts.length + " paywall-provider script[s])" : "") : "NOT CAPTURED (" + domReason + ")")));
  push(bullet("Confirmed secret/credential exposures: " + fails.length));
  push(bullet("Suspected (needs verification): " + susp.length));
  const payReqs = net.map(payClassify).filter(Boolean);
  push(bullet("Payment/billing-relevant endpoints observed: " + payReqs.length));
  if (scan.notes && scan.notes.length) { push(""); push("  Methodology notes:"); scan.notes.forEach((n) => push("    * " + n)); }

  // ------------------------------------------------------ 2. Coverage
  push(h2("2. CAPTURE COVERAGE & LIMITS"));
  const covs = data.coverage || [];
  if (!covs.length) push("  No per-step coverage was recorded for this scan.");
  covs.forEach((c) => {
    push("  Pass \"" + c.pass + "\":");
    Object.keys(c.steps || {}).forEach((k) => push("    " + pad(k + ":", 16) + stepText(c.steps[k])));
  });
  if (rs && (rs.failed.length || rs.skipped.length)) {
    push("  Session cookie restore problems (names only):");
    rs.failed.slice(0, 20).forEach((f) => push("    * FAILED  " + f.name + " (" + f.domain + "): " + f.reason));
    rs.skipped.slice(0, 20).forEach((f) => push("    * skipped " + f.name + " (" + f.domain + "): " + f.reason));
  }
  if (scan.sessionInfo && scan.sessionInfo.uncapturedOrigins && scan.sessionInfo.uncapturedOrigins.length)
    push("  Login origins whose storage was NOT captured (not loaded at save time): " + scan.sessionInfo.uncapturedOrigins.map(ru).join(", "));
  if (dom.caps) {
    const pc = dom.caps.paywallNodes, ic = dom.caps.inlineScripts;
    if (pc) push("  DOM paywall scan: " + pc.scanned + " of " + pc.total + " candidate elements" + (pc.capped ? " (CAPPED - remaining elements not scanned)" : ""));
    if (ic) push("  Inline scripts captured for secret scan: " + ic.captured + " of " + ic.inline + (ic.truncated ? " (" + ic.truncated + " truncated)" : "") + (ic.dropped ? " (" + ic.dropped + " dropped over cap)" : ""));
  }
  const smi = data.sourceMapInfo || {};
  if (smi.overCap) push("  Source maps: " + smi.overCap + " first-party reference(s) over the cap were NOT fetched.");
  if (smi.skippedThirdParty && smi.skippedThirdParty.length) push("  Source maps: " + smi.skippedThirdParty.length + " third-party reference(s) not fetched (out of scope).");
  if (smi.error) push("  Source map step error: " + smi.error);
  const caps = scan.caps;
  if (caps) {
    push("  Limits in effect: body " + (caps.maxBodyBytes / 1048576) + " MB each, " + (caps.maxTotalBodyBytesPerPass / 1048576) + " MB / " + caps.maxBodiesPerPass + " bodies per pass;");
    push("    settle max " + caps.settleMaxMs / 1000 + "s (idle " + caps.settleIdleMs / 1000 + "s, min dwell " + caps.minDwellMs / 1000 + "s, long-lived after " + caps.longLivedMs / 1000 + "s);");
    push("    navigation " + caps.navTimeoutMs / 1000 + "s; source maps " + caps.maxSourceMaps + " x " + (caps.maxSourceMapBytes / 1048576) + " MB.");
  }
  push("  Not captured in this version: raw Cookie/Set-Cookie headers, traffic inside");
  push("  cross-site (out-of-process) iframes and workers, WebSocket/EventSource payloads.");

  // -------------------------------------------- 3. Architecture & structure
  push(h2("3. WEBSITE ARCHITECTURE & PAGE STRUCTURE"));
  if (!domOk) push(notCaptured(domReason));
  if (dom.location) {
    push(kv("Final URL", ru(dom.location.href)));
    push(kv("Origin / host", ru(dom.location.origin) + "  (" + dom.location.host + ")"));
  }
  if (domOk) {
    push(kv("Page title", dom.title));
    push(kv("Document charset", dom.charset));
    push(kv("Referrer", dom.referrer ? ru(dom.referrer) : dom.referrer));
    if (dom.meta) {
      const m = dom.meta;
      if (m.description) push(kv("Meta description", m.description));
      if (m.generator) push(kv("Generator", m.generator));
      if (m.viewport) push(kv("Viewport", m.viewport));
      const og = Object.keys(m).filter((k) => /^og:|^twitter:/.test(k));
      if (og.length) push(kv("Open Graph / Twitter", og.join(", ")));
    }
    if (dom.headings && dom.headings.counts) {
      push("");
      push("  Heading hierarchy: " + Object.entries(dom.headings.counts).map(([k, v]) => k + "=" + v).join("  "));
      if (dom.headings.samples && dom.headings.samples.h1 && dom.headings.samples.h1.length)
        push("    h1: " + dom.headings.samples.h1.map((t) => '"' + t + '"').join(", "));
    }
    if (dom.links) {
      push("");
      push("  Links: total=" + dom.links.total + "  internal=" + dom.links.internal + "  external=" + dom.links.external);
      if (dom.links.externalHosts && dom.links.externalHosts.length)
        push("    External link hosts: " + dom.links.externalHosts.slice(0, 12).map((x) => x.host + "(" + x.count + ")").join(", "));
    }
    push("  Elements: images=" + (dom.imagesCount || 0) + "  iframes=" + ((dom.iframes || []).length) +
      "  forms=" + ((dom.forms || []).length) + "  stylesheets=" + ((dom.stylesheets || []).length));
    if (dom.iframes && dom.iframes.length) { push("  iframes:"); dom.iframes.forEach((f) => push("    * " + (f.src ? ru(f.src) : "(inline)") + (f.title ? "  [" + f.title + "]" : ""))); }
    if (dom.forms && dom.forms.length) {
      push("  Forms:");
      dom.forms.forEach((f) => push("    * " + f.method + " " + (f.action ? ru(f.action) : "(self)") + "  fields=[" + f.inputs.map((i) => i.name + ":" + i.type).join(", ") + "]"));
    }
  }

  // --------------------------------------------- 4. Paywall components
  push(h2("4. PAYWALL COMPONENTS & BEHAVIOR"));
  if (!domOk) push(notCaptured(domReason));
  else {
    if (pw.providerScripts && pw.providerScripts.length) {
      push("  Known paywall/membership provider scripts loaded (CONFIRMED):");
      pw.providerScripts.forEach((s) => push("    * " + ru(s)));
    }
    if (pw.indicatorHits && Object.keys(pw.indicatorHits).length) {
      push("  DOM paywall-indicator keyword hits (whole tokens in class/id/testid, data-paywall):");
      Object.entries(pw.indicatorHits).sort((a, b) => b[1] - a[1]).forEach(([k, v]) => push("    " + pad(k, 20) + v));
    } else {
      push("  No paywall-indicator keywords matched in element class/id/testid attributes.");
    }
    push("  Overlay/blocking elements (fixed, high z-index, >40% viewport): " + (pw.overlayElements || 0));
    push("  Blurred content elements (CSS filter: blur): " + (pw.blurredElements || 0));
    push("  Line-clamped elements (-webkit-line-clamp): " + (pw.clampedElements || 0));
    if (pw.indicatorSamples && pw.indicatorSamples.length) {
      push("  Sample matched elements:");
      pw.indicatorSamples.slice(0, 12).forEach((s) => push("    * <" + s.tag + "> matched '" + s.matched + "'  id=" + (s.id || "-") + "  class/id='" + s.cls + "'"));
    }
    if (dom.jsonld && dom.jsonld.length) {
      push("");
      push("  schema.org JSON-LD access signals (CONFIRMED - strong paywall marker):");
      dom.jsonld.forEach((b) => {
        push("    * @type=" + (b.type || "?") + (("isAccessibleForFree" in b) ? "  isAccessibleForFree=" + b.isAccessibleForFree : ""));
        if (b.hasPart) b.hasPart.forEach((p) => push("        hasPart @type=" + (p.type || "?") +
          "  isAccessibleForFree=" + p.isAccessibleForFree + (p.cssSelector ? "  cssSelector=" + p.cssSelector : "")));
      });
    }
  }

  // ------------------------------- 5. Access states & content loading
  push(h2("5. ACCESS STATES & CONTENT-LOADING (" + (sessionApplied ? "session vs guest" : "guest view only") + ")"));
  const ac = (auth.dom && auth.dom.content) || {};
  push("  " + passName + " pass:");
  push("    HTTP status: " + (auth.status || "?") + "   final URL: " + ru((auth.dom && auth.dom.location && auth.dom.location.href) || auth.finalUrl || "?"));
  if (domOk) push("    Body text length: " + (ac.bodyTextLength || 0) + "   ~words: " + (ac.wordCountApprox || 0) +
    "   paragraphs: " + (ac.paragraphCount || 0) + "   articles: " + (ac.articleCount || 0));
  else push("    Content volume: NOT CAPTURED (" + domReason + ")");
  push("    Requests observed: " + net.length);
  const guestOk = guest && guest.attempted && (guest.reachable != null ? guest.reachable : guest.ok);
  if (guest && guest.attempted) {
    if (guestOk) {
      const gc = (guest.dom && guest.dom.content) || {};
      const gpw = (guest.dom && guest.dom.paywall) || {};
      const gnet = guest.requests || [];
      push("  GUEST pass (no session, clean partition, same capture and timing):");
      push("    HTTP status: " + (guest.status || "?") + "   final URL: " + ru(guest.finalUrl || "?"));
      push("    Body text length: " + (gc.bodyTextLength || 0) + "   ~words: " + (gc.wordCountApprox || 0) +
        "   paragraphs: " + (gc.paragraphCount || 0));
      push("    Paywall indicators (guest): " + (gpw.totalIndicators || 0) + "   overlays: " + (gpw.overlayElements || 0) + "   blurred: " + (gpw.blurredElements || 0));
      push("    Requests observed: " + (Array.isArray(guest.requests) ? gnet.length : "(not recorded)"));
      const dWords = (ac.wordCountApprox || 0) - (gc.wordCountApprox || 0);
      const dText = (ac.bodyTextLength || 0) - (gc.bodyTextLength || 0);
      push("  OBSERVED DELTA (session - guest):");
      push("    Δ words: " + dWords + "    Δ body-text chars: " + dText +
        "    Δ paywall indicators: " + ((pw.totalIndicators || 0) - (gpw.totalIndicators || 0)));
      // Endpoint-level differences between the two passes (only when the
      // guest pass recorded its requests).
      if (Array.isArray(guest.requests)) {
      const keyOf = (r) => { const u = parseUrl(r.url); return u ? (r.method || "GET") + " " + hostPath(u) : null; };
      const sMap = new Map(), gMap = new Map();
      net.forEach((r) => { const k = keyOf(r); if (k) sMap.set(k, r.status); });
      gnet.forEach((r) => { const k = keyOf(r); if (k) gMap.set(k, r.status); });
      const diffs = [];
      for (const [k, st] of sMap) if (!gMap.has(k)) diffs.push(k + "   session=" + (st || "-") + "  guest=(not requested)");
      else if (gMap.get(k) !== st) diffs.push(k + "   session=" + (st || "-") + "  guest=" + (gMap.get(k) || "-"));
      for (const [k, st] of gMap) if (!sMap.has(k)) diffs.push(k + "   session=(not requested)  guest=" + (st || "-"));
      push("  Endpoint differences (method host path; status per pass): " + diffs.length);
      diffs.slice(0, 25).forEach((d) => push("    * " + d));
      if (diffs.length > 25) push("    ... and " + (diffs.length - 25) + " more.");
      }
    } else {
      push("  GUEST pass: attempted but not usable (" + (guest.loadError || guest.error || "no main document response") + ").");
    }
  } else {
    push("  GUEST pass: not performed" + (guest && guest.skippedReason ? " (" + guest.skippedReason + ")" : "") + ".");
  }

  // ---------------------------- 6. Navigation, flow & redirects
  push(h2("6. NAVIGATION, USER FLOW & REDIRECTS"));
  const rc = auth.redirectChain || [];
  if (rc.length) { push("  Main-frame redirect chain (" + primaryLabel + "):"); rc.forEach((r, i) => push("    " + (i + 1) + ". [" + (r.status || "-") + "] " + ru(r.url))); }
  else push("  No main-frame redirects observed (" + primaryLabel + " pass).");
  if (guestOk && guest.redirectChain && guest.redirectChain.length) {
    push("  Main-frame redirect chain (guest):");
    guest.redirectChain.forEach((r, i) => push("    " + (i + 1) + ". [" + (r.status || "-") + "] " + ru(r.url)));
  }
  const subRedirects = net.filter((r) => !r.isDocument && r.redirects && r.redirects.length);
  if (subRedirects.length) {
    push("  Subresource redirects (hops before the final URL):");
    subRedirects.slice(0, 20).forEach((r) => push("    * " + (r.method || "GET") + " " + r.redirects.map((h) => "[" + (h.status || "-") + "] " + ru(h.url)).join(" -> ") + " -> " + ru(r.url)));
  }
  const popups = auth.popupsBlocked || [];
  if (popups.length) { push("  Popup windows requested by the page (denied, not opened): " + popups.length); popups.slice(0, 10).forEach((p) => push("    * " + ru(p.url) + "  (" + p.disposition + ")")); }

  // ---------------------------- 7. Endpoint & API map
  push(h2("7. ENDPOINT & API MAP (observed requests only)"));
  if (!netOk) push(notCaptured("debugger " + dbgStep.status));
  const epMap = new Map();
  net.forEach((r) => {
    const u = parseUrl(r.url); if (!u) return;
    const hp = hostPath(u);
    const key = (r.method || "GET") + " " + hp;
    let e = epMap.get(key);
    if (!e) { e = { method: r.method || "GET", hp, path: u.pathname, count: 0, statuses: new Set(), types: new Set(), params: new Set(), resourceTypes: new Set(), firstParty: firstParty(u.hostname) }; epMap.set(key, e); }
    e.count++;
    if (r.status) e.statuses.add(r.status);
    if (r.mimeType) e.types.add(r.mimeType);
    if (r.resourceType) e.resourceTypes.add(r.resourceType);
    u.searchParams.forEach((_, k) => e.params.add(k));
    (r.postKeys || []).forEach((k) => e.params.add(k));
  });
  const apiEndpoints = Array.from(epMap.values())
    .filter((e) => Array.from(e.resourceTypes).some((t) => /^(xhr|fetch|websocket|eventsource)$/i.test(t)) || /\/api\/|\/v\d+\/|\.json($|\?)|graphql/i.test(e.path) && !Array.from(e.resourceTypes).every((t) => /^(script|stylesheet|image|font|media)$/.test(t)))
    .sort((a, b) => b.count - a.count);
  push("  API / data endpoints (XHR/fetch/WebSocket/JSON/GraphQL): " + apiEndpoints.length);
  apiEndpoints.slice(0, 60).forEach((e) => {
    push("    " + (e.firstParty ? "[1P]" : "[3P]") + " " + pad(e.method, 5) + " " + e.hp);
    const parts = [];
    if (e.statuses.size) parts.push("status=" + Array.from(e.statuses).join("/"));
    if (e.types.size) parts.push("type=" + Array.from(e.types).slice(0, 2).join("/"));
    if (e.count > 1) parts.push("x" + e.count);
    if (e.params.size) parts.push("params=[" + Array.from(e.params).slice(0, 12).join(",") + "]");
    if (parts.length) push("          " + parts.join("  "));
  });
  if (apiEndpoints.length > 60) push("    ... and " + (apiEndpoints.length - 60) + " more (full list truncated).");
  const failedReqs = net.filter((r) => r.failed && !r.failed.canceled);
  if (failedReqs.length) {
    push("  Failed requests (" + failedReqs.length + "):");
    failedReqs.slice(0, 15).forEach((r) => push("    * " + (r.method || "GET") + " " + hostPath(parseUrl(r.url) || r.url) + "  " + [r.failed.errorText, r.failed.blockedReason && "blocked=" + r.failed.blockedReason, r.failed.corsError && "cors=" + r.failed.corsError].filter(Boolean).join("  ")));
  }

  // ---------------------------- 8. Payment / billing flow map
  push(h2("8. PAYMENT / BILLING FLOW MAP (observed endpoints, identifiers & order)"));
  if (!payReqs.length) {
    push("  No payment/billing-relevant endpoints were observed on this page load.");
    push("  (The checkout flow may live on another page/route - load the actual");
    push("   checkout/upgrade URL to capture it. Nothing here is inferred.)");
  } else {
    const provHosts = new Map();
    net.forEach((r) => { const u = parseUrl(r.url); if (u && PAYMENT_HOST.test(u.hostname)) provHosts.set(u.host, classifyThirdParty(u.hostname) || "payment provider"); });
    if (provHosts.size) {
      push("  Payment/billing providers contacted:");
      Array.from(provHosts.entries()).forEach(([h, c]) => push("    * " + h + "   (" + c + ")"));
    }
    push("");
    push("  Endpoints by lifecycle stage:");
    push("    (endpoints/statuses/fields = OBSERVED; stage label = heuristic INFERENCE from");
    push("     whole path & field-name tokens - verify against the real endpoint before relying on it)");
    const stageOrder = PAYMENT_STAGES.map((s) => s[0]).concat(["provider (unclassified)"]);
    const byStage = new Map();
    payReqs.forEach((p) => p.stages.forEach((s) => {
      if (!byStage.has(s)) byStage.set(s, new Map());
      const m = byStage.get(s);
      const key = (p.r.method || "GET") + " " + hostPath(p.u);
      if (!m.has(key)) m.set(key, { p, statuses: new Set(), names: new Set() });
      const e = m.get(key);
      if (p.r.status) e.statuses.add(p.r.status);
      p.names.forEach((n) => e.names.add(n));
    }));
    stageOrder.filter((s) => byStage.has(s)).forEach((s) => {
      push("    " + s.toUpperCase() + ":");
      Array.from(byStage.get(s).values()).slice(0, 15).forEach(({ p, statuses, names }) => {
        const tag = p.provider ? "[PROV]" : firstParty(p.u.hostname) ? "[1P]  " : "[3P]  ";
        push("      " + tag + pad(p.r.method || "GET", 5) + " " + hostPath(p.u) +
          (statuses.size ? "  (" + Array.from(statuses).join("/") + ")" : ""));
        const ids = Array.from(names).filter((n) => PAYFLOW_ID_RE.test(n));
        if (ids.length) push("            fields: [" + ids.slice(0, 14).join(", ") + "]");
      });
    });
    const reqIds = new Set(), respIds = new Set();
    payReqs.forEach((p) => {
      (p.r.postKeys || []).concat(p.qp).forEach((n) => { if (PAYFLOW_ID_RE.test(n)) reqIds.add(n); });
      (p.r.respSampleKeys || []).forEach((n) => { if (PAYFLOW_ID_RE.test(n)) respIds.add(n); });
    });
    push("");
    push("  Flow identifiers observed (names only, values redacted):");
    push("    sent in requests:     " + (Array.from(reqIds).slice(0, 40).join(", ") || "(none parsed)"));
    push("    returned in responses: " + (Array.from(respIds).slice(0, 40).join(", ") || "(none parsed)"));
    push("");
    push("  Observed call order (payment-relevant requests, in capture order):");
    payReqs.slice(0, 30).forEach((p, i) => {
      push("    " + pad(String(i + 1), 3) + (p.provider ? "[PROV] " : "") + pad(p.r.method || "GET", 5) + " " +
        hostPath(p.u) + (p.r.status ? "  [" + p.r.status + "]" : "") + "   {" + p.stages.join(", ") + "}");
    });
    if (payReqs.length > 30) push("    ... and " + (payReqs.length - 30) + " more.");
    push("");
    push("  NOTE: Endpoints, identifiers and call order above are OBSERVED facts from");
    push("  this scan; only the stage labels are inferred classification. This maps only");
    push("  what the page actually requested - webhooks/callbacks are server-to-server and");
    push("  usually NOT visible here, and server-side validation/entitlement is out of view");
    push("  (NOT OBSERVED). Load the real checkout route to capture the purchase lifecycle.");
    push("  No bypass is attempted or implied.");
  }

  // ---------------------------- 9. Request/response structure summaries
  push(h2("9. REQUEST / RESPONSE STRUCTURE SUMMARIES"));
  const withPost = net.filter((r) => r.postKeys && r.postKeys.length);
  if (withPost.length) {
    push("  Requests carrying a body (keys only, values redacted):");
    withPost.slice(0, 25).forEach((r) => { const u = parseUrl(r.url); push("    * " + (r.method || "POST") + " " + (u ? hostPath(u) : ru(r.url)) + "  " + (r.postBodyType ? "[" + r.postBodyType + "] " : "") + "body-keys=[" + r.postKeys.slice(0, 15).join(", ") + "]"); });
  } else push("  No request bodies with parseable keys were observed.");
  const opaque = net.filter((r) => r.postBodyType && !(r.postKeys && r.postKeys.length));
  if (opaque.length) push("  Request bodies of non-structured type (not parsed, nothing printed): " + opaque.length + " (" + Array.from(new Set(opaque.map((r) => r.postBodyType))).slice(0, 6).join(", ") + ")");
  const jsonResp = net.filter((r) => /json/i.test(r.mimeType || "") && r.respSampleKeys && r.respSampleKeys.length);
  if (jsonResp.length) {
    push("  JSON responses (top-level keys only):");
    jsonResp.slice(0, 25).forEach((r) => { const u = parseUrl(r.url); push("    * " + (u ? hostPath(u) : ru(r.url)) + (r.status ? "  [" + r.status + "]" : "") + "  -> keys=[" + r.respSampleKeys.slice(0, 15).join(", ") + "]"); });
  }

  // ---------------------------- 10. Frontend/backend relationships
  push(h2("10. FRONTEND / BACKEND RELATIONSHIPS & HOSTS"));
  const hostRows = Array.from(hosts.entries()).sort((a, b) => b[1] - a[1]);
  push("  Hosts contacted (request count):");
  hostRows.slice(0, 40).forEach(([h, c]) => {
    const tp = classifyThirdParty(h.replace(/:\d+$/, ""));
    push("    " + (firstParty(h) ? "[1P]" : "[3P]") + " " + pad(h, 42) + " x" + c + (tp ? "   -> " + tp : ""));
  });
  if (hostRows.length > 40) push("    ... and " + (hostRows.length - 40) + " more host(s).");
  push("  First-party registrable domain (Public Suffix List): " + (targetReg || "?"));

  // ---------------------------- 11. Scripts, modules & dependencies
  push(h2("11. SCRIPTS, MODULES & DEPENDENCIES"));
  if (!domOk) push(notCaptured(domReason));
  else {
    if (dom.frameworks && dom.frameworks.length) push("  Detected frameworks/libraries (runtime globals): " + dom.frameworks.join(", "));
    else push("  No common framework globals detected.");
    const sc = dom.scripts || {};
    push("  Scripts: total=" + (sc.total || 0) + "  external=" + (sc.externalCount || 0) + "  inline=" + (sc.inlineCount || 0));
    if (sc.external && sc.external.length) {
      push("  External scripts (host-grouped):");
      const byHost = new Map();
      sc.external.forEach((s) => { const u = parseUrl(s.src); const h = u ? u.host : "?"; if (!byHost.has(h)) byHost.set(h, []); byHost.get(h).push(s); });
      Array.from(byHost.entries()).slice(0, 25).forEach(([h, arr]) => {
        push("    " + (firstParty(h) ? "[1P] " : "[3P] ") + h + "  (" + arr.length + ")");
        arr.slice(0, 8).forEach((s) => { const u = parseUrl(redactUrl(s.src)); push("        " + (u ? u.pathname : ru(s.src)) + (s.module ? "  [module]" : "") + (s.integrity ? "  [SRI]" : "")); });
      });
    }
  }

  // ---------------------------- 12. Source maps
  push(h2("12. SOURCE MAPS"));
  const sm = data.sourceMaps || [];
  if (sm.length) {
    sm.forEach((s) => {
      push("  * " + (s.inline ? s.url : ru(s.url)) + (s.via ? "   (via " + s.via + ")" : ""));
      push("      fetched=" + (s.fetched ? (s.inline ? "yes (inline, " + s.bytes + " bytes)" : "yes (HTTP " + s.status + ", " + s.bytes + " bytes)") : "no") +
        (s.sourceCount != null ? "   original sources=" + s.sourceCount : "") +
        (s.secretsFound ? "   secrets-in-sources=" + s.secretsFound : ""));
      if (s.error) push("      ERROR: " + s.error + " (map contents NOT analyzed)");
      if (s.sampleSources && s.sampleSources.length) push("      sample sources: " + s.sampleSources.slice(0, 6).join(", "));
    });
    push("  NOTE: Exposed source maps let anyone reconstruct original (pre-minified) source.");
  } else push("  No first-party source maps were referenced" + (smi.skippedThirdParty && smi.skippedThirdParty.length ? " (third-party references not fetched: " + smi.skippedThirdParty.length + ")" : "") + ".");

  // ---------------------------- 13. Network activity & data flows
  push(h2("13. NETWORK ACTIVITY & DATA FLOWS"));
  const byType = {};
  net.forEach((r) => { const t = r.resourceType || "other"; byType[t] = (byType[t] || 0) + 1; });
  push("  Requests by resource type: " + (Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([t, c]) => t + "=" + c).join("  ") || "(none)"));
  const cached = net.filter((r) => r.fromCache).length, swServed = net.filter((r) => r.fromServiceWorker).length;
  if (cached || swServed) push("  Served from cache: " + cached + "   served by a service worker: " + swServed);
  const thirdParties = {};
  hostRows.forEach(([h]) => { if (!firstParty(h)) { const n = classifyThirdParty(h.replace(/:\d+$/, "")) || "(uncategorized third-party)"; thirdParties[n] = (thirdParties[n] || 0) + 1; } });
  if (Object.keys(thirdParties).length) { push("  Third-party services involved:"); Object.entries(thirdParties).sort((a, b) => b[1] - a[1]).forEach(([n, c]) => push("    * " + n + "  (" + c + " host[s])")); }
  else push("  No third-party hosts observed.");

  // ---------------------------- 14. Relationships / initiator chains
  push(h2("14. COMPONENT / PAGE / ENDPOINT / DEPENDENCY RELATIONSHIPS"));
  const withInit = net.filter((r) => r.initiator && r.initiator.type);
  if (withInit.length) {
    push("  Request initiators (who triggered each request, sampled):");
    const initCounts = {};
    withInit.forEach((r) => { initCounts[r.initiator.type] = (initCounts[r.initiator.type] || 0) + 1; });
    push("    by initiator type: " + Object.entries(initCounts).map(([t, c]) => t + "=" + c).join("  "));
    withInit.filter((r) => /xhr|fetch/i.test(r.resourceType || "")).slice(0, 20).forEach((r) => {
      const u = parseUrl(r.url); const src = (r.initiator.url ? parseUrl(redactUrl(r.initiator.url)) : null);
      push("    * " + (u ? (parseUrl(redactUrl(u.href)) || u).pathname : ru(r.url)) + "   <- " + r.initiator.type + (src ? " (" + src.host + src.pathname + ")" : ""));
    });
  } else push("  Initiator information was not available for captured requests.");

  // ---------------------------- 15. Cookies & storage
  push(h2("15. COOKIES & BROWSER STORAGE (names/keys only; values redacted)"));
  push("  Session cookies applied for scan: " + (rs ? rs.applied + " of " + rs.total : scan.sessionInfo ? "(not recorded)" : 0));
  if (scan.sessionCookieNames && scan.sessionCookieNames.length) push("    saved cookie names: " + scan.sessionCookieNames.join(", "));
  if (!domOk) push(notCaptured(domReason));
  else {
    const st = dom.storage || {};
    const shapes = new Map(((dom.storageShapes) || []).map((x) => [x.kind + ":" + x.key, x]));
    const withShape = (kind, k) => { const x = shapes.get(kind + ":" + k); return x ? k + " (" + x.shape + ", " + x.length + " chars)" : k; };
    push("  document.cookie names (page-visible): " + ((st.documentCookieNames || []).join(", ") || "(none)"));
    push("  localStorage keys: " + ((st.localStorageKeys || []).map((k) => withShape("localStorage", k)).join(", ") || "(none)"));
    push("  sessionStorage keys: " + ((st.sessionStorageKeys || []).map((k) => withShape("sessionStorage", k)).join(", ") || "(none)"));
  }
  const ac2 = scan.authContext || {};
  if ((ac2.observed && ac2.observed.length) || (ac2.inferred && ac2.inferred.length)) {
    push("  Authentication evidence:");
    (ac2.observed || []).forEach((m) => push("    * OBSERVED: " + m));
    (ac2.inferred || []).forEach((m) => push("    * INFERRED: " + m));
  }

  // ---------------------------- 16. Secret exposure
  push(h2("16. SENSITIVE CREDENTIAL & SECRET EXPOSURE FINDINGS"));
  const bodiesStep = stepOf(data, primaryLabel, "bodies");
  if (bodiesStep && bodiesStep.status !== "ok") push("  NOTE: response-body capture was '" + bodiesStep.status + "' - some resources were not secret-scanned (see section 2).");
  if (!secrets.length) {
    push("  No credential/secret patterns matched in observed resources.");
    push("  (Absence of a match is NOT proof of absence - see 'Not observed' below.)");
  } else {
    const groups = { confirmed: [], suspected: [], informational: [] };
    secrets.forEach((f) => (groups[f.confidence] || groups.suspected).push(f));
    const render = (title, arr) => {
      push("  " + title + " (" + arr.length + "):");
      if (!arr.length) { push("    (none)"); return; }
      arr.forEach((f) => {
        push("    [" + (SEV_LABEL[f.severity] || f.severity) + "] " + f.label);
        push("        location : " + f.source);
        const others = (f.locations || []).filter((l) => l !== f.source);
        if (others.length) push("        also in  : " + others.slice(0, 3).join(" | ") + (others.length > 3 ? " (+" + (others.length - 3) + " more)" : ""));
        if (f.keyName) push("        key name : " + f.keyName);
        push("        value    : " + f.masked + "   (REDACTED)");
        if (f.context) push("        context  : " + f.context);
        if (f.publicByDesign) push("        note     : public-by-design value; not a leak by itself, but verify restrictions.");
        if (f.note) push("        note     : " + f.note);
        push("");
      });
    };
    render("CONFIRMED exposure patterns", groups.confirmed.filter((f) => !f.publicByDesign));
    render("SUSPECTED (verify manually)", groups.suspected);
    render("INFORMATIONAL / public-by-design", groups.informational.concat(groups.confirmed.filter((f) => f.publicByDesign)));
  }

  // ---------------------------- 17. Confidence-categorized findings
  push(h2("17. FINDINGS BY CONFIDENCE"));
  const confirmed = [], inferred = [], unverified = [], unknown = [];

  if (reachable) confirmed.push("Target responded to the " + (sessionApplied ? "session" : "guest (no session)") + " request: HTTP " + (auth.status || "?") + " at " + ru((auth.dom && auth.dom.location && auth.dom.location.href) || auth.finalUrl || targetUrl) + ".");
  if (net.length) confirmed.push(net.length + " network request(s) across " + hosts.size + " host(s) were directly observed.");
  if (apiEndpoints.length) confirmed.push(apiEndpoints.length + " distinct API/data endpoint(s) were observed being called by the page.");
  if (domOk && pw.providerScripts && pw.providerScripts.length) confirmed.push("Known paywall-provider script(s) loaded: " + pw.providerScripts.map(ru).join(", ") + ".");
  if (domOk && dom.jsonld && dom.jsonld.some((b) => "isAccessibleForFree" in b)) confirmed.push("schema.org isAccessibleForFree marker present in page JSON-LD.");
  if (domOk && pw.overlayElements) confirmed.push(pw.overlayElements + " blocking overlay element(s) (fixed, high z-index) present in the DOM (may also be consent/cookie banners).");
  if (domOk && pw.blurredElements) confirmed.push(pw.blurredElements + " element(s) with CSS blur present (common 'teaser' paywall technique).");
  fails.forEach((f) => confirmed.push("Secret pattern '" + f.label + "' matched in " + f.source + " (value redacted)."));
  if (domOk && dom.frameworks && dom.frameworks.length) confirmed.push("Front-end stack fingerprints: " + dom.frameworks.join(", ") + ".");

  // INFERRED (reasoned, clearly labeled)
  const gc2 = (guestOk && guest.dom && guest.dom.content) || null;
  if (sessionApplied && gc2 && domOk && ac.wordCountApprox != null) {
    const delta = (ac.wordCountApprox || 0) - (gc2.wordCountApprox || 0);
    if (delta > 100) inferred.push("Session view exposes ~" + delta + " more words than guest view -> session likely unlocks gated content (INFERENCE from content delta).");
    else if (delta < -100) inferred.push("Guest view shows more text than session view -> session view may replace article with account UI (INFERENCE).");
    else inferred.push("Session and guest content volume are similar (Δ~" + delta + " words) -> paywall gating not clearly reflected in raw text (INFERENCE; may be client-side obscuring or server gating).");
  }
  // A paywall surface is only inferred from >= 2 independent signal families.
  if (domOk) {
    const families = [];
    if ((pw.totalIndicators || 0) > 0) families.push("DOM keyword tokens");
    if ((pw.providerScripts || []).length) families.push("paywall-provider script");
    if ((dom.jsonld || []).some((b) => isFalseLike(b.isAccessibleForFree) || (b.hasPart || []).some((p) => isFalseLike(p.isAccessibleForFree)))) families.push("JSON-LD isAccessibleForFree=false");
    if ((pw.overlayElements || 0) > 0 || (pw.blurredElements || 0) > 0) families.push("overlay/blur");
    if (families.length >= 2) inferred.push("Page exhibits paywall characteristics from " + families.length + " independent signal families (" + families.join(", ") + ") -> this is a gated/paywalled surface (INFERENCE from combined signals).");
    else if (families.length === 1) unverified.push("Only one paywall signal family observed (" + families[0] + ") - not enough to infer a paywall.");
  }
  if (scan.authContext && scan.authContext.inferred && scan.authContext.inferred.length)
    inferred.push("Authentication may use: " + scan.authContext.inferred.join("; ") + " (INFERENCE from storage key names).");
  susp.forEach((f) => inferred.push("Possible secret near '" + (f.keyName || "?") + "' in " + f.source + " - low confidence, treat as INFERENCE until verified."));

  // UNVERIFIED (observed but not confirmed)
  net.filter((r) => /xhr|fetch/i.test(r.resourceType || "") && !r.bodyCaptured).slice(0, 15).forEach((r) => {
    const u = parseUrl(r.url); unverified.push("Endpoint observed but response body not captured" + (r.bodyStatus ? " (" + r.bodyStatus + ")" : "") + ": " + (r.method || "GET") + " " + (u ? hostPath(u) : ru(r.url)) + ".");
  });
  const bs = (data.bodies && data.bodies.stats) || null;
  if (bs && bs.truncated) unverified.push(bs.truncated + " response bodies were truncated at the per-body cap; only their first part was secret-scanned.");
  if (bs && (bs.skippedCap || bs.failed)) unverified.push((bs.skippedCap || 0) + " body(ies) skipped by the per-pass cap and " + (bs.failed || 0) + " body fetch(es) failed - those resources were NOT secret-scanned.");
  if (data.bodies && data.bodies.skipped) unverified.push(data.bodies.skipped + " response bodies were skipped (size/type caps) and not secret-scanned.");

  // UNKNOWN / NOT OBSERVED
  unknown.push("Server-side entitlement/authorization logic: NOT OBSERVABLE from the client. This tool cannot confirm whether the server enforces access - only what the browser sees.");
  if (!sessionApplied) unknown.push("Authenticated view: NOT AVAILABLE (" + (scan.sessionPresent ? "saved session could not be applied" : "no saved session") + "), so the access difference could not be measured.");
  else if (!guestOk) unknown.push("Guest (unauthenticated) comparison: NOT AVAILABLE, so the exact access difference could not be measured.");
  if (!apiEndpoints.some((e) => /entitle|subscription|access|member|paywall|account|me\b|user/i.test(e.path))) unknown.push("No obvious entitlement/subscription API endpoint was observed by name (UNKNOWN - may be server-rendered or named differently).");
  unknown.push("Whether any observed endpoint is exploitable for access-without-payment: NOT TESTED (this tool only maps and observes; it does not attempt bypass).");

  const renderList = (title, arr) => { push("  " + title + ":"); if (!arr.length) { push("    (none)"); } else arr.forEach((x) => push("    - " + x)); push(""); };
  renderList("CONFIRMED (directly observed)", confirmed);
  renderList("INFERRED (reasoned from evidence - verify)", inferred);
  renderList("UNVERIFIED / UNRESOLVED (observed, not confirmed)", unverified);
  renderList("NOT OBSERVED / UNKNOWN", unknown);

  // ---------------------------- 18. Additional discoveries + errors
  push(h2("18. ADDITIONAL DISCOVERIES & SCAN DIAGNOSTICS"));
  if (dom.inlineSourceMaps && dom.inlineSourceMaps.length) push("  Inline sourceMappingURL references: " + dom.inlineSourceMaps.map((m) => (m.startsWith("data:") ? "(inline data: URI)" : ru(m))).join(", "));
  if (dom.errors && dom.errors.length) push("  In-page analyzer non-fatal errors: " + dom.errors.slice(0, 8).join(" | "));
  if (data.diagnostics && data.diagnostics.length) data.diagnostics.forEach((d) => push("  * " + d));
  if (auth.loadError) push("  Primary load error: " + auth.loadError);
  push("");
  push(line("="));
  push("END OF REPORT - " + (net.length) + " requests | " + hosts.size + " hosts | " +
    apiEndpoints.length + " API endpoints | " + fails.length + " confirmed + " + susp.length + " suspected secret findings");
  push("All findings are evidence-based observations from this scan. Nothing is fabricated.");
  push(line("="));

  return L.join("\n") + "\n";
}

module.exports = { buildReport, regDomain, classifyThirdParty, payStages, payClassify, tokensOf };
