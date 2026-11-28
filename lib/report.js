"use strict";

// Report builder. Pure: takes the collected scan `data` and returns the
// structured .txt report as a string. No conclusion is emitted unless the
// underlying evidence is present in `data` (nothing is hardcoded or invented).

const SEV_LABEL = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };

function pad(s, n) { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); }
function line(ch) { return (ch || "=").repeat(78); }
function h1(t) { return line("=") + "\n" + t + "\n" + line("="); }
function h2(t) { return "\n" + t + "\n" + line("-"); }
function bullet(s) { return "  - " + s; }
function kv(k, v) { return "  " + pad(k + ":", 26) + (v == null ? "(unknown)" : v); }

// Approximate registrable domain (eTLD+1). Heuristic only; flagged as such.
const TWO_PART_TLDS = new Set(["co.uk","org.uk","gov.uk","ac.uk","com.au","net.au","org.au","co.jp","co.nz","co.za","com.br","com.mx","co.in"]);
function regDomain(host) {
  if (!host) return host;
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join(".");
  if (TWO_PART_TLDS.has(lastTwo) && parts.length >= 3) return parts.slice(-3).join(".");
  return lastTwo;
}

const THIRD_PARTY_CATALOG = [
  [/(^|\.)stripe\.com$|(^|\.)stripe\.network$/i, "Stripe (payments)"],
  [/(^|\.)paypal\.com$|(^|\.)paypalobjects\.com$/i, "PayPal (payments)"],
  [/(^|\.)braintreegateway\.com$/i, "Braintree (payments)"],
  [/(^|\.)paddle\.com$/i, "Paddle (payments)"],
  [/(^|\.)chargebee\.com$/i, "Chargebee (billing)"],
  [/(^|\.)recurly\.com$/i, "Recurly (billing)"],
  [/piano\.io$|tinypass\.com$/i, "Piano/Tinypass (paywall)"],
  [/zephr\.com$/i, "Zephr (paywall)"],
  [/poool\.|getpoool/i, "Poool (paywall)"],
  [/memberful\.com$/i, "Memberful (membership)"],
  [/(^|\.)google-analytics\.com$|(^|\.)googletagmanager\.com$|(^|\.)analytics\.google\.com$/i, "Google Analytics / GTM"],
  [/(^|\.)doubleclick\.net$|(^|\.)googlesyndication\.com$|(^|\.)g\.doubleclick/i, "Google Ads / DoubleClick"],
  [/(^|\.)facebook\.(com|net)$|(^|\.)fbcdn\.net$/i, "Facebook / Meta"],
  [/(^|\.)segment\.(com|io)$/i, "Segment (analytics)"],
  [/(^|\.)amplitude\.com$/i, "Amplitude (analytics)"],
  [/(^|\.)mixpanel\.com$/i, "Mixpanel (analytics)"],
  [/(^|\.)sentry\.io$|(^|\.)ingest\.sentry/i, "Sentry (error tracking)"],
  [/(^|\.)datadoghq\.com$/i, "Datadog (monitoring)"],
  [/(^|\.)cloudflare(insights)?\.com$|cdn-cgi/i, "Cloudflare"],
  [/(^|\.)cloudfront\.net$/i, "AWS CloudFront (CDN)"],
  [/(^|\.)akamai(hd|zed)?\.net$/i, "Akamai (CDN)"],
  [/(^|\.)jsdelivr\.net$|(^|\.)unpkg\.com$|(^|\.)cdnjs\.cloudflare\.com$/i, "Public JS CDN"],
  [/(^|\.)gstatic\.com$|(^|\.)googleapis\.com$/i, "Google static/APIs"],
  [/(^|\.)auth0\.com$/i, "Auth0 (identity)"],
  [/(^|\.)okta\.com$/i, "Okta (identity)"],
  [/(^|\.)firebaseio\.com$|(^|\.)firebaseapp\.com$/i, "Firebase"],
  [/(^|\.)hotjar\.com$/i, "Hotjar"],
  [/(^|\.)intercom\.(io|com)$/i, "Intercom"],
];

function classifyThirdParty(host) {
  for (const [re, name] of THIRD_PARTY_CATALOG) if (re.test(host)) return name;
  return null;
}

function parseUrl(u) { try { return new URL(u); } catch (e) { return null; } }

// --- Payment / billing flow classification (observed-evidence only) ---------
// Hosts of known payment/billing providers (flag provider interaction).
const PAYMENT_HOST = /(^|\.)(stripe|paypal|paypalobjects|braintreegateway|paddle|adyen|checkout\.com|recurly|chargebee|razorpay|squareup|square|klarna|afterpay|mollie|gocardless|lemonsqueezy|fastspring|2checkout|authorize\.net)(\.|$)/i;
// Third-party categories that are NOT payment and only add noise to the map.
const PAY_NOISE = /analytics|GTM|Ads|DoubleClick|Facebook|Segment|Amplitude|Mixpanel|Sentry|Datadog|Cloudflare|CloudFront|Akamai|CDN|Hotjar|Intercom|static/i;
// Lifecycle stages, matched against host + path + observed param/key names.
const PAYMENT_STAGES = [
  ["catalog / pricing",      /(pricing|price|\bplan|product|catalog|\btier\b|offer|quote|\bsku\b|\bamount\b|\bcurrency\b)/i],
  ["checkout / session",     /(checkout|\bcart\b|\border\b|purchase|basket|create[-_]?(payment|checkout)|payment[-_]?sheet|\bsession\b)/i],
  ["payment / charge",       /(charge|capture|confirm|payment[-_]?intent|setup[-_]?intent|\bpay\b|transaction|token(ize)?|\bsource\b|payment[-_]?method)/i],
  ["subscription / billing", /(subscription|subscribe|billing|invoice|recurring|renew|dunning|wallet)/i],
  ["entitlement / access",   /(entitle|entitlement|\baccess\b|unlock|\bgrant\b|licen[cs]e|feature[-_]?flag|member(ship)?|premium|paywall)/i],
  ["webhook / callback",     /(webhook|callback|\bipn\b|notify|\bhook\b|\breturn\b|success|cancel|complete|fulfil)/i],
  ["identity / customer",    /(customer|\baccount\b|\bme\b|\buser\b|profile|identity|whoami)/i],
];
// Param / response key names worth listing as flow identifiers.
const PAYFLOW_ID_RE = /(token|secret|nonce|signature|\bsig\b|session|intent|customer|subscription|\bsub\b|\bprice\b|\bplan\b|product|\bprod\b|\border\b|invoice|charge|payment|idempotenc|coupon|promo|\bamount\b|currency|quantity|\bqty\b|entitlement|checkout|setup|publishable|client[_-]?secret|_id\b|\bid\b)/i;

function payStages(url, extra) {
  const u = parseUrl(url); if (!u) return [];
  const hay = (u.host + u.pathname + " " + (extra || "")).toLowerCase();
  const out = [];
  for (const [name, re] of PAYMENT_STAGES) if (re.test(hay)) out.push(name);
  return out;
}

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
  const targetHost = (parseUrl(targetUrl) || {}).host || "";
  const targetReg = regDomain(targetHost);

  const firstParty = (host) => host && (host === targetHost || regDomain(host) === targetReg);

  // ---------------------------------------------------------------- Header
  push(h1("REVERSE SCANNER - PAYWALL STRUCTURE & SECURITY ANALYSIS REPORT"));
  push(kv("Tool", (meta.name || "reverse-scanner") + " v" + (meta.version || "1.0.0")));
  push(kv("Generated", meta.generatedAt || new Date().toISOString()));
  push(kv("Target URL", targetUrl));
  push(kv("Authenticated session", scan.usedSession ? "YES (saved Session State applied)" : "NO"));
  if (scan.sessionInfo) {
    push(kv("  Session cookies", scan.sessionInfo.cookieCount));
    if (scan.sessionInfo.origins && scan.sessionInfo.origins.length)
      push(kv("  Session origins", scan.sessionInfo.origins.join(", ")));
    if (scan.sessionInfo.savedAt) push(kv("  Session saved at", scan.sessionInfo.savedAt));
  }
  push(kv("Scan started", scan.startedAt || "(unknown)"));
  push(kv("Scan finished", scan.finishedAt || "(unknown)"));
  push(kv("Duration", scan.durationMs != null ? (scan.durationMs / 1000).toFixed(1) + "s" : "(unknown)"));
  push("");
  push("SCOPE & ETHICS: This report contains only evidence observed during an");
  push("authorized scan of a target the operator is permitted to test. Findings are");
  push("passive observations (no brute force, fuzzing, or endpoint guessing was used).");
  push("Sensitive values are redacted. Verify every finding before acting on it.");

  // ------------------------------------------------------------ 1. Summary
  push(h2("1. SCAN SUMMARY"));
  const fails = secrets.filter((s) => s.confidence === "confirmed" && !s.publicByDesign);
  const susp = secrets.filter((s) => s.confidence === "suspected");
  const hosts = new Map();
  net.forEach((r) => { const h = (parseUrl(r.url) || {}).host; if (h) hosts.set(h, (hosts.get(h) || 0) + 1); });
  push(bullet("Target reachable with session: " + (auth.ok ? "YES (HTTP " + (auth.status || "?") + ")" : "NO" + (auth.loadError ? " - " + auth.loadError : ""))));
  push(bullet("Network requests observed: " + net.length));
  push(bullet("Distinct hosts contacted: " + hosts.size));
  const apiCount = net.filter((r) => /xhr|fetch/i.test(r.resourceType || "")).length;
  push(bullet("XHR/fetch (API-style) requests: " + apiCount));
  const pw = (auth.dom && auth.dom.paywall) || {};
  push(bullet("Paywall indicators in DOM: " + (pw.totalIndicators || 0) +
    (pw.providerScripts && pw.providerScripts.length ? " (+" + pw.providerScripts.length + " paywall-provider script[s])" : "")));
  push(bullet("Confirmed secret/credential exposures: " + fails.length));
  push(bullet("Suspected (needs verification): " + susp.length));
  const payRelevant = net.filter((r) => {
    const h = (parseUrl(r.url) || {}).host || "";
    if (PAYMENT_HOST.test(h)) return true;
    const cat = classifyThirdParty(h);
    if (cat && PAY_NOISE.test(cat)) return false;
    return payStages(r.url, (r.postKeys || []).join(" ")).length > 0;
  });
  push(bullet("Payment/billing-relevant endpoints observed: " + payRelevant.length));
  if (scan.notes && scan.notes.length) { push(""); push("  Methodology notes:"); scan.notes.forEach((n) => push("    * " + n)); }

  // -------------------------------------------- 2. Architecture & structure
  push(h2("2. WEBSITE ARCHITECTURE & PAGE STRUCTURE"));
  const dom = auth.dom || {};
  if (dom.location) {
    push(kv("Final URL", dom.location.href));
    push(kv("Origin / host", dom.location.origin + "  (" + dom.location.host + ")"));
  }
  push(kv("Page title", dom.title));
  push(kv("Document charset", dom.charset));
  push(kv("Referrer", dom.referrer));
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
  if (dom.iframes && dom.iframes.length) { push("  iframes:"); dom.iframes.forEach((f) => push("    * " + (f.src || "(inline)") + (f.title ? "  [" + f.title + "]" : ""))); }
  if (dom.forms && dom.forms.length) {
    push("  Forms:");
    dom.forms.forEach((f) => push("    * " + f.method + " " + (f.action || "(self)") + "  fields=[" + f.inputs.map((i) => i.name + ":" + i.type).join(", ") + "]"));
  }

  // --------------------------------------------- 3. Paywall components
  push(h2("3. PAYWALL COMPONENTS & BEHAVIOR"));
  if (pw.providerScripts && pw.providerScripts.length) {
    push("  Known paywall/membership provider scripts loaded (CONFIRMED):");
    pw.providerScripts.forEach((s) => push("    * " + s));
  }
  if (pw.indicatorHits && Object.keys(pw.indicatorHits).length) {
    push("  DOM paywall-indicator keyword hits (class/id/testid):");
    Object.entries(pw.indicatorHits).sort((a, b) => b[1] - a[1]).forEach(([k, v]) => push("    " + pad(k, 20) + v));
  } else {
    push("  No paywall-indicator keywords matched in element class/id/testid attributes.");
  }
  push("  Overlay/blocking elements (fixed, high z-index, >40% viewport): " + (pw.overlayElements || 0));
  push("  Blurred content elements (CSS filter: blur): " + (pw.blurredElements || 0));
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

  // ------------------------------- 4. Access states & content loading
  push(h2("4. ACCESS STATES & CONTENT-LOADING (authenticated vs guest)"));
  const ac = (auth.dom && auth.dom.content) || {};
  push("  AUTHENTICATED pass (saved session):");
  push("    HTTP status: " + (auth.status || "?") + "   final URL: " + ((auth.dom && auth.dom.location && auth.dom.location.href) || auth.finalUrl || "?"));
  push("    Body text length: " + (ac.bodyTextLength || 0) + "   ~words: " + (ac.wordCountApprox || 0) +
    "   paragraphs: " + (ac.paragraphCount || 0) + "   articles: " + (ac.articleCount || 0));
  if (ac.textSample) push("    Text sample: \"" + ac.textSample + "\"");
  if (guest && guest.attempted) {
    if (guest.ok) {
      const gc = (guest.dom && guest.dom.content) || {};
      const gpw = (guest.dom && guest.dom.paywall) || {};
      push("  GUEST pass (no session, clean partition):");
      push("    HTTP status: " + (guest.status || "?") + "   final URL: " + (guest.finalUrl || "?"));
      push("    Body text length: " + (gc.bodyTextLength || 0) + "   ~words: " + (gc.wordCountApprox || 0) +
        "   paragraphs: " + (gc.paragraphCount || 0));
      push("    Paywall indicators (guest): " + (gpw.totalIndicators || 0) + "   overlays: " + (gpw.overlayElements || 0) + "   blurred: " + (gpw.blurredElements || 0));
      // Observed delta
      const dWords = (ac.wordCountApprox || 0) - (gc.wordCountApprox || 0);
      const dText = (ac.bodyTextLength || 0) - (gc.bodyTextLength || 0);
      push("  OBSERVED DELTA (authenticated - guest):");
      push("    Δ words: " + dWords + "    Δ body-text chars: " + dText +
        "    Δ paywall indicators: " + ((pw.totalIndicators || 0) - (gpw.totalIndicators || 0)));
    } else {
      push("  GUEST pass: attempted but not usable (" + (guest.error || guest.skippedReason || "unknown") + ").");
    }
  } else {
    push("  GUEST pass: not performed.");
  }

  // ---------------------------- 5. Navigation, flow & redirects
  push(h2("5. NAVIGATION, USER FLOW & REDIRECTS"));
  const rc = auth.redirectChain || [];
  if (rc.length) { push("  Main-frame redirect chain (authenticated):"); rc.forEach((r, i) => push("    " + (i + 1) + ". [" + (r.status || "-") + "] " + r.url)); }
  else push("  No main-frame redirects observed (authenticated pass).");
  if (guest && guest.ok && guest.redirectChain && guest.redirectChain.length) {
    push("  Main-frame redirect chain (guest):");
    guest.redirectChain.forEach((r, i) => push("    " + (i + 1) + ". [" + (r.status || "-") + "] " + r.url));
  }

  // ---------------------------- 6. Endpoint & API map
  push(h2("6. ENDPOINT & API MAP (observed requests only)"));
  // Group by method + host + path.
  const epMap = new Map();
  net.forEach((r) => {
    const u = parseUrl(r.url); if (!u) return;
    const key = (r.method || "GET") + " " + u.host + u.pathname;
    let e = epMap.get(key);
    if (!e) { e = { method: r.method || "GET", host: u.host, path: u.pathname, count: 0, statuses: new Set(), types: new Set(), params: new Set(), resourceTypes: new Set(), firstParty: firstParty(u.host) }; epMap.set(key, e); }
    e.count++;
    if (r.status) e.statuses.add(r.status);
    if (r.mimeType) e.types.add(r.mimeType);
    if (r.resourceType) e.resourceTypes.add(r.resourceType);
    u.searchParams.forEach((_, k) => e.params.add(k));
    (r.postKeys || []).forEach((k) => e.params.add(k));
  });
  const apiEndpoints = Array.from(epMap.values())
    .filter((e) => Array.from(e.resourceTypes).some((t) => /xhr|fetch|websocket|other/i.test(t)) || /\/api\/|\/v\d|\.json($|\?)|graphql/i.test(e.path))
    .sort((a, b) => b.count - a.count);
  push("  API / data endpoints (XHR/fetch/JSON/GraphQL): " + apiEndpoints.length);
  apiEndpoints.slice(0, 60).forEach((e) => {
    push("    " + (e.firstParty ? "[1P]" : "[3P]") + " " + pad(e.method, 5) + " " + e.host + e.path);
    const parts = [];
    if (e.statuses.size) parts.push("status=" + Array.from(e.statuses).join("/"));
    if (e.types.size) parts.push("type=" + Array.from(e.types).slice(0, 2).join("/"));
    if (e.count > 1) parts.push("x" + e.count);
    if (e.params.size) parts.push("params=[" + Array.from(e.params).slice(0, 12).join(",") + "]");
    if (parts.length) push("          " + parts.join("  "));
  });
  if (apiEndpoints.length > 60) push("    ... and " + (apiEndpoints.length - 60) + " more (full list truncated).");

  // ---------------------------- 7. Payment / billing flow map
  push(h2("7. PAYMENT / BILLING FLOW MAP (observed endpoints, identifiers & order)"));
  const payReqs = [];
  net.forEach((r) => {
    const u = parseUrl(r.url); if (!u) return;
    const provider = PAYMENT_HOST.test(u.host);
    const cat = classifyThirdParty(u.host);
    if (!provider && cat && PAY_NOISE.test(cat)) return; // drop analytics / CDN / etc.
    const qp = []; try { u.searchParams.forEach((_, k) => qp.push(k)); } catch (e) {}
    const names = (r.postKeys || []).concat(r.respSampleKeys || [], qp);
    const stages = payStages(r.url, names.join(" "));
    if (!stages.length && !provider) return;
    payReqs.push({ r, u, provider, cat, stages: stages.length ? stages : ["payment / charge"], qp, names });
  });
  if (!payReqs.length) {
    push("  No payment/billing-relevant endpoints were observed on this page load.");
    push("  (The checkout flow may live on another page/route - load the actual");
    push("   checkout/upgrade URL to capture it. Nothing here is inferred.)");
  } else {
    // Providers
    const provHosts = new Map();
    payReqs.forEach((p) => { if (p.provider || /pay|bill/i.test(p.cat || "")) provHosts.set(p.u.host, p.cat || "payment provider"); });
    if (provHosts.size) {
      push("  Payment/billing providers contacted:");
      Array.from(provHosts.entries()).forEach(([h, c]) => push("    * " + h + "   (" + c + ")"));
    }
    // Endpoints grouped by lifecycle stage
    push("");
    push("  Endpoints by lifecycle stage:");
    push("    (endpoints/statuses/fields = OBSERVED; stage label = heuristic INFERENCE from");
    push("     path & field names - verify against the real endpoint before relying on it)");
    const stageOrder = PAYMENT_STAGES.map((s) => s[0]);
    const byStage = new Map();
    payReqs.forEach((p) => p.stages.forEach((s) => {
      if (!byStage.has(s)) byStage.set(s, new Map());
      const m = byStage.get(s);
      const key = (p.r.method || "GET") + " " + p.u.host + p.u.pathname;
      if (!m.has(key)) m.set(key, { p, statuses: new Set(), names: new Set() });
      const e = m.get(key);
      if (p.r.status) e.statuses.add(p.r.status);
      p.names.forEach((n) => e.names.add(n));
    }));
    stageOrder.filter((s) => byStage.has(s)).forEach((s) => {
      push("    " + s.toUpperCase() + ":");
      Array.from(byStage.get(s).values()).slice(0, 15).forEach(({ p, statuses, names }) => {
        const tag = p.provider ? "[PROV]" : (p.u.host === targetHost || regDomain(p.u.host) === targetReg) ? "[1P]  " : "[3P]  ";
        push("      " + tag + pad(p.r.method || "GET", 5) + " " + p.u.host + p.u.pathname +
          (statuses.size ? "  (" + Array.from(statuses).join("/") + ")" : ""));
        const ids = Array.from(names).filter((n) => PAYFLOW_ID_RE.test(n));
        if (ids.length) push("            fields: [" + ids.slice(0, 14).join(", ") + "]");
      });
    });
    // Identifier chain (names only; values are never captured)
    const reqIds = new Set(), respIds = new Set();
    payReqs.forEach((p) => {
      (p.r.postKeys || []).concat(p.qp).forEach((n) => { if (PAYFLOW_ID_RE.test(n)) reqIds.add(n); });
      (p.r.respSampleKeys || []).forEach((n) => { if (PAYFLOW_ID_RE.test(n)) respIds.add(n); });
    });
    push("");
    push("  Flow identifiers observed (names only, values redacted):");
    push("    sent in requests:     " + (Array.from(reqIds).slice(0, 40).join(", ") || "(none parsed)"));
    push("    returned in responses: " + (Array.from(respIds).slice(0, 40).join(", ") || "(none parsed)"));
    // Observed call order
    push("");
    push("  Observed call order (payment-relevant requests, in capture order):");
    payReqs.slice(0, 30).forEach((p, i) => {
      push("    " + pad(String(i + 1), 3) + (p.provider ? "[PROV] " : "") + pad(p.r.method || "GET", 5) + " " +
        p.u.host + p.u.pathname + (p.r.status ? "  [" + p.r.status + "]" : "") + "   {" + p.stages.join(", ") + "}");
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

  // ---------------------------- 8. Request/response structure summaries
  push(h2("8. REQUEST / RESPONSE STRUCTURE SUMMARIES"));
  const withPost = net.filter((r) => r.postKeys && r.postKeys.length);
  if (withPost.length) {
    push("  Requests carrying a body (keys only, values redacted):");
    withPost.slice(0, 25).forEach((r) => { const u = parseUrl(r.url); push("    * " + (r.method || "POST") + " " + (u ? u.host + u.pathname : r.url) + "  body-keys=[" + r.postKeys.slice(0, 15).join(", ") + "]"); });
  } else push("  No request bodies with parseable keys were observed.");
  const jsonResp = net.filter((r) => /json/i.test(r.mimeType || "") && r.respSampleKeys && r.respSampleKeys.length);
  if (jsonResp.length) {
    push("  JSON responses (top-level keys only):");
    jsonResp.slice(0, 25).forEach((r) => { const u = parseUrl(r.url); push("    * " + (u ? u.host + u.pathname : r.url) + "  -> keys=[" + r.respSampleKeys.slice(0, 15).join(", ") + "]"); });
  }

  // ---------------------------- 9. Frontend/backend relationships
  push(h2("9. FRONTEND / BACKEND RELATIONSHIPS & HOSTS"));
  const hostRows = Array.from(hosts.entries()).sort((a, b) => b[1] - a[1]);
  push("  Hosts contacted (request count):");
  hostRows.slice(0, 40).forEach(([h, c]) => {
    const tp = classifyThirdParty(h);
    push("    " + (firstParty(h) ? "[1P]" : "[3P]") + " " + pad(h, 42) + " x" + c + (tp ? "   -> " + tp : ""));
  });
  push("  First-party registrable domain (approx): " + (targetReg || "?"));

  // ---------------------------- 10. Scripts, modules & dependencies
  push(h2("10. SCRIPTS, MODULES & DEPENDENCIES"));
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
      arr.slice(0, 8).forEach((s) => push("        " + (parseUrl(s.src) ? parseUrl(s.src).pathname : s.src) + (s.module ? "  [module]" : "") + (s.integrity ? "  [SRI]" : "")));
    });
  }

  // ---------------------------- 11. Source maps
  push(h2("11. SOURCE MAPS"));
  const sm = data.sourceMaps || [];
  if (sm.length) {
    sm.forEach((s) => {
      push("  * " + s.url);
      push("      fetched=" + (s.fetched ? "yes (HTTP " + s.status + ", " + s.bytes + " bytes)" : "no") +
        (s.sourceCount != null ? "   original sources=" + s.sourceCount : "") +
        (s.secretsFound ? "   secrets-in-sources=" + s.secretsFound : ""));
      if (s.sampleSources && s.sampleSources.length) push("      sample sources: " + s.sampleSources.slice(0, 6).join(", "));
    });
    push("  NOTE: Exposed source maps let anyone reconstruct original (pre-minified) source.");
  } else push("  No source maps were referenced or fetched.");

  // ---------------------------- 12. Network activity & data flows
  push(h2("12. NETWORK ACTIVITY & DATA FLOWS"));
  const byType = {};
  net.forEach((r) => { const t = r.resourceType || "other"; byType[t] = (byType[t] || 0) + 1; });
  push("  Requests by resource type: " + Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([t, c]) => t + "=" + c).join("  "));
  const thirdParties = {};
  hostRows.forEach(([h]) => { if (!firstParty(h)) { const n = classifyThirdParty(h) || "(uncategorized third-party)"; thirdParties[n] = (thirdParties[n] || 0) + 1; } });
  if (Object.keys(thirdParties).length) { push("  Third-party services involved:"); Object.entries(thirdParties).sort((a, b) => b[1] - a[1]).forEach(([n, c]) => push("    * " + n + "  (" + c + " host[s])")); }
  else push("  No third-party hosts observed.");

  // ---------------------------- 13. Relationships / initiator chains
  push(h2("13. COMPONENT / PAGE / ENDPOINT / DEPENDENCY RELATIONSHIPS"));
  const withInit = net.filter((r) => r.initiator && r.initiator.type);
  if (withInit.length) {
    push("  Request initiators (who triggered each request, sampled):");
    const initCounts = {};
    withInit.forEach((r) => { initCounts[r.initiator.type] = (initCounts[r.initiator.type] || 0) + 1; });
    push("    by initiator type: " + Object.entries(initCounts).map(([t, c]) => t + "=" + c).join("  "));
    withInit.filter((r) => /xhr|fetch/i.test(r.resourceType || "")).slice(0, 20).forEach((r) => {
      const u = parseUrl(r.url); const src = (r.initiator.url ? parseUrl(r.initiator.url) : null);
      push("    * " + (u ? u.pathname : r.url) + "   <- " + r.initiator.type + (src ? " (" + src.host + src.pathname + ")" : ""));
    });
  } else push("  Initiator information was not available for captured requests.");

  // ---------------------------- 14. Cookies & storage
  push(h2("14. COOKIES & BROWSER STORAGE (names/keys only; values redacted)"));
  const st = dom.storage || {};
  push("  Session cookies applied for scan: " + (scan.sessionInfo ? scan.sessionInfo.cookieCount : 0));
  if (scan.sessionCookieNames && scan.sessionCookieNames.length) push("    names: " + scan.sessionCookieNames.join(", "));
  push("  document.cookie names (page-visible): " + ((st.documentCookieNames || []).join(", ") || "(none)"));
  push("  localStorage keys: " + ((st.localStorageKeys || []).join(", ") || "(none)"));
  push("  sessionStorage keys: " + ((st.sessionStorageKeys || []).join(", ") || "(none)"));

  // ---------------------------- 15. Secret exposure
  push(h2("15. SENSITIVE CREDENTIAL & SECRET EXPOSURE FINDINGS"));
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

  // ---------------------------- 16. Confidence-categorized findings
  push(h2("16. FINDINGS BY CONFIDENCE"));
  const confirmed = [], inferred = [], unverified = [], unknown = [];

  // CONFIRMED (directly observed facts)
  if (auth.ok) confirmed.push("Target responded to authenticated request: HTTP " + (auth.status || "?") + " at " + ((auth.dom && auth.dom.location && auth.dom.location.href) || auth.finalUrl || targetUrl) + ".");
  if (net.length) confirmed.push(net.length + " network request(s) across " + hosts.size + " host(s) were directly observed.");
  if (apiEndpoints.length) confirmed.push(apiEndpoints.length + " distinct API/data endpoint(s) were observed being called by the page.");
  if (pw.providerScripts && pw.providerScripts.length) confirmed.push("Known paywall-provider script(s) loaded: " + pw.providerScripts.join(", ") + ".");
  if (dom.jsonld && dom.jsonld.some((b) => "isAccessibleForFree" in b)) confirmed.push("schema.org isAccessibleForFree marker present in page JSON-LD.");
  if (pw.overlayElements) confirmed.push(pw.overlayElements + " blocking overlay element(s) (fixed, high z-index) present in authenticated DOM.");
  if (pw.blurredElements) confirmed.push(pw.blurredElements + " element(s) with CSS blur present (common 'teaser' paywall technique).");
  fails.forEach((f) => confirmed.push("Secret pattern '" + f.label + "' matched in " + f.source + " (value redacted)."));
  if (dom.frameworks && dom.frameworks.length) confirmed.push("Front-end stack fingerprints: " + dom.frameworks.join(", ") + ".");

  // INFERRED (reasoned, clearly labeled)
  const gc2 = (guest && guest.dom && guest.dom.content) || null;
  if (gc2 && ac.wordCountApprox != null) {
    const delta = (ac.wordCountApprox || 0) - (gc2.wordCountApprox || 0);
    if (delta > 100) inferred.push("Authenticated view exposes ~" + delta + " more words than guest view -> session likely unlocks gated content (INFERENCE from content delta).");
    else if (delta < -100) inferred.push("Guest view shows more text than authenticated view -> authenticated view may replace article with account UI (INFERENCE).");
    else inferred.push("Authenticated and guest content volume are similar (Δ~" + delta + " words) -> paywall gating not clearly reflected in raw text (INFERENCE; may be client-side obscuring or server gating).");
  }
  if ((pw.totalIndicators || 0) > 0 || (pw.providerScripts || []).length || (dom.jsonld || []).some((b) => b.isAccessibleForFree === false))
    inferred.push("Page exhibits paywall characteristics (indicators/provider/JSON-LD) -> this is a gated/paywalled surface (INFERENCE from combined signals).");
  if (scan.authContext && scan.authContext.mechanisms && scan.authContext.mechanisms.length)
    inferred.push("Authentication appears to use: " + scan.authContext.mechanisms.join(", ") + " (INFERENCE from observed headers/cookies/storage).");
  susp.forEach((f) => inferred.push("Possible secret near '" + (f.keyName || "?") + "' in " + f.source + " - low confidence, treat as INFERENCE until verified."));

  // UNVERIFIED (observed but not confirmed)
  net.filter((r) => /xhr|fetch/i.test(r.resourceType || "") && !r.bodyCaptured).slice(0, 15).forEach((r) => {
    const u = parseUrl(r.url); unverified.push("Endpoint observed but response body not captured: " + (r.method || "GET") + " " + (u ? u.host + u.pathname : r.url) + ".");
  });
  if (data.bodies && data.bodies.skipped) unverified.push(data.bodies.skipped + " response bodies were skipped (size/type caps) and not secret-scanned.");

  // UNKNOWN / NOT OBSERVED
  unknown.push("Server-side entitlement/authorization logic: NOT OBSERVABLE from the client. This tool cannot confirm whether the server enforces access - only what the browser sees.");
  if (!(guest && guest.ok)) unknown.push("Guest (unauthenticated) comparison: NOT AVAILABLE, so the exact access difference could not be measured.");
  if (!apiEndpoints.some((e) => /entitle|subscription|access|member|paywall|account|me\b|user/i.test(e.path))) unknown.push("No obvious entitlement/subscription API endpoint was observed by name (UNKNOWN - may be server-rendered or named differently).");
  unknown.push("Whether any observed endpoint is exploitable for access-without-payment: NOT TESTED (this tool only maps and observes; it does not attempt bypass).");

  const renderList = (title, arr) => { push("  " + title + ":"); if (!arr.length) { push("    (none)"); } else arr.forEach((x) => push("    - " + x)); push(""); };
  renderList("CONFIRMED (directly observed)", confirmed);
  renderList("INFERRED (reasoned from evidence - verify)", inferred);
  renderList("UNVERIFIED / UNRESOLVED (observed, not confirmed)", unverified);
  renderList("NOT OBSERVED / UNKNOWN", unknown);

  // ---------------------------- 17. Additional discoveries + errors
  push(h2("17. ADDITIONAL DISCOVERIES & SCAN DIAGNOSTICS"));
  if (dom.inlineSourceMaps && dom.inlineSourceMaps.length) push("  Inline sourceMappingURL references: " + dom.inlineSourceMaps.join(", "));
  if (dom.errors && dom.errors.length) push("  In-page analyzer non-fatal errors: " + dom.errors.slice(0, 8).join(" | "));
  if (data.diagnostics && data.diagnostics.length) data.diagnostics.forEach((d) => push("  * " + d));
  if (auth.loadError) push("  Authenticated load error: " + auth.loadError);
  push("");
  push(line("="));
  push("END OF REPORT - " + (net.length) + " requests | " + hosts.size + " hosts | " +
    apiEndpoints.length + " API endpoints | " + fails.length + " confirmed + " + susp.length + " suspected secret findings");
  push("All findings are evidence-based observations from this scan. Nothing is fabricated.");
  push(line("="));

  return L.join("\n") + "\n";
}

module.exports = { buildReport, regDomain, classifyThirdParty };
