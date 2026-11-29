"use strict";

// Paywall / subscription / identity vendor catalog (from the paywall research,
// docs/research/03-paywall-detection.md). Each vendor lists signals by class:
//   hosts     request hostnames            endpoints  request path patterns
//   globals   page JS globals (probe)      cookies    cookie names
//   storage   localStorage/sessionStorage  dom        DOM markers (selectors)
//   html      raw-HTML markers
// A vendor is CONFIRMED only with >= 2 independent signal classes; one class
// is INFERRED. `kind` separates walls from analytics/identity/billing/CMP.

const V = (id, name, kind, s) => Object.assign({ id, name, kind }, s);

const VENDORS = [
  V("piano", "Piano (Composer / VX / ID, Tinypass)", "paywall", { hosts: /(^|\.)(tinypass\.com|piano\.io)$/i, endpoints: /\/xbuilder\/experience\/(load|execute)|\/checkout\/offer\/show|\/api\/v3\/access\/|\/id\/api\/v1\//i, globals: ["tp"], cookies: /^(__tbc|__pat|__pvi|xbc|__utp|__pil|__tac|_pc_)/, storage: /^(_pc_|pnespsdk_|__tbc)/, dom: [".tp-modal", ".tp-backdrop", ".tp-iframe-wrapper", "body.tp-modal-open"] }),
  V("cxense", "Cxense / Piano Analytics", "analytics", { hosts: /(^|\.)(cxense\.com|aticdn\.net)$/i, globals: ["cX", "pa"], cookies: /^(cX_P|cX_G|cX_S|gckp|_pcid|_pctx)$/ }),
  V("zephr", "Zephr", "paywall", { hosts: /(^|\.)zephr\.com$/i, endpoints: /\/zephr\/(decision-engine|feature-decisions|feature-transformations)|\/blaize\/decision-engine/i, globals: ["zephrBrowser", "Zephr"], cookies: /^(blaize_session|blaize_tracking_id|blaize_jwt)$/, html: /ZEPHR_FEATURE/ }),
  V("poool", "Poool", "paywall", { hosts: /(^|\.)poool\.fr$/i, globals: ["Access", "Audit"], dom: ["[data-poool]", "#poool-widget"] }),
  V("supertab", "Laterpay / Supertab", "paywall", { hosts: /(^|\.)(laterpay\.net|supertab\.co)$/i, globals: ["Supertab", "SupertabInit"] }),
  V("pelcro", "Pelcro", "paywall", { hosts: /(^|\.)pelcro\.com$/i, globals: ["Pelcro"], dom: ["[class*='pelcro-']"] }),
  V("sophi", "Sophi", "paywall", { hosts: /(^|\.)sophi\.io$/i, globals: ["sophi", "sophiTag"] }),
  V("arc", "Arc XP subscriptions", "paywall", { hosts: /(^|\.)arcpublishing\.com$/i, endpoints: /\/arc\/subs\/p\.js|\/sales\/public\/v1\/entitlements|\/identity\/public\/v1\//i, globals: ["ArcP", "ArcPOptions", "Fusion"], storage: /^(ArcP|ArcId\.)/ }),
  V("evolok", "Evolok", "paywall", { hosts: /(^|\.)evolok\.(net|com)$/i, globals: ["EV"] }),
  V("memberful", "Memberful", "paywall", { hosts: /(^|\.)memberful\.com$/i, globals: ["Memberful", "MemberfulOptions"], dom: ["a[href*='.memberful.com/checkout']"] }),
  V("ghost", "Ghost members", "paywall", { endpoints: /\/members\/api\/(member|session)\//i, cookies: /^ghost-members-ssr/, dom: ["script[data-ghost][data-key]", "[data-portal]", "[data-members-form]", ".gh-post-upgrade-cta"] }),
  V("substack", "Substack", "paywall", { hosts: /(^|\.)(substack\.com|substackcdn\.com)$/i, globals: ["_preloads"], cookies: /^substack\.(sid|lli)$/, dom: [".paywall-title", ".available-content"] }),
  V("steady", "Steady", "paywall", { hosts: /(^|\.)(steadyhq\.com|steadycdn\.com)$/i, dom: ["#steady_paywall"] }),
  V("patreon", "Patreon", "membership", { hosts: /(^|\.)patreon\.com$/i, dom: ["a[data-patreon-widget-type]"] }),
  V("leaky", "Leaky Paywall (WordPress)", "paywall", { endpoints: /\/wp-content\/plugins\/leaky-paywall\//i, dom: [".leaky_paywall_message_wrap", "#leaky_paywall_message"] }),
  V("memberpress", "MemberPress (WordPress)", "paywall", { endpoints: /\/wp-content\/plugins\/memberpress\/|\/wp-json\/mp\/v1\//i, dom: [".mepr-unauthorized-message"] }),
  V("pmpro", "Paid Memberships Pro (WordPress)", "paywall", { endpoints: /\/wp-content\/plugins\/paid-memberships-pro\//i, dom: [".pmpro_content_message"] }),
  V("rcp", "Restrict Content Pro (WordPress)", "paywall", { endpoints: /\/wp-content\/plugins\/restrict-content(-pro)?\//i, dom: ["[class^='rcp_']"] }),
  V("wcm", "WooCommerce Memberships", "paywall", { dom: [".wc-memberships-restriction-message"] }),
  V("pico", "Pico", "paywall", { hosts: /(^|\.)pico\.tools$/i, globals: ["Pico"] }),
  V("admiral", "Admiral (adblock / subscription walls)", "adwall", { hosts: /(^|\.)getadmiral\.com$/i, globals: ["admiral"] }),
  V("fewcents", "Fewcents", "paywall", { hosts: /(^|\.)fewcents\.co$/i }),
  V("axate", "Axate", "paywall", { hosts: /(^|\.)axate\.io$/i, cookies: /^axate_display$/, dom: ["#axate-wallet"] }),
  V("pigeon", "Pigeon", "paywall", { hosts: /(^|\.)pigeon\.io$/i, globals: ["Pigeon"] }),
  V("ezoic", "Ezoic subscriptions", "paywall", { globals: ["ezsubscriptions"] }),
  V("swg", "Google Subscribe with Google / Extended Access", "paywall", { hosts: /^news\.google\.com$/i, endpoints: /\/swg\/(js\/v1\/swg(-basic|-gaa)?\.js|_\/api\/v1\/publication\/)/i, globals: ["SWG", "SWG_BASIC", "GaaMetering", "GaaMeteringRegwall"] }),
  V("amp", "AMP access / subscriptions", "paywall", { hosts: /(^|\.)cdn\.ampproject\.org$/i, endpoints: /amp-(subscriptions|access)/i, dom: ["script#amp-subscriptions", "script#amp-access", "[subscriptions-section]", "[amp-access]", "section[encrypted]", "script[cryptokeys]"] }),
  V("contentpass", "contentpass (consent-or-pay)", "consent", { hosts: /(^|\.)contentpass\.net$/i, globals: ["cpBaseUrl"] }),
  V("didomi", "Didomi CMP", "consent", { hosts: /(^|\.)privacy-center\.org$/i, globals: ["Didomi"], cookies: /^didomi_token$/ }),
  V("onetrust", "OneTrust CMP", "consent", { hosts: /(^|\.)cookielaw\.org$/i, globals: ["OneTrust", "OptanonWrapper"], cookies: /^(OptanonConsent|OptanonAlertBoxClosed)$/ }),
  V("sourcepoint", "Sourcepoint CMP", "consent", { hosts: /(^|\.)privacy-mgmt\.com$/i, cookies: /^_sp_/ }),
  V("tcf", "IAB TCF CMP", "consent", { globals: ["__tcfapi"], cookies: /^euconsent-v2$/ }),
  V("stripe", "Stripe (billing)", "billing", { hosts: /(^|\.)stripe\.(com|network)$/i, globals: ["Stripe"] }),
  V("chargebee", "Chargebee", "billing", { hosts: /(^|\.)chargebee\.com$/i, globals: ["Chargebee"], dom: ["[data-cb-type]"] }),
  V("recurly", "Recurly", "billing", { hosts: /(^|\.)recurly\.com$/i, globals: ["recurly"] }),
  V("paddle", "Paddle", "billing", { hosts: /(^|\.)paddle\.com$/i, globals: ["Paddle"] }),
  V("auth0", "Auth0", "identity", { hosts: /(^|\.)auth0\.com$/i, storage: /^@@auth0spajs@@/ }),
  V("okta", "Okta", "identity", { hosts: /(^|\.)(okta|oktacdn)\.com$/i, storage: /^okta-token-storage$/ }),
  V("cognito", "Amazon Cognito", "identity", { hosts: /(^|\.)(amazoncognito\.com)$|^cognito-idp\./i, storage: /^CognitoIdentityServiceProvider\./ }),
  V("firebase", "Firebase Auth", "identity", { hosts: /^(identitytoolkit|securetoken)\.googleapis\.com$/i, storage: /^firebase:authUser:/ }),
  V("supabase", "Supabase Auth", "identity", { hosts: /\.supabase\.co$/i, storage: /^sb-.*-auth-token$/ }),
  V("clerk", "Clerk", "identity", { hosts: /\.clerk\.accounts\.dev$/i, globals: ["Clerk"], cookies: /^(__session|__client_uat)$/ }),
];

// Every selector and global any vendor uses (fed to the in-page scans).
const VENDOR_SELECTORS = Array.from(new Set(VENDORS.flatMap((v) => v.dom || [])));
const VENDOR_GLOBALS = Array.from(new Set(VENDORS.flatMap((v) => v.globals || [])));

module.exports = { VENDORS, VENDOR_SELECTORS, VENDOR_GLOBALS };
