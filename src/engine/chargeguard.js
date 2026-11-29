"use strict";

// Charge guard for Record Flow (on by default): requests that would CONFIRM a
// real payment at known payment-provider endpoints are cancelled through
// session.webRequest.onBeforeRequest, and every block is journaled so the
// report lists it. Tokenization, element loading and merchant-side calls are
// not touched (the merchant's own server is not a known PSP endpoint).
// Never the Fetch domain: nothing is rewritten, only cancelled.

const RULES = [
  { id: "stripe.confirm", host: /(^|\.)api\.stripe\.com$/i, path: /^\/v1\/(payment_intents|setup_intents)\/[^/]+\/confirm$|^\/v1\/payment_pages\/[^/]+\/confirm$|^\/v1\/checkout\/sessions\/[^/]+\/confirm$|^\/v1\/invoices\/[^/]+\/pay$|^\/v1\/charges$|^\/v1\/payment_intents$|^\/v1\/subscriptions$/ },
  { id: "paypal.capture", host: /(^|\.)paypal\.com$/i, path: /\/v2\/checkout\/orders\/[^/]+\/(capture|authorize)$|\/v1\/payments\/payment\/[^/]+\/execute$|\/smart\/api\/order\/[^/]+\/(capture|authorize|pay)|\/graphql.*approve/i },
  { id: "adyen.payments", host: /(^|\.)(checkout-(live|test)|checkoutshopper-(live|test)[\w-]*)\.adyen\.com$/i, path: /\/v\d+\/payments(\/details)?$|\/services\/PaymentInitiation/i },
  { id: "braintree.transaction", host: /(braintreegateway|braintree-api)\.com$/i, path: /\/transactions?$|\/transaction\/sale/i },
  { id: "paddle.pay", host: /(^|\.)paddle\.com$/i, path: /\/(pay|transactions\/[^/]+\/(pay|complete)|checkout\/[^/]+\/pay)$/i },
  { id: "klarna.order", host: /(^|\.)klarna\.(com|net)$/i, path: /\/payments\/v1\/authorizations\/[^/]+\/order$|\/place-?order/i },
  { id: "square.payments", host: /(^|\.)squareup(sandbox)?\.com$/i, path: /^\/v2\/payments$/ },
  { id: "mollie.payments", host: /^api\.mollie\.com$/i, path: /^\/v2\/payments$/ },
  { id: "checkoutcom.payments", host: /^api\.(sandbox\.)?checkout\.com$/i, path: /^\/payments$/ },
  { id: "recurly.purchase", host: /(^|\.)recurly\.com$/i, path: /\/purchases?$/i },
  { id: "chargebee.checkout", host: /(^|\.)chargebee\.com$/i, path: /\/api\/v2\/(hosted_pages\/[^/]+\/checkout_new|subscriptions|invoices\/[^/]+\/collect_payment)$/i },
];
const URL_FILTERS = ["*://*.stripe.com/*", "*://*.paypal.com/*", "*://*.adyen.com/*", "*://*.braintreegateway.com/*", "*://*.braintree-api.com/*", "*://*.paddle.com/*", "*://*.klarna.com/*", "*://*.klarna.net/*", "*://*.squareup.com/*", "*://*.squareupsandbox.com/*", "*://api.mollie.com/*", "*://*.checkout.com/*", "*://*.recurly.com/*", "*://*.chargebee.com/*"];

function match(method, url) {
  if (!/^(POST|PUT|PATCH)$/i.test(method || "")) return null;
  let u; try { u = new URL(url); } catch (e) { return null; }
  for (const r of RULES) if (r.host.test(u.hostname) && r.path.test(u.pathname)) return r.id;
  return null;
}

// install(ses, onBlock) -> { uninstall() }
function install(ses, onBlock) {
  try {
    ses.webRequest.onBeforeRequest({ urls: URL_FILTERS }, (details, cb) => {
      const rule = match(details.method, details.url);
      if (rule) { try { onBlock({ rule, method: details.method, url: details.url, resourceType: details.resourceType }); } catch (e) {} cb({ cancel: true }); }
      else cb({});
    });
  } catch (e) { return { ok: false, error: e.message, uninstall() {} }; }
  return { ok: true, uninstall() { try { ses.webRequest.onBeforeRequest(null); } catch (e) {} } };
}

module.exports = { match, install, RULES, URL_FILTERS };
