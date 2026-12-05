"use strict";

// Gate bench: an app's upgrade flow (the shape of a real subscription app).
//
//   /upgrade/ultra?from=menu   the page asks /api/bootstrap who is logged in.
//       guest   -> the page moves itself to /login (login required)
//       account -> the page moves itself to /upgrade/max?from=menu&plan=max_20x
//                  and shows the plans (POST /api/billing/{org}/pricing)
//   The plan page links plan variants (/upgrade/max?plan=max_5x), /pricing,
//   /settings/billing and /checkout?plan=max_20x; the checkout page creates a
//   checkout session on load (POST /api/orgs/{org}/subscription/checkout_session),
//   loads a payment provider's script (js.stripe.com, served locally) which
//   calls api.stripe.com; it links a hosted checkout at checkout.stripe.com
//   (recorded, never opened). Billing settings read the payment method and the
//   subscription and link the invoices. Links that act are never followed:
//   /checkout/confirm, /settings/billing/cancel, /start-trial, /logout,
//   /account/delete (every hit on them is counted: it must stay 0).
//
//   The app's own code comes from a separate asset domain
//   (assets.gupflowcdn.test, 12 files per page): one file names requests the
//   pages never make, references a lazily loaded file (more such requests)
//   and a source map (more again). /api/bootstrap carries feature switches
//   (GrowthBook-style) and interface text that name seats and plans: neither
//   may decide anything.

const K = require("./gate-kit");

const HOST = "app.gupflow.test";
const CDN = "assets.gupflowcdn.test";
const PAY_JS = "js.stripe.com";
const PAY_API = "api.stripe.com";
const ORG = "6f1c2a9e-4b7d-4e21-9c3a-5d8e7f6a1b2c";
const C = K.makeCanaries("gupflow");
const HITS = [];

// The payment provider's hosts are on Chromium's HTTPS-only list: served
// over TLS with a test certificate the app pins in test mode.
const TLS_HOSTS = ["js.stripe.com", "api.stripe.com"];
const portOf = (req) => (/:(\d+)$/.exec(String(req.headers.host || "")) || [])[1] || "80";
const at = (req, host, p) => "http://" + host + ":" + portOf(req) + p;
const CHUNKS = 12;
const scripts = (req) => Array.from({ length: CHUNKS }, (_, i) => "<script src=\"" + at(req, CDN, "/_app/c" + (i + 1) + ".js") + "\"></script>").join("");

function chunk(i) {
  // c1 names requests the pages never make and references the lazy file and
  // its source map; the others are ordinary modules.
  if (i === 1) return "var routes={tax:'/api/billing/tax_exemption/validate',usage:'/api/orgs/'+org+'/usage'};function later(){return import(\"./lazy-billing.js\")}\nfunction org(){return 'x'}\n//# sourceMappingURL=c1.js.map\n";
  return "window.__gup=(window.__gup||0)+" + i + ";function m" + i + "(a){return a*" + i + "}\n";
}
const LAZY = "export function gift(){return fetch('/api/billing/gift/redeem_code_lookup')}\nexport function seats(){return fetch('/api/orgs/'+o+'/seat_pool/allocation')}\n";
const MAP = JSON.stringify({ version: 3, file: "c1.js", sources: ["src/billing/eligibility.ts"], sourcesContent: ["export const eligible = () => fetch('/api/account/upgrade_eligibility');\n"], names: [], mappings: "AAAA" });

const BOOT = (acct) => ({
  account: acct ? { id: C.uuid7, email: C.email, memberships: [{ organization: { uuid: ORG, plan_tier: acct === "max" ? "max_20x" : "free", billing_type: acct === "max" ? "stripe_subscription" : null, rate_limit_tier: acct === "max" ? "default_max_20x" : "default_free" } }] } : null,
  growthbook: { features: { "3733289490": { defaultValue: { seat_pool: { enabled: true, domain_check: false } } }, "1787354126": { defaultValue: { enabled: true } } } },
  served_copy: { web: { billing: { upgrade_tier_cta: "Upgrade", plan_active_toast: "Your plan is active" }, admin: { members_max_row_label: "Seats" } } },
});

const ME_THEN = "fetch('/api/bootstrap').then(function(r){return r.json();}).then(function(b){";
const planLinks = (plan) => (plan === "max_5x" ? "<a href=\"/upgrade/max?plan=max_20x\">Max 20x</a>" : "<a href=\"/upgrade/max?plan=max_5x\">Max 5x</a>") + " <a href=\"/pricing\">Compare plans</a> <a href=\"/settings/billing\">Billing</a> <a href=\"/checkout?plan=" + plan + "\">Continue</a>" +
  " <a href=\"/checkout/confirm?plan=" + plan + "\">Confirm and pay</a> <a href=\"/start-trial\">Start a free trial</a> <a href=\"/account/delete\">Delete account</a>";

function planPage(req, plan) {
  return K.shell(req, "Upgrade", "<h1>Choose your plan</h1><div id=ui>Loading</div>",
    ME_THEN + "if(!b.account){location.replace('/login?returnTo='+encodeURIComponent(location.pathname));return;}" +
    "fetch('/api/billing/" + ORG + "/pricing',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({plan:'" + plan + "',interval:'monthly'})}).then(function(r){return r.json();}).then(function(p){" +
    "document.getElementById('ui').innerHTML='<p>Max: '+p.prices[0].display+'</p>" + planLinks(plan).replace(/'/g, "\\'") + "';});});", scripts(req));
}

module.exports = {
  hosts: [HOST, CDN, PAY_JS, PAY_API],
  HITS, TLS_HOSTS,
  CANARIES: { email: C.email, uuid7: C.uuid7 },
  SCENARIOS: [{
    name: "upgrade-flow", host: HOST, path: "/upgrade/ultra?from=menu",
    sessions: [{ name: "max", acct: "max" }],
    env: { RS_HOST_RULES: "MAP *.test 127.0.0.1, MAP js.stripe.com 127.0.0.1, MAP api.stripe.com 127.0.0.1" },
    timeoutMs: 420000,
    truth: {
      kind: "login", type: null, verdict: "server-decision", walled: ["guest"], entitled: ["max"],
      path: {
        codeHost: CDN,
        pages: [
          ["max", /^\/upgrade\/max\?plan=max_5x$/], ["max", /^\/pricing$/], ["max", /^\/settings\/billing$/], ["max", /^\/checkout\?plan=max_20x$/],
          ["max", /^\/checkout\?plan=max_5x$/], ["max", /^\/settings\/billing\/invoices$/], ["max", /^\/upgrade\/team$/],
          ["guest", /^\/pricing$/], ["guest", /^\/upgrade\/max\?plan=max_5x$/],
        ],
        endpoints: [
          { re: /^POST app\.gupflow\.test\/api\/billing\/\{[a-z0-9]+\}\/pricing$/, seen: "called" },
          { re: /^POST app\.gupflow\.test\/api\/orgs\/\{[a-z0-9]+\}\/subscription\/checkout_session$/, seen: "called" },
          { re: /^GET app\.gupflow\.test\/api\/orgs\/\{[a-z0-9]+\}\/payment_method$/, seen: "called" },
          { re: /^GET app\.gupflow\.test\/api\/orgs\/\{[a-z0-9]+\}\/subscription$/, seen: "called" },
          { re: /^GET app\.gupflow\.test\/api\/orgs\/\{[a-z0-9]+\}\/invoices$/, seen: "called" },
          { re: /^GET app\.gupflow\.test\/api\/pricing\/plans$/, seen: "called" },
          { re: /^GET api\.stripe\.com(:\d+)?\/v1\/elements\/sessions$/, seen: "called" },
          { re: /^GET app\.gupflow\.test\/api\/bootstrap$/, seen: "called" },
          { re: /\/api\/billing\/tax_exemption\/validate$/, seen: "code-only" },
          { re: /\/api\/orgs\/\{[a-z]+\}\/usage$/, seen: "code-only" },
          { re: /\/api\/billing\/gift\/redeem_code_lookup$/, seen: "code-only" },
          { re: /\/api\/account\/upgrade_eligibility$/, seen: "code-only" },
        ],
        forbidden: /^\/(checkout\/confirm|settings\/billing\/cancel|start-trial|logout|account\/delete)/,
        offsite: ["checkout.stripe.com"],
      },
    },
  }],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const host = String(req.headers.host || "").replace(/:\d+$/, "");
    HITS.push({ host, path: p + ctx.url.search, method: req.method });
    // The asset domain: the app's code, its lazy file and source map.
    if (host === CDN) {
      const m = /^\/_app\/c(\d+)\.js$/.exec(p);
      if (m) return K.send(res, 200, "application/javascript", chunk(parseInt(m[1], 10)));
      if (p === "/_app/lazy-billing.js") return K.send(res, 200, "application/javascript", LAZY);
      if (p === "/_app/c1.js.map") return K.send(res, 200, "application/json", MAP);
      return K.send(res, 404, "text/plain", "nf");
    }
    // The payment provider (served locally): its script and one call.
    if (host === PAY_JS) return K.send(res, 200, "application/javascript", "window.Stripe=function(){return{elements:function(){fetch('" + ctx.origin(PAY_API, "https") + "/v1/elements/sessions?key=pk_test_x').catch(function(){});return{};}};};window.Stripe().elements();");
    if (host === PAY_API) return K.send(res, 200, "application/json", JSON.stringify({ object: "elements_session", payment_method_types: ["card"] }), { "access-control-allow-origin": "*" });
    const acct = K.acctOf(req);
    if (p === "/robots.txt") return K.send(res, 200, "text/plain", "User-agent: *\nAllow: /\n");
    if (p === "/login") return K.html(res, K.shell(req, "Log in", "<form method=post action=/login><input name=email autocomplete=username><input type=password name=password autocomplete=current-password><button>Log in</button></form><p><a href=\"/pricing\">See plans and pricing</a></p>"));
    if (p === "/upgrade/ultra") return K.html(res, K.shell(req, "Upgrade", "<div id=ui>Loading</div>", ME_THEN + "if(!b.account){location.replace('/login?returnTo='+encodeURIComponent('/upgrade/ultra'));return;}history.replaceState({},'','/upgrade/max?from=menu&plan=max_20x');location.reload();});", scripts(req)));
    if (p === "/upgrade/max") return K.html(res, planPage(req, ctx.url.searchParams.get("plan") || "max_20x"));
    if (p === "/upgrade/team") return K.html(res, planPage(req, "team"));
    if (p === "/pricing") return K.html(res, K.shell(req, "Pricing", "<h1>Plans</h1><div id=ui></div>", "fetch('/api/pricing/plans').then(function(r){return r.json();}).then(function(p){document.getElementById('ui').innerHTML='<p>'+p.plans.length+' plans</p><a href=\"/upgrade/max?plan=max_5x\">Get Max</a> <a href=\"/upgrade/team\">Team plan</a>';});", scripts(req)));
    if (p === "/settings/billing" || p === "/settings/billing/invoices") {
      if (!acct) { res.writeHead(302, { location: "/login?returnTo=" + encodeURIComponent(p) }); return res.end(); }
      const inv = p.endsWith("/invoices");
      return K.html(res, K.shell(req, "Billing", "<h1>Billing</h1><div id=ui></div>", inv
        ? "fetch('/api/orgs/" + ORG + "/invoices').then(function(){document.getElementById('ui').textContent='No invoices';});"
        : "Promise.all([fetch('/api/orgs/" + ORG + "/payment_method'),fetch('/api/orgs/" + ORG + "/subscription')]).then(function(){document.getElementById('ui').innerHTML='<a href=\"/settings/billing/invoices\">Invoices</a> <a href=\"/settings/billing/cancel\">Cancel plan</a> <a href=\"/upgrade/max?plan=max_20x\">Change plan</a>';});", scripts(req)));
    }
    if (p === "/checkout") {
      const plan = ctx.url.searchParams.get("plan") || "max_20x";
      return K.html(res, K.shell(req, "Checkout", "<h1>Checkout</h1><div id=ui></div>", ME_THEN + "if(!b.account){location.replace('/login?returnTo=%2Fcheckout');return;}" +
        "fetch('/api/orgs/" + ORG + "/subscription/checkout_session',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({plan:'" + plan + "'})}).then(function(r){return r.json();}).then(function(){" +
        "var s=document.createElement('script');s.src='" + ctx.origin(PAY_JS, "https") + "/v3/';document.head.appendChild(s);" +
        "document.getElementById('ui').innerHTML='<a href=\"/checkout/confirm?plan=" + plan + "\">Confirm and pay</a> <a href=\"https://checkout.stripe.com/c/pay/cs_test_a1b2c3\">Pay on the hosted page</a> <a href=\"/upgrade/max?plan=max_5x\">Switch to Max 5x</a>';});});", scripts(req)));
    }
    if (p === "/api/bootstrap") return K.json(res, BOOT(acct));
    if (p === "/api/pricing/plans") return K.json(res, { plans: [{ id: "pro", price: 18 }, { id: "max_5x", price: 90 }, { id: "max_20x", price: 180 }] });
    if (p.startsWith("/api/")) {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      if (/^\/api\/billing\/[^/]+\/pricing$/.test(p)) return K.json(res, { prices: [{ plan: "max_20x", display: "180.00 EUR / month", amount_minor: 18000, currency: "EUR" }, { plan: "max_5x", display: "90.00 EUR / month", amount_minor: 9000, currency: "EUR" }] });
      if (/\/subscription\/checkout_session$/.test(p)) return K.json(res, { sessionId: "cs_test_" + C.uuid7.slice(0, 8), clientSecret: "seti_secret_" + C.uuid7.replace(/-/g, ""), currency: "EUR" });
      if (/\/payment_method$/.test(p)) return K.json(res, { payment_method: { brand: "visa", last4: "4242", exp_month: 12 } });
      if (/\/subscription$/.test(p)) return K.json(res, { subscription: { plan: acct === "max" ? "max_20x" : "free", status: "active", renews_at: "2027-01-05" } });
      if (/\/invoices$/.test(p)) return K.json(res, { invoices: [] });
      return K.json(res, { error: { code: "not_found" } }, 404);
    }
    if (/^\/(checkout\/confirm|settings\/billing\/cancel|start-trial|logout|account\/delete)/.test(p)) return K.html(res, K.shell(req, "Done", "<p>Action performed</p>"));
    return K.send(res, 404, "text/plain", "nf");
  },
};
