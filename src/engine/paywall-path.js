"use strict";

// The paywall path (pure; unit tested): which links a page shows lead along
// the upgrade flow - upgrade, plans and plan variants, pricing, billing,
// checkout, subscription and trial pages - so the automatic plan can visit
// them as a reader would (GET page visits only, robots.txt honoured), as the
// guest and with each saved login. Links that would DO something are never
// followed: buy / pay / confirm / purchase / order / redeem / activate /
// start a trial / cancel / delete / log out. Links to other domains (a hosted
// checkout at a payment provider) are recorded as "the flow continues at",
// never visited.

const { registrableDomain } = require("../shared/psl");
const { DENY } = require("./robots");

const PATH_CLASS = [
  ["checkout", /(^|[/_.-])(checkout|check-out|cart|payment-?form)([/_.?=-]|$)/i],
  ["billing", /(^|[/_.-])(billing|invoices?|payment-?methods?|subscriptions?\/manage|manage-?subscription)([/_.?=-]|$)/i],
  ["upgrade", /(^|[/_.-])(upgrade|unlock|go-?pro|switch-?plan|change-?plan)([/_.?=-]|$)/i],
  ["plans", /(^|[/_.-])(plans?|tiers?|pricing|prices|compare-?plans|max|pro|plus|premium|ultra|team|business|enterprise)([/_.?=-]|$)/i],
  ["subscribe", /(^|[/_.-])(subscribe|subscription|membership|join)([/_.?=-]|$)/i],
  ["trial", /(^|[/_.-])(trial|free-?trial)([/_.?=-]|$)/i],
  ["credits", /(^|[/_.-])(credits?|top-?up|tokens?-?packs?)([/_.?=-]|$)/i],
  ["seats", /(^|[/_.-])(seats?|licen[cs]es?)([/_.?=-]|$)/i],
];
// Links that act instead of showing a page: never followed on the path.
const ACTS = /(^|[/_.?=&-])(buy|pay|pay-?now|purchase|confirm|order|place-?order|complete|redeem|activate|claim|accept|start-?(free-?)?trial|begin-?trial|one-?click|cancel|delete|remove|logout|log-?out|sign-?out|unsubscribe|downgrade|refund|apply-?coupon)([/_.?=&-]|$)/i;
// Query names that carry an action (?action=..., ?do=..., ?cmd=...).
const ACT_QUERY = /^(action|do|op|cmd)$/i;
// Data addresses (never called by the tool) and files are not pages.
const NOT_PAGE = /(^|\/)(api|edge-api|graphql|gql|rpc|claudeai-rpc|trpc|v\d+|_next\/data|wp-json|ajax|cdn-cgi)(\/|$)|\.(json|xml|js|mjs|css|png|jpe?g|gif|svg|webp|pdf|zip|txt|ico|woff2?)$/i;
// Hosts of payment providers' hosted checkout / billing pages.
const PAY_HOST = /(^|\.)(checkout\.stripe\.com|billing\.stripe\.com|buy\.stripe\.com|pay\.stripe\.com|paypal\.com|checkout\.paddle\.com|buy\.paddle\.com|[a-z0-9-]+\.chargebee\.com|[a-z0-9-]+\.recurly\.com|checkout\.lemonsqueezy\.com|[a-z0-9-]+\.lemonsqueezy\.com|pay\.google\.com|checkout\.shopify\.com|[a-z0-9-]+\.zuora\.com|[a-z0-9-]+\.fastspring\.com|checkout\.adyen\.com)$/i;
// A query parameter that names a plan variant (?plan=max_20x, ?tier=pro).
const PLAN_PARAM = /^(plan|tier|price|price_?id|product|sku|variant)$/i;

function classify(u) {
  for (const [cls, re] of PATH_CLASS) if (re.test(u.pathname)) return cls;
  if (Array.from(u.searchParams.keys()).some((k) => PLAN_PARAM.test(k))) return "plans";
  return null;
}

// links: raw hrefs from one page. Returns { visit: [{ url, cls }], offsite:
// [{ host, cls, payment }], skipped: { acts, robots, data, other } }.
function pathLinks(pageUrl, links, opts) {
  const o = Object.assign({ max: 15, allows: null, seen: null, ownHosts: [] }, opts || {});
  let base; try { base = new URL(pageUrl); } catch (e) { return { visit: [], offsite: [], skipped: { acts: 0, robots: 0, data: 0, other: 0 } }; }
  const reg = registrableDomain(base.hostname);
  const own = new Set((o.ownHosts || []).map((h) => String(h).toLowerCase()));
  const out = { visit: [], offsite: [], skipped: { acts: 0, robots: 0, data: 0, other: 0 } };
  const seen = o.seen || new Set();
  const seenOff = new Set();
  for (const h of links || []) {
    let u; try { u = new URL(h, base); } catch (e) { continue; }
    if (!/^https?:$/.test(u.protocol)) continue;
    u.hash = "";
    const sameSite = registrableDomain(u.hostname) === reg && !own.has(u.hostname.toLowerCase());
    const cls = classify(u) || (PAY_HOST.test(u.hostname) ? "checkout" : null);
    if (!cls) continue;
    // Another domain (a hosted checkout at a payment provider): recorded as
    // where the flow continues, never visited.
    if (!sameSite) {
      const k = u.hostname + "|" + cls;
      if (!seenOff.has(k) && out.offsite.length < 20) { seenOff.add(k); out.offsite.push({ host: u.hostname, cls, payment: PAY_HOST.test(u.hostname) }); }
      continue;
    }
    if (NOT_PAGE.test(u.pathname)) { out.skipped.data++; continue; }
    // An acting link: in its path, a query name (?action=, ?do=, ?confirm=)
    // or a query value (?step=confirm, ?intent=cancel).
    const qActs = Array.from(u.searchParams.entries()).some(([k, v]) => ACTS.test("/" + k + "/") || ACT_QUERY.test(k) || ACTS.test("/" + v + "/") || DENY.test(v));
    if (ACTS.test(u.pathname) || DENY.test(u.pathname) || qActs) { out.skipped.acts++; continue; }
    if (o.allows && !o.allows(u.pathname + u.search)) { out.skipped.robots++; continue; }
    const key = u.href;
    if (seen.has(key) || key === base.href) continue;
    seen.add(key);
    if (out.visit.length >= o.max) { out.skipped.other++; continue; }
    out.visit.push({ url: u.href, cls });
  }
  return out;
}

module.exports = { pathLinks, classify, ACTS, PATH_CLASS, NOT_PAGE, PAY_HOST };
