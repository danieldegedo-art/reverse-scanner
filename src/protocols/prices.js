"use strict";

// Plan / price catalog decoder (v3 M8). Recognises price objects in API
// responses and normalises them to { amountMinor, currency, interval,
// intervalCount, source, name? }. Prices are public catalogue data, so the
// amount is kept; names only when they are publishable identifiers (lookup
// keys such as "pro_monthly"), never free text; no customer or order data.
//   Stripe     price / plan objects, checkout.session amount_total
//   Paddle     price entities (unit_price.amount, billing_cycle)
//   Chargebee  item_price (price, period_unit)
//   Recurly    plans (currencies[].unit_amount, interval_unit)
//   Lemon Squeezy variants (price, interval)
//   generic    arrays of >= 2 plan-like objects (amount + ISO currency + interval)
// Amounts are normalised with the ISO-4217 minor-unit table. Pure.

const { mayPublishIdentifier } = require("../redact/publish");

const ZERO = new Set(["BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "UYI", "VND", "VUV", "XAF", "XOF", "XPF"]);
const THREE = new Set(["BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"]);
const minorDigits = (cur) => (ZERO.has(cur) ? 0 : THREE.has(cur) ? 3 : 2);
const isCur = (c) => typeof c === "string" && /^[A-Za-z]{3}$/.test(c);
const CUR = (c) => String(c).toUpperCase();
const IV = (x) => { const t = String(x || "").toLowerCase(); return /^(month|monthly|mo)s?$/.test(t) ? "month" : /^(year|yearly|annual|yr)s?$/.test(t) ? "year" : /^(week|weekly|wk)s?$/.test(t) ? "week" : /^(day|daily)s?$/.test(t) ? "day" : null; };
const toMinor = (major, cur) => (Number.isFinite(Number(major)) ? Math.round(Number(major) * Math.pow(10, minorDigits(cur))) : null);
const label = (s) => (typeof s === "string" && s.length <= 60 && mayPublishIdentifier(s) && !/\s/.test(s) ? s : null);
const MAX = 100;

function walk(j, visit, depth) {
  if (!j || typeof j !== "object" || depth > 8) return;
  if (Array.isArray(j)) { for (const x of j.slice(0, 200)) walk(x, visit, depth + 1); visit(j, true); return; }
  visit(j, false);
  for (const v of Object.values(j)) if (v && typeof v === "object") walk(v, visit, depth + 1);
}

function decodePrices(j) {
  const out = [];
  const push = (p) => { if (out.length < MAX && p.amountMinor != null && Number.isFinite(p.amountMinor) && p.amountMinor >= 0 && p.amountMinor < 1e9 && isCur(p.currency)) out.push(p); };
  walk(j, (o, isArr) => {
    if (isArr) {
      // Generic plan list: >= 2 objects with a numeric amount, an ISO currency and an interval.
      const plans = o.filter((x) => x && typeof x === "object" && !Array.isArray(x) && isCur(x.currency || x.currency_code) && (x.interval || x.billing_period || x.period) && ["price", "amount", "unit_amount", "monthly_price", "cost"].some((k) => typeof x[k] === "number"));
      if (plans.length >= 2 && plans.length === o.length && !o.some((x) => x.object)) for (const x of plans) {
        const cur = CUR(x.currency || x.currency_code);
        const k = ["unit_amount", "amount", "price", "monthly_price", "cost"].find((kk) => typeof x[kk] === "number");
        const minor = k === "unit_amount" || Number.isInteger(x[k]) && x[k] >= 100 && /amount/.test(k) ? x[k] : toMinor(x[k], cur);
        push({ source: "generic-plan-list", amountMinor: minor, currency: cur, interval: IV(x.interval || x.billing_period || x.period), intervalCount: null, name: label(x.id) || label(x.slug) || label(x.key) || null });
      }
      return;
    }
    // Stripe
    if (o.object === "price" && isCur(o.currency) && (o.unit_amount != null || o.unit_amount_decimal != null)) {
      push({ source: "stripe-price", amountMinor: o.unit_amount != null ? o.unit_amount : Math.round(Number(o.unit_amount_decimal)), currency: CUR(o.currency), interval: o.recurring ? IV(o.recurring.interval) : null, intervalCount: o.recurring && o.recurring.interval_count || null, name: label(o.lookup_key) || null, active: o.active !== false });
    } else if (o.object === "plan" && isCur(o.currency) && typeof o.amount === "number") {
      push({ source: "stripe-plan", amountMinor: o.amount, currency: CUR(o.currency), interval: IV(o.interval), intervalCount: o.interval_count || null, name: label(o.nickname) || null, active: o.active !== false });
    } else if (o.object === "checkout.session" && isCur(o.currency) && typeof o.amount_total === "number") {
      push({ source: "stripe-checkout", amountMinor: o.amount_total, currency: CUR(o.currency), interval: null, intervalCount: null, name: null, checkout: true });
    }
    // Paddle
    else if (o.unit_price && typeof o.unit_price === "object" && isCur(o.unit_price.currency_code) && /^\d+$/.test(String(o.unit_price.amount))) {
      push({ source: "paddle-price", amountMinor: parseInt(o.unit_price.amount, 10), currency: CUR(o.unit_price.currency_code), interval: o.billing_cycle ? IV(o.billing_cycle.interval) : null, intervalCount: o.billing_cycle && o.billing_cycle.frequency || null, name: label(o.name) || null });
    }
    // Chargebee item_price
    else if ((o.item_price || o.object === "item_price") && (o.item_price || o).currency_code) {
      const p = o.item_price || o;
      if (isCur(p.currency_code) && typeof p.price === "number") push({ source: "chargebee-item-price", amountMinor: p.price, currency: CUR(p.currency_code), interval: IV(p.period_unit), intervalCount: p.period || null, name: label(p.id) || null });
    }
    // Recurly plan
    else if (Array.isArray(o.currencies) && (o.interval_unit || o.interval_length) && o.currencies.every((c) => c && isCur(c.currency))) {
      for (const c of o.currencies.slice(0, 10)) if (typeof c.unit_amount === "number") push({ source: "recurly-plan", amountMinor: toMinor(c.unit_amount, CUR(c.currency)), currency: CUR(c.currency), interval: IV(o.interval_unit), intervalCount: o.interval_length || null, name: label(o.code) || null });
    }
    // Lemon Squeezy variant (JSON:API attributes)
    else if (o.type === "variants" && o.attributes && typeof o.attributes.price === "number") {
      const a = o.attributes;
      push({ source: "lemonsqueezy-variant", amountMinor: a.price, currency: isCur(a.currency) ? CUR(a.currency) : "USD", interval: IV(a.interval), intervalCount: a.interval_count || null, name: label(a.slug) || null });
    }
  }, 0);
  return out;
}

module.exports = {
  id: "prices", version: 1, transports: ["http-body"],
  sniff(meta, head) {
    if (meta.dir === "request" || !/json/i.test(String(meta.mime || ""))) return 0;
    const h = String(head || "");
    if (/"object"\s*:\s*"(price|plan|checkout\.session|list)"|"unit_price"|"item_price"|"currencies"\s*:\s*\[|"type"\s*:\s*"variants"/.test(h)) return 0.8;
    return /"(currency|currency_code)"\s*:/.test(h) && /"(interval|billing_period|period)"\s*:/.test(h) ? 0.6 : /\/(prices|plans|pricing|products|checkout)/i.test(String(meta.url || "")) ? 0.55 : 0;
  },
  decode(input, ctx) {
    const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf8") : "";
    ctx.budget.take(Math.ceil(text.length / 64));
    let j; try { j = JSON.parse(text); } catch (e) { return { records: [] }; }
    const prices = decodePrices(j);
    return { records: prices.length ? [{ kind: "prices", prices }] : [] };
  },
};
module.exports.decodePrices = decodePrices;
module.exports.minorDigits = minorDigits;
module.exports.toMinor = toMinor;
