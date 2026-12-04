"use strict";

// Plan and price catalog (v3 M8). Sources, per state:
//   API      price objects decoded from responses (src/protocols/prices.js)
//   JSON-LD  schema.org Offers in the page
//   page     visible price cards ("$9.99 / month")
// A plan seen in the API and on the page is CONFIRMED; page-only plans are
// INFERRED. A checkout amount equal to a displayed price is CONFIRMED;
// different is CONTRADICTED (checkout may add tax, discounts or quantity -
// stated). A plan whose amount differs between states is flagged as a
// possible price test or personalised price. Amounts are public catalogue
// data; names only when they are identifiers. Pure.

const { passRole, isLeakPass } = require("../model/evidence");
const { toMinor, minorDigits } = require("../protocols/prices");

const fmt = (minor, cur) => (minor / Math.pow(10, minorDigits(cur))).toFixed(minorDigits(cur)) + " " + cur;

function run(view) {
  const bundle = view.bundle;
  const api = [], page = [], checkout = [];
  for (const p of bundle.passes || []) {
    if (isLeakPass(p, bundle)) continue;
    const state = passRole(p, bundle).state === "session" ? p.label || "session" : "guest";
    for (const r of p.evidence.requests || []) for (const x of (r.decoded && r.decoded.records) || []) if (x.kind === "prices") for (const pr of x.prices || []) {
      const e = Object.assign({}, pr, { state, ev: { t: "req", pass: p.label, id: r.requestId } });
      (pr.checkout ? checkout : api).push(e);
    }
    const dp = (p.evidence.dom && p.evidence.dom.prices) || {};
    for (const o of dp.offers || []) if (o.amount != null && /^[A-Z]{3}$/.test(o.currency)) page.push({ source: "json-ld", amountMinor: toMinor(o.amount, o.currency), currency: o.currency, interval: o.interval || null, state, ev: { t: "dom", pass: p.label, id: "jsonld" } });
    for (const c of dp.cards || []) if (c.amount != null && /^[A-Z]{3}$/.test(c.currency)) page.push({ source: "page", amountMinor: toMinor(c.amount, c.currency), currency: c.currency, interval: c.interval || null, state, ev: { t: "dom", pass: p.label, id: "prices" } });
  }
  if (!api.length && !page.length && !checkout.length) return { findings: [], facts: { pricing: null } };
  // Catalog: one plan per (currency, interval, amount) (+ name when the API gives one).
  const plans = new Map();
  const keyOf = (x) => x.currency + "|" + (x.interval || "once") + "|" + x.amountMinor;
  for (const x of api.concat(page)) {
    const k = keyOf(x);
    const pl = plans.get(k) || { currency: x.currency, interval: x.interval || null, amountMinor: x.amountMinor, names: new Set(), sources: new Set(), states: new Set(), ev: [] };
    if (x.name) pl.names.add(x.name);
    pl.sources.add(x.source); pl.states.add(x.state);
    if (pl.ev.length < 3) pl.ev.push(x.ev);
    plans.set(k, pl);
  }
  const list = Array.from(plans.values()).map((pl) => {
    const srcs = Array.from(pl.sources);
    const fromApi = srcs.some((s) => !/^(page|json-ld)$/.test(s)), fromPage = srcs.some((s) => /^(page|json-ld)$/.test(s));
    return { currency: pl.currency, interval: pl.interval, amountMinor: pl.amountMinor, display: fmt(pl.amountMinor, pl.currency) + (pl.interval ? " / " + pl.interval : ""), names: Array.from(pl.names).slice(0, 4), sources: srcs, states: Array.from(pl.states), label: fromApi && fromPage ? "CONFIRMED" : fromApi ? "CONFIRMED" : "INFERRED", displayed: fromPage, inApi: fromApi, ev: pl.ev };
  }).sort((a, b) => a.currency.localeCompare(b.currency) || String(a.interval).localeCompare(String(b.interval)) || a.amountMinor - b.amountMinor);
  // Tier ranks per (currency, interval): stable plan keys across scans.
  const rank = new Map();
  for (const pl of list) { const g = pl.currency + "-" + (pl.interval || "once"); const n = (rank.get(g) || 0) + 1; rank.set(g, n); pl.key = pl.names[0] || g + "-tier" + n; }
  // Displayed vs checkout.
  const displayed = list.filter((x) => x.displayed);
  const checks = checkout.map((c) => {
    const same = displayed.filter((d) => d.currency === c.currency);
    const match = same.find((d) => d.amountMinor === c.amountMinor);
    return { amount: fmt(c.amountMinor, c.currency), state: c.state, label: match ? "CONFIRMED" : same.length ? "CONTRADICTED" : "UNKNOWN", detail: match ? "the checkout amount equals the displayed price " + match.display : same.length ? "the checkout amount differs from every displayed " + c.currency + " price (" + same.slice(0, 4).map((d) => d.display).join(", ") + "); it may include tax, discounts or quantity" : "NOT DETERMINED: no displayed price in " + c.currency + " to compare with", ev: [c.ev] };
  });
  // Same named plan (API) with different amounts in different states.
  const byName = new Map();
  for (const x of api) if (x.name) { const k = x.name + "|" + x.currency + "|" + (x.interval || ""); const m = byName.get(k) || new Map(); (m.get(x.state) || m.set(x.state, new Set()).get(x.state)).add(x.amountMinor); byName.set(k, m); }
  const stateDiffs = [];
  for (const [k, m] of byName) { const vals = new Set(Array.from(m.values()).flatMap((s) => Array.from(s))); if (vals.size > 1 && m.size > 1) { const [name, cur] = k.split("|"); stateDiffs.push({ plan: name, byState: Object.fromEntries(Array.from(m.entries()).map(([s, v]) => [s, Array.from(v).map((a) => fmt(a, cur))])) }); } }
  const graph = { nodes: list.slice(0, 100).map((pl) => ({ type: "Plan", key: pl.key, attrs: { amountMinor: pl.amountMinor, currency: pl.currency, interval: pl.interval, displayed: pl.displayed }, claims: [{ signal: pl.inApi ? "price-object" : "price-on-page", w: pl.inApi ? 8 : 3, direct: pl.inApi, ev: pl.ev, family: "price" }].concat(pl.inApi && pl.displayed ? [{ signal: "price-on-page", w: 3, ev: pl.ev.slice(0, 1), family: "price" }] : []) })), edges: [], attrs: [] };
  return { findings: [], facts: { pricing: { plans: list.slice(0, 100), checkout: checks.slice(0, 20), stateDiffs: stateDiffs.slice(0, 20), counts: { api: api.length, page: page.length, checkout: checkout.length }, graph } } };
}

module.exports = { run };
