"use strict";

// Minimal MAIN-WORLD probe. The structural DOM scan runs in an isolated world
// (the page cannot tamper with it), but page JavaScript globals are only
// visible from the page's own world. This probe only reads globals and
// returns names/booleans - the page could lie to it, so its output is
// labelled as page-reported.

const GLOBALS_PROBE_SOURCE = `(() => {
  const w = window, out = { frameworks: [], hydration: [], webpack: false, dataLayer: null };
  const has = (name, fn) => { try { if (fn()) out.frameworks.push(name); } catch (e) {} };
  has("React", () => w.React || w.__REACT_DEVTOOLS_GLOBAL_HOOK__ && w.__REACT_DEVTOOLS_GLOBAL_HOOK__.renderers && w.__REACT_DEVTOOLS_GLOBAL_HOOK__.renderers.size);
  has("Next.js", () => w.__NEXT_DATA__ || w.next);
  has("Vue", () => w.Vue || w.__VUE__);
  has("Nuxt", () => w.__NUXT__ || w.$nuxt);
  has("Angular", () => w.ng || w.angular);
  has("Svelte", () => w.__svelte);
  has("Ember", () => w.Ember);
  has("Backbone", () => w.Backbone);
  has("jQuery", () => w.jQuery || (w.$ && w.$.fn && w.$.fn.jquery));
  has("Redux", () => w.__REDUX_DEVTOOLS_EXTENSION__ || w.__REDUX_STORE__);
  has("Apollo/GraphQL", () => w.__APOLLO_CLIENT__ || w.__APOLLO_STATE__);
  has("Stripe.js", () => w.Stripe);
  has("PayPal", () => w.paypal);
  has("Google Tag Manager", () => (w.dataLayer && Array.isArray(w.dataLayer)) || w.google_tag_manager);
  has("Google Analytics (gtag)", () => w.gtag || w.ga);
  has("Segment", () => w.analytics && w.analytics.Integrations);
  has("Facebook Pixel", () => w.fbq);
  has("Shopify", () => w.Shopify);
  has("WordPress", () => w.wp);
  for (const k of ["__NEXT_DATA__", "__NUXT__", "__NUXT_DATA__", "__APOLLO_STATE__", "__INITIAL_STATE__", "__PRELOADED_STATE__", "__remixContext", "Fusion", "_preloads"]) {
    try { if (w[k] !== undefined) out.hydration.push(k); } catch (e) {}
  }
  try { out.webpack = Object.keys(w).some((k) => /^webpackChunk/.test(k)) || !!w.webpackJsonp; } catch (e) {}
  try { if (Array.isArray(w.dataLayer)) out.dataLayer = w.dataLayer.length; } catch (e) {}
  if (out.webpack) out.frameworks.push("webpack");
  return out;
})()
//# sourceURL=__rs_scanner__/globals-probe.js`;

module.exports = { GLOBALS_PROBE_SOURCE };
