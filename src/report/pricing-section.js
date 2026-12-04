"use strict";

// Plans and prices (v3 M8), rendered inside section 7.

function renderPricingSection(push, pc) {
  if (!pc || !pc.plans) return;
  push("");
  push("  PLANS & PRICES (public catalogue data from price objects, schema.org offers and visible price cards; ISO-4217 minor units):");
  for (const pl of pc.plans.slice(0, 30)) push("    [" + pl.label + "] " + pl.display + (pl.names.length ? "  " + pl.names.join(", ") : "") + "  sources: " + pl.sources.join(", ") + (pl.displayed && !pl.inApi ? "  (page only)" : !pl.displayed ? "  (not displayed on the scanned pages)" : ""));
  for (const c of pc.checkout) push("    Checkout " + c.amount + " [" + c.label + "]: " + c.detail);
  for (const d of pc.stateDiffs) push("    Price differs by state: " + d.plan + " - " + Object.entries(d.byState).map(([s, v]) => s + "=" + v.join("/")).join(", "));
}

module.exports = { renderPricingSection };
