"use strict";

// Feature flags and experiments (v3 M8), rendered inside section 7.

function renderExperimentsSection(push, x) {
  if (!x || !x.vendors || !x.vendors.length) return;
  push("");
  push("  FEATURE FLAGS & EXPERIMENTS (what the flag services told the page; names, types, booleans, variants and splits only):");
  for (const v of x.vendors) {
    push("    " + v.vendor + ": " + v.flagCount + " flag(s), " + v.experiments.length + " experiment(s); states " + v.states.join(", ") + (v.hashedNames ? "; " + v.mappedNames + " of " + v.hashedNames + " hashed name(s) mapped back from the site's own code" : "") + (v.attributes.length ? "; targeting attributes: " + v.attributes.join(", ") : ""));
    for (const f of v.flags.filter((y) => y.differsByState).slice(0, 10)) push("      * " + (f.name || f.hash) + " differs by state: " + Object.entries(f.byState).map(([s, val]) => s + "=" + val).join(", "));
    for (const e of v.experiments.slice(0, 10)) push("      experiment " + (e.name || e.hash) + (e.status ? " [" + e.status + "]" : "") + (Array.isArray(e.variations) ? " variations " + e.variations.join("/") : typeof e.variations === "number" ? " " + e.variations + " variations" : "") + (e.split ? " split " + e.split.join("/") : "") + (Object.keys(e.groupByState).length ? "; groups " + Object.entries(e.groupByState).map(([s, g]) => s + "=" + g).join(", ") : ""));
  }
}

module.exports = { renderExperimentsSection };
