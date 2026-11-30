"use strict";

// Vendor presence probes (paywall / identity / billing / CMP catalog).
//   vendorDomSource      isolated world: element counts for catalog selectors
//   vendorGlobalsSource  page world: which catalog globals are defined
// Both return names and counts only.

function vendorDomSource(selectors) {
  return `(() => { const out = {}; for (const s of ${JSON.stringify(selectors)}) { try { const n = document.querySelectorAll(s).length; if (n) out[s] = n; } catch (e) {} } return out; })()
//# sourceURL=__rs_scanner__/vendor-dom.js`;
}

// Presence is read from property descriptors, never by reading the value:
// `typeof window[g]` would run a page-defined getter (page code executing
// inside the probe, and a way for the page to lie or stall it).
function vendorGlobalsSource(globals) {
  return `(() => { const out = []; const has = (g) => { let o = window; for (let i = 0; i < 6 && o; i++) { const d = Object.getOwnPropertyDescriptor(o, g); if (d) return ("value" in d) ? d.value !== undefined : true; o = Object.getPrototypeOf(o); } return false; }; for (const g of ${JSON.stringify(globals)}) { try { if (has(g)) out.push(g); } catch (e) {} } return out; })()
//# sourceURL=__rs_scanner__/vendor-globals.js`;
}

module.exports = { vendorDomSource, vendorGlobalsSource };
