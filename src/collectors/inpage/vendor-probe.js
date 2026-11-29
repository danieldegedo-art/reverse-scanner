"use strict";

// Vendor presence probes (paywall / identity / billing / CMP catalog).
//   vendorDomSource      isolated world: element counts for catalog selectors
//   vendorGlobalsSource  page world: which catalog globals are defined
// Both return names and counts only.

function vendorDomSource(selectors) {
  return `(() => { const out = {}; for (const s of ${JSON.stringify(selectors)}) { try { const n = document.querySelectorAll(s).length; if (n) out[s] = n; } catch (e) {} } return out; })()
//# sourceURL=__rs_scanner__/vendor-dom.js`;
}

function vendorGlobalsSource(globals) {
  return `(() => { const out = []; for (const g of ${JSON.stringify(globals)}) { try { if (typeof window[g] !== "undefined") out.push(g); } catch (e) {} } return out; })()
//# sourceURL=__rs_scanner__/vendor-globals.js`;
}

module.exports = { vendorDomSource, vendorGlobalsSource };
