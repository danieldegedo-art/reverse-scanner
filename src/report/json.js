"use strict";

// bundle.json renderer. The bundle is already redacted; this only fixes the
// serialization (stable key order is not required, but the schema is).
function renderBundleJson(bundle) {
  return JSON.stringify(bundle, (k, v) => (v instanceof Set ? Array.from(v) : v), 1);
}

module.exports = { renderBundleJson };
