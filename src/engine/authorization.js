"use strict";

// Authorization preflight (v3 M9). Pure. The operator must have acknowledged
// authorization for THIS host, and an authorization with an expiry date is
// refused after that date (end of day, UTC).
// Returns null when the scan may proceed, else { error, message }.
function checkAuthorization(auth, hostname, now) {
  const a = auth || {};
  const host = String(hostname || "").toLowerCase();
  if (!a.acknowledged || String(a.host || "").toLowerCase() !== host) return { error: "authorization-required", message: "Scan refused: confirm that you are authorized to test " + hostname + "." };
  if (a.expires) {
    const end = Date.parse(String(a.expires) + "T23:59:59Z");
    if (!Number.isFinite(end)) return { error: "authorization-required", message: "Scan refused: the authorization expiry date is not a valid date." };
    if (end < (now == null ? Date.now() : now)) return { error: "authorization-expired", message: "Scan refused: the authorization for " + hostname + " expired on " + a.expires + "." };
  }
  return null;
}

module.exports = { checkAuthorization };
