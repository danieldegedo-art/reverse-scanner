"use strict";

// What can honestly be said about the authentication mechanism from this
// scan's evidence. Observed facts and inferences are kept apart.

const { primaryOf, sessionApplied } = require("../model/evidence");

function run(view) {
  const bundle = view.bundle;
  const p = primaryOf(bundle);
  const ev = p ? p.evidence : { requests: [] };
  const observed = [], inferred = [];
  const reqs = ev.requests || [];
  if (sessionApplied(bundle)) observed.push("saved session cookies applied (" + ev.sessionRestore.applied + ")");
  if (reqs.some((r) => (r.reqHeaderNames || []).some((h) => /^authorization$/i.test(h)))) observed.push("Authorization header sent by the page");
  if (reqs.some((r) => (r.reqHeaderNames || []).some((h) => /csrf|xsrf/i.test(h)))) observed.push("CSRF/XSRF request header");
  const lsKeys = (ev.dom && ev.dom.storage && ev.dom.storage.localStorageKeys) || [];
  const tokenKeys = lsKeys.filter((k) => /token|auth|jwt|session|access/i.test(k));
  if (tokenKeys.length) inferred.push("token-like localStorage keys: " + tokenKeys.slice(0, 6).join(", "));
  return { findings: [], facts: { authContext: { observed, inferred, mechanisms: observed.concat(inferred) } } };
}

module.exports = { run };
