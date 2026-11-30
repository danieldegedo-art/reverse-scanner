"use strict";

// Did each pass actually look logged in? A "session" pass that shows a login
// control and no logout control may really be guest results - the report
// must say so instead of silently presenting them as authenticated.

const { makeFinding } = require("../model/finding");
const { loginVerdict, sessionAppliedTo, passRole } = require("../model/evidence");

function run(view) {
  const b = view.bundle;
  const findings = [];
  const verdicts = {};
  // Every pass that ran in a session state (each named session, its crawl
  // pages and re-scans), not just the first one: a logged-out 2nd or 3rd
  // session would otherwise feed tier comparisons as if authenticated.
  b.passes.forEach((p) => {
    const v = loginVerdict(p.evidence.dom);
    verdicts[p.label] = v;
    const role = passRole(p, b);
    const isSession = role.state === "session" && role.kind !== "leak" && sessionAppliedTo(p);
    if (isSession && v.verdict === "logged-out") {
      findings.push(makeFinding({
        analyzer: "session-verdict@1", rule: "auth.session-looks-logged-out", category: "auth", severity: "medium", confidence: "inferred", passes: [p.label],
        title: "The session pass does NOT look logged in (" + v.reason + ") - its results may effectively be guest results; re-login and rescan.",
        evidence: [{ t: "dom", pass: p.label, id: "authUi" }], fingerprint: "session-logged-out|" + p.label,
      }));
    }
    if (isSession && v.verdict === "undetermined") {
      findings.push(makeFinding({
        analyzer: "session-verdict@1", rule: "auth.session-login-undetermined", category: "auth", severity: "info", confidence: "unknown", passes: [p.label],
        title: "Whether the session pass was logged in could not be determined from the page (" + v.reason + ").", fingerprint: "session-undetermined|" + p.label,
      }));
    }
  });
  return { findings, facts: { loginVerdicts: verdicts } };
}

module.exports = { run };
