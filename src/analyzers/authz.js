"use strict";

// Authorization matrix and gate classifier (v3 M8). For every first-party
// operation the page called, one cell per state (guest, each session):
//   allow | soft-deny | deny | login-redirect | redirect | challenge | error | n/r
// and a gate type:
//   G0 public            every state allowed, same payload
//   G1 personalized      every state allowed; the session adds viewer fields
//   G2 authn-gated       guest denied (or sent to login), a session allowed
//   G3 tier-gated        one session allowed, another session denied
//   G4 server redaction  every state allowed, but a lower state gets fewer
//                        content fields or much shorter strings
//   G5 client-side gate  the lower state receives the full content and the
//                        page hides it (paywall decoder: client-side wall)
//   G6 inconsistent      the same state got both allow and deny
// A bot / WAF challenge is never counted as authorization. Cells the scan did
// not request print n/r (UNKNOWN), and the comparable-core coverage says how
// many operations were seen in two or more states. Which credential keys the
// access (cookie or header) is INFERRED: nothing is replayed. Pure.

const { sampleOf } = require("./api");
const { passRole, isLeakPass } = require("../model/evidence");
const { mayPublishIdentifier } = require("../redact/publish");

const VIEWER_FIELD = /^(is|has|can|viewer|my|me|own|current)?_?(favou?rited?|following|followed|liked|bookmarked|subscribed|read|seen|starred|voted|saved|owned|own|viewer|me|is_?owner|can_?[a-z]+|permissions?|role)$/i;
const CHALLENGE_HDR = /^(cf-mitigated|x-amzn-waf-action|x-datadome|x-dd-b|x-kpsdk-ct|x-iinfo|x-px-[a-z-]+)$/;
const LOGIN_PATH = /\/(log-?in|sign-?in|auth|sso|oauth|account\/login|session\/new)(\/|$|\?)/i;

function stateKeyOf(p, bundle, multiSession) {
  const r = passRole(p, bundle);
  if (r.state !== "session") return "guest";
  return multiSession ? "session:" + String(r.name || p.label || "session").replace(/^session[-:]?/, "").slice(0, 40) || "session" : "session";
}

// Template match: "{...}" segments match any segment.
function matchesTemplate(template, path) {
  const a = String(template).split("/"), b = String(path).split("/");
  if (a.length !== b.length) return false;
  return a.every((s, i) => /^\{[^}]*\}$/.test(s) || s === b[i]);
}

function cellOf(samples) {
  const st = samples.map((s) => s.status || 0);
  const challenged = samples.some((s) => (s.respHeaderNames || []).some((h) => CHALLENGE_HDR.test(h)) && (s.status === 403 || s.status === 429 || s.status === 503));
  if (challenged && !st.some((x) => x >= 200 && x < 300)) return "challenge";
  const ok = st.some((x) => x >= 200 && x < 300), deny = st.some((x) => x === 401 || x === 403 || x === 402);
  if (ok && deny) return "mixed";
  if (ok) {
    // 200 carrying only an error envelope: a soft deny.
    const soft = samples.every((s) => {
      if (!s.respShape || s.respShape.t !== "object") return false;
      const keys = Object.keys(s.respShape.k || {});
      return keys.length && keys.length <= 3 && keys.every((k) => /^(error|errors|message|code|status|success|ok|reason)$/i.test(k)) && keys.some((k) => /^(error|errors)$/i.test(k));
    });
    return soft ? "soft-deny" : "allow";
  }
  if (deny) return "deny";
  if (st.some((x) => x >= 300 && x < 400)) return samples.some((s) => LOGIN_PATH.test(String(s.location || ""))) ? "login-redirect" : "redirect";
  if (st.some((x) => x === 429)) return "challenge";
  if (st.some((x) => x >= 400)) return "error";
  return "n/r";
}

// Content fields (leaf paths) of the 2xx shapes of a state -> rank of the
// longest string length bucket seen (0 for non-strings).
const LEN_RANK = { 0: 0, 8: 1, 16: 2, 32: 3, 64: 4, 256: 5, 1024: 6, 4096: 7 };
function leaves(shape, path, out, depth) {
  if (!shape || depth > 24 || out.size > 400) return;
  if (shape.t === "object") { for (const [k, v] of Object.entries(shape.k || {})) leaves(v, path + "." + k, out, depth + 1); return; }
  if (shape.t === "array") { if (shape.of) leaves(shape.of, path + "[]", out, depth + 1); return; }
  if (shape.t === "map") { leaves(shape.of, path + "{}", out, depth + 1); return; }
  if (shape.t === "union") { for (const x of shape.of || []) if (x.t !== "null") leaves(x, path, out, depth + 1); if (!out.has(path) && (shape.of || []).every((x) => x.t === "null")) out.set(path, 0); return; }
  const r = shape.t === "string" ? (LEN_RANK[shape.len] || 0) : 0;
  out.set(path, Math.max(out.get(path) || 0, r));
}
function contentOf(samples) {
  const m = new Map();
  for (const s of samples) if (s.respShape && s.status >= 200 && s.status < 300) leaves(s.respShape, "$", m, 0);
  return m;
}
const leafName = (p) => String(p).split(/\.|\[\]/).filter(Boolean).pop() || "";
const publishablePath = (p) => String(p).replace(/^\$\.?/, "").split(/\.|\[\]|\{\}/).filter(Boolean).every((x) => mayPublishIdentifier(x));

function run(view) {
  const bundle = view.bundle, facts = view.facts || {};
  const ops = ((facts.api && facts.api.operations) || []).filter((o) => o.firstParty && !o.codeOnly);
  const passes = (bundle.passes || []).filter((p) => !isLeakPass(p, bundle) && /^(primary|compare|record)$/.test(passRole(p, bundle).kind));
  const multiSession = new Set(passes.filter((p) => passRole(p, bundle).state === "session").map((p) => p.label)).size > 1;
  const states = Array.from(new Set(passes.map((p) => stateKeyOf(p, bundle, multiSession)))).sort((a, b) => (a === "guest" ? -1 : b === "guest" ? 1 : a.localeCompare(b)));
  // Samples per op per state.
  const per = new Map(ops.map((o) => [o.key, {}]));
  for (const p of passes) {
    const sk = stateKeyOf(p, bundle, multiSession);
    for (const r of p.evidence.requests || []) {
      const s = sampleOf(p, r, bundle);
      if (!s) continue;
      s.location = r.redirectLocation || (r.respHeaders && r.respHeaders.location) || null;
      const op = ops.find((o) => o.method === s.method && o.host === s.host && matchesTemplate(o.template, s.path));
      if (!op) continue;
      const cell = per.get(op.key);
      (cell[sk] = cell[sk] || []).push(s);
    }
  }
  const pw = facts.paywall || {};
  const c4 = (pw.claims || []).find((c) => c.id === "C4");
  const clientSideWall = !!(c4 && /client/i.test(String(c4.value || "")));
  const rows = [];
  let comparable = 0;
  for (const op of ops) {
    const byState = per.get(op.key) || {};
    const cells = {};
    for (const s of states) cells[s] = byState[s] ? cellOf(byState[s]) : "n/r";
    const seenIn = states.filter((s) => cells[s] !== "n/r" && cells[s] !== "challenge");
    if (seenIn.length >= 2) comparable++;
    let gate = null, label = "UNKNOWN", why = "";
    const allowed = seenIn.filter((s) => cells[s] === "allow"), denied = seenIn.filter((s) => /^(deny|soft-deny|login-redirect)$/.test(cells[s]));
    const extra = {};
    if (seenIn.some((s) => cells[s] === "mixed")) { gate = "G6"; label = "CONFIRMED"; why = "the same state got both success and 401/403"; }
    else if (allowed.length && denied.length) {
      if (denied.includes("guest") && allowed.some((s) => s !== "guest")) { gate = "G2"; label = "CONFIRMED"; why = "guest " + cells.guest + ", " + allowed.join("/") + " allowed"; }
      else { gate = "G3"; label = "CONFIRMED"; why = denied.join("/") + " denied, " + allowed.join("/") + " allowed"; }
    } else if (allowed.length >= 2) {
      // Compare payloads: lower state = guest if present, else the session with fewer fields.
      const content = Object.fromEntries(allowed.map((s) => [s, contentOf(byState[s])]));
      const order = allowed.slice().sort((a, b) => (a === "guest" ? -1 : b === "guest" ? 1 : content[a].size - content[b].size));
      const lo = content[order[0]], hi = content[order[order.length - 1]];
      const missing = Array.from(hi.keys()).filter((p) => !lo.has(p));
      const viewer = missing.filter((p) => VIEWER_FIELD.test(leafName(p)));
      const contentMissing = missing.filter((p) => !VIEWER_FIELD.test(leafName(p)));
      // A string >= 256 characters for the higher state but two buckets
      // shorter for the lower one: truncated server-side.
      const shorter = Array.from(hi.keys()).filter((p) => lo.has(p) && hi.get(p) >= LEN_RANK[256] && lo.get(p) <= hi.get(p) - 2);
      if (contentMissing.length || shorter.length) { gate = "G4"; label = "INFERRED"; why = order[0] + " gets " + (contentMissing.length ? contentMissing.length + " fewer content field(s)" : "") + (contentMissing.length && shorter.length ? " and " : "") + (shorter.length ? shorter.length + " much shorter string field(s)" : "") + " than " + order[order.length - 1]; extra.fields = contentMissing.concat(shorter).filter(publishablePath).slice(0, 10).map((p) => p.replace(/^\$\.?/, "")); }
      else if (viewer.length) { gate = "G1"; label = "INFERRED"; why = "the session adds viewer fields (" + viewer.filter(publishablePath).slice(0, 4).map(leafName).join(", ") + ")"; }
      else { gate = "G0"; label = "CONFIRMED"; why = "every state allowed with the same payload fields"; }
      if (clientSideWall && order[0] === "guest" && gate === "G0" && /article|post|story|content|chapter|lesson/i.test(op.template)) { gate = "G5"; label = "INFERRED"; why = "the guest receives the full content fields while the page shows a client-side wall"; }
    } else if (allowed.length === 1 && seenIn.length === 1) { gate = null; label = "UNKNOWN"; why = "seen in one state only (" + allowed[0] + ")"; }
    else if (denied.length && !allowed.length) { gate = null; label = "UNKNOWN"; why = "denied in every state seen (" + denied.join("/") + "): no state was allowed"; }
    // Credential keying (INFERRED, never replayed).
    let keyedBy = null;
    if (gate === "G2") {
      const sess = allowed.filter((s) => s !== "guest").flatMap((s) => byState[s]);
      const guestCookies = new Set((byState.guest || []).flatMap((s) => s.cookiesSent || []));
      const cookies = Array.from(new Set(sess.flatMap((s) => s.cookiesSent || []))).filter((c) => !guestCookies.has(c));
      const bearer = sess.some((s) => s.authScheme);
      keyedBy = bearer ? "Authorization header (" + (sess.find((s) => s.authScheme).authScheme) + ")" : cookies.length ? "cookie(s) " + cookies.slice(0, 3).join(", ") : null;
    }
    rows.push({ key: op.key, method: op.method, template: op.template, cells, gate, label, why, keyedBy, fields: extra.fields || undefined, evidence: (op.evidence || []).slice(0, 3) });
  }
  const gates = rows.reduce((m, r) => { if (r.gate) m[r.gate] = (m[r.gate] || 0) + 1; return m; }, {});
  const coverage = { operations: rows.length, comparable, percent: rows.length ? Math.round((comparable / rows.length) * 100) : 0, states };
  // Knowledge-graph claims: the gate type of each endpoint.
  const graph = { nodes: [], edges: [], attrs: [] };
  for (const r of rows) if (r.gate) graph.attrs.push({ node: { type: "Endpoint", key: r.key }, name: "gate", value: r.gate, claim: { signal: "authz-matrix", w: r.label === "CONFIRMED" ? 8 : 3, direct: r.label === "CONFIRMED", ev: r.evidence.slice(0, 2), family: "access" } });
  return { findings: [], facts: { authz: { states, rows, gates, coverage, graph } } };
}

const GATE_NAMES = { G0: "public", G1: "personalized", G2: "login required", G3: "plan / role gated", G4: "server-side field redaction", G5: "client-side-only gate", G6: "inconsistent" };

module.exports = { run, cellOf, matchesTemplate, GATE_NAMES };
