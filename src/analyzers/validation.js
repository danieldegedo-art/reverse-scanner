"use strict";

// Client validation mirror (v3 M8 extension). What the client checks
// (schema-validation chains in first-party code, form constraint
// attributes) next to what the server was seen to check (field names in
// the 400 / 422 validation envelopes the page received), per field:
//   both            validated by the client and rejected by the server  CONFIRMED
//   server only     the server rejected it; the client has no rule      CONFIRMED
//   client only     a client rule; the server was never seen rejecting
//                   the field - whether it checks it is NOT DETERMINED
//                   (the tool never sends invalid input to find out)
// Value-free: field names (publishable identifiers), rule kinds, bounds
// written in code / markup. Pure.

const { flattenShape } = require("../protocols/shapes");
const { mayPublishIdentifier } = require("../redact/publish");
const { passRole, isLeakPass } = require("../model/evidence");

const ENVELOPE = /^(errors?|fields?|field_?errors|fieldErrors|details|validation_?errors|validationErrors|violations|invalid_?params|messages)$/i;
const norm = (s) => String(s).replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");

// Field names a validation-error body names: errors.title, fields.name, or
// top-level arrays of strings (Django REST framework style) in a 400 / 422.
function rejectedFields(shape, requestFields) {
  const out = new Set();
  if (!shape) return out;
  for (const f of flattenShape(shape, { max: 300 })) {
    const segs = String(f.path).replace(/^\$\.?/, "").split(/\.|\[\]/).filter(Boolean);
    const env = segs.findIndex((s) => ENVELOPE.test(s));
    if (env >= 0 && segs[env + 1] && !/^\d+$/.test(segs[env + 1])) out.add(segs[env + 1]);
    else if (segs.length === 1 && f.type === "array" && !ENVELOPE.test(segs[0]) && !/^(detail|message|error|code|status|title|type)$/i.test(segs[0])) out.add(segs[0]);
  }
  // Generic message keys (Rails "errors.body", DRF "non_field_errors") are
  // fields only when the operation's own request has a field of that name.
  const req = requestFields || new Set();
  return new Set(Array.from(out).filter((x) => mayPublishIdentifier(x) && !ENVELOPE.test(x) && (!/^(body|base|non_field_errors|__all__|message|detail)$/i.test(x) || req.has(x))));
}

function run(view) {
  const bundle = view.bundle, f = view.facts || {};
  const client = new Map(); // norm field -> { field, sources: Set, rules }
  const addClient = (field, source, rules) => {
    if (!field || !mayPublishIdentifier(field)) return;
    const k = norm(field);
    const c = client.get(k) || { field, sources: new Set(), rules: {} };
    c.sources.add(source);
    for (const [r, v] of Object.entries(rules || {})) if (v != null && v !== false) c.rules[r] = v;
    client.set(k, c);
  };
  for (const v of (f.static && f.static.validation) || []) addClient(v.field, v.lib, v.rules);
  for (const p of bundle.passes || []) {
    if (isLeakPass(p, bundle)) continue;
    for (const form of ((p.evidence.dom && p.evidence.dom.forms) || [])) for (const i of form.inputs || []) {
      if (/^(hidden|submit|button|reset|image)$/.test(i.type || "")) continue;
      const rules = { required: !!i.required, min: i.minLength || null, max: i.maxLength || null, pattern: !!i.pattern, email: i.type === "email" || null, url: i.type === "url" || null };
      if (i.required || i.minLength || i.maxLength || i.pattern || /^(email|url|number|tel)$/.test(i.type || "")) addClient(i.name, "form", rules);
    }
  }
  // Server side: validation envelopes observed in 400 / 422 responses.
  const server = new Map(); // norm field -> { field, ops: Set }
  for (const op of ((f.api && f.api.operations) || []).filter((o) => o.firstParty && !o.codeOnly)) {
    const reqFields = new Set(op.request && op.request.shape ? flattenShape(op.request.shape, { max: 300 }).map((x) => String(x.path).split(".").pop().replace(/\[\]$/, "")) : []);
    for (const [st, r] of Object.entries(op.responses || {})) {
      if (!/^(400|422)$/.test(st) || !r.shape) continue;
      for (const field of rejectedFields(r.shape, reqFields)) { const k = norm(field); const s = server.get(k) || { field, ops: new Set() }; s.ops.add(op.method + " " + op.template); server.set(k, s); }
    }
  }
  if (!client.size && !server.size) return { findings: [], facts: { validation: null } };
  const keys = Array.from(new Set(Array.from(client.keys()).concat(Array.from(server.keys())))).sort();
  const mirror = keys.map((k) => {
    const c = client.get(k), s = server.get(k);
    return {
      field: (c || s).field,
      client: c ? { sources: Array.from(c.sources), rules: c.rules } : null,
      server: s ? Array.from(s.ops).slice(0, 5) : null,
      status: c && s ? "both" : s ? "server only" : "client only",
      label: c && s ? "CONFIRMED" : s ? "CONFIRMED" : "UNKNOWN",
      note: c && s ? "validated by the client and rejected by the server" : s ? "the server rejected this field; the client has no rule for it" : "NOT DETERMINED whether the server checks it: no server rejection was observed (the tool never sends invalid input)",
    };
  });
  const counts = mirror.reduce((m, x) => { m[x.status] = (m[x.status] || 0) + 1; return m; }, {});
  return { findings: [], facts: { validation: { mirror: mirror.slice(0, 200), counts, clientRules: client.size, serverValidated: server.size } } };
}

module.exports = { run, rejectedFields };
