"use strict";

// Data model and ID forensics (v3 M6). From the value-free response shapes
// of every non-leak pass: entities (typed, merged across endpoints, paging
// envelopes unwrapped), foreign keys and cardinality, ID formats and what
// they reveal (generator, creation-month histogram under the publication
// policy, generator-node counts, epoch / shift solver), DB / ORM fingerprints
// from serialization, and the opt-in volume estimate. Output: facts.datamodel
// (+ a `graph` part: Entity nodes, refersTo edges between entities, Technology
// claims) and, in the runner, erd.mmd / schema.dbml.
//
// Labels come from the knowledge-graph fusion (src/model/bkg.js); this
// analyzer fuses its own claims locally with the same code so its facts and
// the bundle graph agree.

const { endpointKey, templatePath } = require("../model/ids");
const { passRole, isLeakPass } = require("../model/evidence");
const { parseUrl } = require("./derive");
const { BKG } = require("../model/bkg");
const { idTimeBuckets } = require("../redact/publish");
const M = require("../datamodel/model");
const D = require("../datamodel/id-decode");
const N = require("../datamodel/names");
const dbfp = require("../datamodel/dbfp");

const API_TYPE = /^(xhr|fetch|eventsource|websocket|other|preflight|ping|document)$/;

// The API decoder's schema-gated templates generalize slugs and handles that
// templatePath() alone keeps literal; a literal value must never become an
// entity name (or the endpoint identity).
function opTemplateOf(ops, method, host, path) {
  for (const o of ops) {
    if (o.codeOnly || o.method !== method || o.host !== host) continue;
    const a = o.template.split("/"), b = path.split("/");
    if (a.length === b.length && a.every((s, i) => /^\{[^}]*\}$/.test(s) || s === b[i])) return o;
  }
  return null;
}

function samplesOf(bundle, ops) {
  const out = [];
  for (const p of bundle.passes || []) {
    if (isLeakPass(p, bundle)) continue;
    const role = passRole(p, bundle);
    for (const r of p.evidence.requests || []) {
      if (!r.respShape || !r.respShape.shape) continue;
      if (!API_TYPE.test(r.resourceType || "other")) continue;
      const u = parseUrl(r.url); if (!u || !/^https?:$/.test(u.protocol)) continue;
      const method = String(r.method || "GET").toUpperCase();
      const tp = templatePath(u.pathname);
      const op = ops && ops.length ? opTemplateOf(ops, method, u.host.toLowerCase(), tp) : null;
      out.push({ ep: op ? op.key : endpointKey(method, r.url), method, host: u.host.toLowerCase(), template: op ? op.template : tp, pass: p.label, state: role.state, status: r.status || null, shape: r.respShape.shape, ref: { t: "req", pass: p.label, id: r.requestId } });
    }
  }
  return out;
}

function fieldsOf(e) {
  const out = [];
  for (const [name, s0] of Object.entries((e.node && e.node.k) || {}).slice(0, 120)) {
    let s = s0, nullable = false;
    if (s && s.t === "union") { const nn = (s.of || []).filter((x) => x.t !== "null"); nullable = nn.length !== (s.of || []).length; s = nn.length === 1 ? Object.assign({}, nn[0], { p: s0.p }) : s; }
    const type = !s ? "unknown" : s.t === "number" ? (s.int ? "integer" : "number") : s.t === "bool" ? "boolean" : s.t === "union" ? s.of.map((x) => x.t).join("|") : s.t;
    out.push({ name, type, format: s && s.f ? s.f : s && s.big ? "int64" : undefined, idKind: s && s.id ? s.id.kind : undefined, optional: s0.p != null && e.node.n != null ? s0.p < e.node.n : false, nullable: nullable || undefined });
  }
  return out;
}

// Published creation-month histogram of an entity's records (policy:
// src/redact/publish.js idTimeBuckets; never the session user's own entity).
function createdOf(e) {
  if (!e.pk || !D.TIME_KIND.test(String(e.pk.kind || ""))) return null;
  if (e.own) return { published: false, reason: "the session user's own account entity is never decoded (an alias endpoint such as /me returns it)" };
  const months = M.entityMonths(e);
  if (!months) return { published: false, reason: "no response held >= 3 time-bearing IDs of this entity (single records are never dated)" };
  const times = [];
  for (const [k, n] of Object.entries(months)) { const [y, m] = k.split("-").map(Number); for (let i = 0; i < n; i++) times.push(Date.UTC(y, m - 1, 15)); }
  const r = idTimeBuckets(times, { ownAccount: false });
  if (!r.published) return { published: false, reason: r.reason };
  const keys = Object.keys(r.buckets).filter((k) => k !== "other").sort();
  return { published: true, count: r.count, buckets: r.buckets, range: keys.length ? [keys[0], keys[keys.length - 1]] : null, note: "months of creation decoded from the IDs; months with fewer than 3 records merged into 'other'" };
}

// Foreign keys stated by the database itself: Postgres default constraint
// names "<table>_<column>_fkey" next to the table named in the same error.
function constraintRelations(model, ser) {
  const out = [];
  const tables = (ser.errorTables || []).slice().sort((a, b) => b.length - a.length);
  for (const cn of ser.constraintNames || []) {
    const m = /^(.+)_fkey$/.exec(cn); if (!m) continue;
    const t = tables.find((x) => m[1].startsWith(x + "_"));
    if (!t) continue;
    const col = m[1].slice(t.length + 1);
    const A = model.entities.find((e) => e.name.toLowerCase() === N.canon(t));
    if (!A) continue;
    let r = model.relations.find((x) => x.from === A && x.via === col);
    if (!r) {
      const stem = N.fieldStem(col); const B = stem && model.entities.find((e) => e.name.toLowerCase() === N.canon(stem));
      if (!B) continue;
      r = { from: A, to: B, role: N.canon(stem), via: col, kind: "fk", kinds: ["fk"], card: "N:1|1:1", signals: [] };
      model.relations.push(r);
    }
    if (!r.signals.some((s) => s.signal === "db-constraint")) r.signals.push({ signal: "db-constraint", w: 8, direct: true, why: "the server's database error named constraint " + cn + " on table " + t });
    out.push(cn);
  }
  return out;
}

function cardinalityOf(card) {
  const c = String(card || "N:1");
  if (c === "N:1|1:1") return { cardinality: "N:1", unresolved: "N:1 or 1:1 (no repeated reference observed)" };
  if (c === "N:M|1:N") return { cardinality: "N:M", unresolved: "N:M or 1:N (no repeated reference observed)" };
  return { cardinality: c };
}

function run(view) {
  const bundle = view.bundle;
  const caps = (bundle.scan && bundle.scan.caps) || {};
  const volumeOn = !!caps.idVolumeEstimate;
  const samples = samplesOf(bundle, ((view.facts || {}).api && view.facts.api.operations) || []);
  const model = M.build(samples, {});
  const fp = dbfp.detect(samples, model.entities);
  const confirmedConstraints = constraintRelations(model, fp.serialization);
  const notes = [];

  // ---- claims (also fused locally for the labels in facts)
  const graph = { nodes: [], edges: [], attrs: [] };
  for (const e of model.entities) {
    const ev = e.groups.flatMap((g) => g.refs || []).slice(0, 4);
    const claims = [{ signal: "observed-records", w: 3, ev, family: "datamodel" }];
    if (e.explicit === "server type name") claims.push({ signal: "server-type-name", w: 8, direct: true, ev, family: "datamodel" });
    else if (e.explicit) claims.push({ signal: "id-embedded-type", w: 3, ev, family: "datamodel" });
    graph.nodes.push({ type: "Entity", key: e.name, attrs: { fields: fieldsOf(e).map((f) => f.name), pk: e.idKey, pkKind: e.pk ? e.pk.kind : null, endpoints: e.endpoints.length, ownAccount: e.own || undefined, external: e.pk && e.pk.vnd ? Object.keys(e.pk.vnd) : undefined }, claims });
    if (e.pk && e.pk.kind) graph.attrs.push({ node: { type: "Entity", key: e.name }, name: "idKind", value: e.pk.kind, claim: { signal: "id-structure", w: /^(unknown|mixed|int|snowflake)$/.test(e.pk.kind) ? 1.5 : 3, ev } });
  }
  for (const r of model.relations) {
    if (r.to.unobserved) graph.nodes.push({ type: "Entity", key: r.to.name, attrs: { observed: false }, claims: [{ signal: "referenced-only", w: 1, family: "datamodel" }] });
    const c = cardinalityOf(r.card);
    graph.edges.push({ type: "refersTo", from: { type: "Entity", key: r.from.name }, to: { type: "Entity", key: r.to.name }, attrs: { via: r.via || null, nestedAs: r.nestedAs || undefined, cardinality: c.cardinality, unresolved: c.unresolved, kind: r.kinds.join("+") }, claims: r.signals.map((s) => ({ signal: s.signal, w: s.w, direct: !!s.direct, against: !!s.against, family: "datamodel-relation" })) });
  }
  for (const t of fp.technologies) graph.nodes.push({ type: "Technology", key: t.name, attrs: { layer: t.layer }, claims: t.signals.map((s) => ({ signal: s.class, w: s.w, direct: !!s.direct, family: "technology" })) });
  const g = new BKG();
  for (const x of graph.nodes) { const id = g.node(x.type, x.key, x.attrs); for (const c of x.claims || []) g.claim(id, c); }
  for (const x of graph.edges) { const id = g.edge(x.type, g.node(x.from.type, x.from.key), g.node(x.to.type, x.to.key), x.attrs); for (const c of x.claims || []) g.claim(id, c); }
  let cal = {}; try { cal = require("../shared/vendor-data").loadJson("calibration/decoder-bench-v1.json") || {}; } catch (e) { cal = {}; }
  g.fuse(cal);
  const label = (id) => { const x = g.get(id); return x ? x.label : "UNKNOWN"; };

  // ---- facts
  const entities = model.entities.map((e) => {
    const fields = fieldsOf(e);
    const created = createdOf(e);
    const vol = e.pk && e.pk.vol && volumeOn ? e.pk.vol : null;
    return {
      name: e.name, label: label("Entity:" + e.name), nameEvidence: e.nameEvidence.slice(0, 5),
      pk: { field: e.idKey, kind: e.pk ? e.pk.kind : null, kindText: D.kindText(e.pk && e.pk.kind) },
      fields, endpoints: e.endpoints.slice(0, 30), states: e.states, ownAccount: e.own || false,
      external: e.pk && e.pk.vnd ? Object.keys(e.pk.vnd) : undefined,
      distinctIds: e.pk && e.pk.fp ? (e.pk.fp.length >= 64 ? ">= 64" : e.pk.fp.length) : e.pk ? e.pk.d : null,
      created, volume: vol || undefined,
    };
  });
  const relations = model.relations.map((r) => {
    const c = cardinalityOf(r.card);
    return {
      from: r.from.name, to: r.to.name, via: r.via || null, nestedAs: r.nestedAs || undefined, kind: r.kinds.join("+"),
      cardinality: c.cardinality, unresolved: c.unresolved, unobserved: !!r.to.unobserved || undefined,
      inferredColumn: !r.via && r.kinds.includes("nested-array") ? N.snake(r.to.name) + "_id" : undefined,
      inclusion: r.inclusion != null ? r.inclusion : undefined, distinct: r.distinct || undefined,
      label: label("refersTo|Entity:" + r.from.name + "|Entity:" + r.to.name),
      signals: r.signals.map((s) => s.signal), why: r.signals.map((s) => (s.against ? "AGAINST: " : "") + s.why),
    };
  });
  // ID forensics per identifier field (primary keys and references).
  const idFields = [];
  for (const e of model.entities) {
    const all = [{ name: e.idKey, id: e.pk, pk: true }].concat(e.refFields.map((f) => ({ name: f.name, id: f.id, pk: false })));
    for (const f of all) {
      if (!f.id) continue;
      idFields.push({
        entity: e.name, field: f.name, pk: f.pk, kind: f.id.kind, kindText: D.kindText(f.id.kind),
        embeddedTypes: f.id.ty ? Object.keys(f.id.ty) : undefined, vendors: f.id.vnd ? Object.keys(f.id.vnd) : undefined, prefix: f.id.px || undefined,
        distinct: f.id.fp ? (f.id.fp.length >= 64 ? ">= 64" : f.id.fp.length) : f.id.d, occurrences: f.id.n,
        generatorNodes: f.id.wk ? ">= " + f.id.wk : undefined, ambiguousLayouts: f.id.amb && f.id.amb.length > 1 ? f.id.amb : undefined,
        solver: f.id.sv || undefined, volume: f.pk && volumeOn && f.id.vol ? f.id.vol : undefined,
      });
    }
  }
  const technologies = fp.technologies.map((t) => ({ name: t.name, layer: t.layer, label: label("Technology:" + t.name), classes: Array.from(new Set(t.signals.map((s) => s.class))), signals: t.signals }));
  const solved = idFields.filter((f) => f.solver).length;
  notes.push(solved ? "Epoch / shift solver: " + solved + " ID field(s) had >= 8 (ID, created_at) pairs in one response and were solved in the worker." : "Epoch / shift solver: SKIPPED - no response held >= 8 (64-bit ID, created_at) pairs (it runs in the body worker on raw pairs only).");
  notes.push(volumeOn ? "Volume estimation: ON (opt-in caps.idVolumeEstimate). German-tank estimates over sequential integer IDs with a KS uniformity gate; rounded to 2 significant figures; INFERRED, never fact." : "Volume estimation: OFF (opt-in caps.idVolumeEstimate; decision D5).");
  notes.push("ID creation times: month buckets only, >= 5 IDs, months with < 3 records merged; never for the session user's own account entity; single records are never dated.");
  if (model.stats.droppedGroups) notes.push(model.stats.droppedGroups + " record group(s) beyond the " + M.CAP.groups + "-group cap were NOT analyzed.");

  return {
    findings: [],
    facts: {
      datamodel: {
        schema: "rs.datamodel/1", entities, relations, idFields, technologies, serialization: fp.serialization,
        confirmedConstraints, notes,
        stats: { samples: samples.length, bodies: model.stats.bodies, groups: model.stats.groups, entities: entities.length, relations: relations.length, droppedGroups: model.stats.droppedGroups, caps: model.stats.caps, volumeEstimate: volumeOn },
        graph,
      },
    },
  };
}

module.exports = { run, samplesOf, createdOf, cardinalityOf };
