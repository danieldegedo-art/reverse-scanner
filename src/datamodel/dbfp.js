"use strict";

// DB / ORM / framework fingerprints from serialization (v3 M6, research 03
// C5). Value-free inputs only: timestamp grammars, decimal scales, cursor
// kinds, DB error grammars and constraint names, error codes, key names and
// envelope key sets carried by the shapes. Every signal belongs to a CLASS;
// claims go to the knowledge graph as Technology nodes and the fusion decides
// the label (one heuristic class stays INFERRED or UNKNOWN; an error text in a
// database's own grammar, or a PostgREST / Prisma error code, is a direct
// observation of the server).

const N = require("./names");

// Timestamp grammar -> runtime candidates. Keys: T|S separator, fraction
// digits, zone (Z, +00:00, +0000, +hh:mm, UTC, "" naive), -nosec.
function grammarClaims(tg, tz0) {
  const out = [];
  const keys = Object.keys(tg || {}).filter((k) => !/^epoch/.test(k));
  if (!keys.length) return out;
  const total = keys.reduce((a, k) => a + tg[k], 0);
  const share = (re) => keys.filter((k) => re.test(k)).reduce((a, k) => a + tg[k], 0) / total;
  const digitsZ = new Set(keys.filter((k) => /^T\dZ$/.test(k)).map((k) => Number(k[1])));
  const ev = (detail) => ({ class: "timestamp-grammar", detail });
  if (share(/^T6\+00:00$/) >= 0.8) out.push(["Python", "runtime", 3, ev("ISO-8601, 6 fraction digits, +00:00 (datetime.isoformat)")]);
  else if (share(/^T6Z$/) >= 0.8) { out.push(["Django REST framework", "framework", 1, ev("6 fraction digits + Z (DRF replaces +00:00 by Z)")]); out.push(["Laravel", "framework", 1, ev("6 fraction digits + Z (Carbon toJSON since Laravel 7)")]); }
  else if (share(/^T7Z$/) >= 0.5) out.push([".NET", "runtime", 3, ev("7 fraction digits + Z (System.Text.Json DateTime)")]);
  else if (share(/^S0UTC$/) >= 0.8) out.push(["Ruby", "runtime", 3, ev("'YYYY-MM-DD hh:mm:ss UTC' (Time#to_s in plain to_json)")]);
  else if (share(/^S0$/) >= 0.8) out.push(["MySQL", "database", 1.5, ev("'YYYY-MM-DD hh:mm:ss' without zone (DATETIME text)")]);
  else if (digitsZ.size >= 2 && !tz0 && share(/^T\dZ$/) >= 0.8) out.push(["Go", "runtime", 3, ev("variable fraction digits with trailing zeros trimmed (encoding/json RFC3339Nano)")]);
  else if (keys.every((k) => /^T[369]Z$/.test(k)) && digitsZ.size >= 2 && tz0) out.push(["Java", "runtime", 3, ev("3 / 6 / 9-digit fraction groups + Z (Instant.toString)")]);
  else if (keys.some((k) => /-nosec$/.test(k)) && share(/^T0-nosec$|^T\d$/) >= 0.5) out.push(["Java", "runtime", 1.5, ev("local date-time without zone, ':00' seconds dropped (LocalDateTime.toString)")]);
  else if (share(/^T3Z$/) >= 0.95) out.push(["Node.js", "runtime", 1, ev("3 fraction digits + Z (Date.toISOString; also Rails)")]);
  return out;
}

// Signals over all bodies. samples: [{ shape, status, ep }]
function collect(samples) {
  const acc = { tg: {}, tz0: 0, sc: {}, cur: {}, ck: new Set(), db: {}, cn: new Set(), tbl: new Set(), ec: {}, keys: new Map(), envelopes: {}, phpDate: 0 };
  const sum = (m, src) => { for (const [k, v] of Object.entries(src || {})) m[k] = (m[k] || 0) + v; };
  const visit = (node, depth) => {
    if (!node || depth > 24) return;
    if (node.t === "union") { for (const m of node.of || []) visit(m, depth); return; }
    if (node.t === "array" || node.t === "map") { visit(node.of, depth + 1); return; }
    if (node.t === "string" || node.t === "number") {
      sum(acc.tg, node.tg); acc.tz0 += node.tz0 || 0; sum(acc.sc, node.sc); sum(acc.cur, node.cur); sum(acc.db, node.db); sum(acc.ec, node.ec);
      for (const x of node.ck || []) acc.ck.add(x); for (const x of node.cn || []) acc.cn.add(x); for (const x of node.tbl || []) acc.tbl.add(x);
      return;
    }
    if (node.t !== "object" || !node.k) return;
    const ks = Object.keys(node.k);
    for (const k of ks) acc.keys.set(k, (acc.keys.get(k) || 0) + 1);
    if (node.k.date && node.k.timezone_type && node.k.timezone) acc.phpDate++;
    for (const k of ks) visit(node.k[k], depth + 1);
  };
  for (const s of samples) {
    if (!s.shape) continue;
    visit(s.shape, 0);
    const root = s.shape.t === "object" ? s.shape : null;
    if (!root) continue;
    const has = (...ks) => ks.every((k) => root.k[k]);
    if (has("count", "next", "previous", "results")) acc.envelopes.drf = (acc.envelopes.drf || 0) + 1;
    if (has("current_page", "data") && (root.k.last_page || root.k.per_page)) acc.envelopes.laravel = (acc.envelopes.laravel || 0) + 1;
    if (has("content", "pageable") || has("content", "totalElements")) acc.envelopes.spring = (acc.envelopes.spring || 0) + 1;
    if (root.k["hydra:member"]) acc.envelopes.hydra = (acc.envelopes.hydra || 0) + 1;
    if (has("affected_rows", "returning")) acc.envelopes.hasura = (acc.envelopes.hasura || 0) + 1;
    if (has("data", "meta") && root.k.meta.t === "object" && root.k.meta.k && root.k.meta.k.pagination) acc.envelopes.strapi = (acc.envelopes.strapi || 0) + 1;
    if (has("code", "details", "hint", "message")) acc.envelopes.postgrestError = (acc.envelopes.postgrestError || 0) + 1;
  }
  return acc;
}

const DB_TECH = { postgresql: ["PostgreSQL", "database"], mysql: ["MySQL", "database"], sqlite: ["SQLite", "database"], sqlserver: ["SQL Server", "database"], prisma: ["Prisma", "orm"], mongodb: ["MongoDB", "database"] };

// -> [{ name, layer, signals: [{ class, detail, w, direct? }] }]
function detect(samples, entities) {
  const acc = collect(samples || []);
  const techs = new Map();
  const claim = (name, layer, w, ev, direct) => {
    const t = techs.get(name) || { name, layer, signals: [] };
    if (!t.signals.some((s) => s.class === ev.class && s.detail === ev.detail)) t.signals.push(Object.assign({ w, direct: !!direct }, ev));
    techs.set(name, t);
  };
  for (const [name, layer, w, ev] of grammarClaims(acc.tg, acc.tz0)) claim(name, layer, w, ev);
  if (acc.phpDate) claim("PHP", "runtime", 3, { class: "timestamp-grammar", detail: "DateTime serialized as {date, timezone_type, timezone} (json_encode)" });
  // Database error grammar: the server's own error text.
  for (const [engine, n] of Object.entries(acc.db)) { const [name, layer] = DB_TECH[engine] || [engine, "database"]; claim(name, layer, 8, { class: "db-error", detail: "error text in " + name + "'s own grammar (" + n + " body/ies)" + (acc.cn.size ? "; constraint names: " + Array.from(acc.cn).slice(0, 4).join(", ") : "") }, true); }
  for (const code of Object.keys(acc.ec)) {
    if (/^PGRST/.test(code)) { claim("PostgREST", "framework", 8, { class: "error-code", detail: "error code " + code }, true); claim("PostgreSQL", "database", 3, { class: "error-code", detail: "PostgREST serves PostgreSQL" }); }
    else if (/^prisma:/.test(code)) claim("Prisma", "orm", 8, { class: "error-code", detail: "Prisma error code " + code.slice(7) }, true);
    else if (/^sqlstate:/.test(code)) claim("PostgreSQL", "database", /P/.test(code) ? 3 : 1.5, { class: "error-code", detail: "SQLSTATE " + code.slice(9) });
  }
  // Envelopes.
  const E = acc.envelopes;
  if (E.drf) claim("Django REST framework", "framework", 3, { class: "envelope", detail: "{count, next, previous, results} pagination envelope" });
  if (E.laravel) claim("Laravel", "framework", 3, { class: "envelope", detail: "{current_page, data, last_page, per_page} paginator" });
  if (E.spring) claim("Spring Data", "framework", 3, { class: "envelope", detail: "{content, pageable, totalElements} Page" });
  if (E.hydra) claim("API Platform", "framework", 3, { class: "envelope", detail: "Hydra collection (hydra:member)" });
  if (E.hasura) claim("Hasura", "framework", 3, { class: "envelope", detail: "{affected_rows, returning} mutation response" });
  if (E.strapi) claim("Strapi", "framework", 1.5, { class: "envelope", detail: "{data, meta: {pagination}}" });
  if (E.postgrestError) claim("PostgREST", "framework", 1.5, { class: "envelope", detail: "{code, details, hint, message} error body" });
  // Cursors.
  if (acc.cur["relay-offset"]) claim("graphql-relay", "framework", 1.5, { class: "cursor", detail: "base64 'arrayconnection:<offset>' cursors (offset-backed connections)" });
  if (acc.cur["laravel-cursor"]) claim("Laravel", "framework", 3, { class: "cursor", detail: "cursor carries _pointsToNextItems" });
  if (acc.cur["es-scroll"]) claim("Elasticsearch", "database", 3, { class: "cursor", detail: "Elasticsearch scroll ID" });
  // Key names: version keys, timestamp columns, ID formats.
  const K = (k) => acc.keys.has(k);
  if (K("__v") && K("_id")) claim("Mongoose", "orm", 3, { class: "version-key", detail: "__v version key next to _id" });
  if (K("lock_version")) claim("Ruby on Rails", "framework", 3, { class: "version-key", detail: "lock_version (optimistic locking)" });
  if (K("_rev") && !K("_createdAt")) claim("CouchDB", "database", 1.5, { class: "version-key", detail: "_rev revision key" });
  if (K("inserted_at")) claim("Ecto (Phoenix)", "orm", 3, { class: "timestamp-columns", detail: "inserted_at / updated_at" });
  if (K("date_created") && K("date_updated")) claim("Directus", "framework", 3, { class: "timestamp-columns", detail: "date_created / date_updated" });
  if (K("_createdAt") && K("_rev")) claim("Sanity", "framework", 3, { class: "timestamp-columns", detail: "_createdAt + _rev" });
  if (K("documentId") && K("publishedAt")) claim("Strapi", "framework", 3, { class: "timestamp-columns", detail: "documentId + publishedAt (Strapi v5)" });
  if (K("deleted_at")) claim("Laravel", "framework", 1, { class: "timestamp-columns", detail: "deleted_at soft deletes (also Rails paranoia)" });
  const pkKinds = new Map();
  for (const e of entities || []) if (e.pk && e.pk.kind) pkKinds.set(e.pk.kind, (pkKinds.get(e.pk.kind) || 0) + 1);
  if (pkKinds.get("objectid")) claim("MongoDB", "database", 3, { class: "id-format", detail: pkKinds.get("objectid") + " entity/ies keyed by ObjectId" });
  if (pkKinds.get("uuid-sqlserver-seq")) claim("SQL Server", "database", 3, { class: "id-format", detail: "NEWSEQUENTIALID() primary keys" });
  if (pkKinds.get("spanner-bitrev")) claim("Cloud Spanner", "database", 3, { class: "id-format", detail: "bit-reversed positive sequence keys" });
  if (pkKinds.get("firebase-push")) claim("Firebase Realtime Database", "database", 3, { class: "id-format", detail: "push IDs as keys" });
  if (pkKinds.get("cuid1")) claim("Prisma", "orm", 1, { class: "id-format", detail: "cuid() keys (Prisma default; also other libraries)" });
  // Naming convention supports already-claimed frameworks consistent with it.
  const conv = N.namingConvention(Array.from(acc.keys.keys()).filter((k) => !/^[_@$]/.test(k)));
  const SNAKE = new Set(["Django REST framework", "Laravel", "Ruby on Rails", "Ecto (Phoenix)", "Hasura", "PostgREST", "Python", "Ruby"]);
  const CAMEL = new Set(["Mongoose", "Prisma", "Node.js", "Strapi", "Spring Data", "Java"]);
  if (conv && conv.style !== "mixed") for (const t of techs.values()) if (t.signals.some((s) => s.w >= 3 || s.direct) && ((conv.style === "snake_case" && SNAKE.has(t.name)) || (conv.style === "camelCase" && CAMEL.has(t.name)) || (conv.style === "PascalCase" && t.name === ".NET"))) t.signals.push({ class: "naming-convention", detail: conv.style + " keys (" + Math.round(conv.share * 100) + "% of " + conv.keys + ")", w: 1 });
  const decimals = Object.keys(acc.sc);
  const serialization = { naming: conv, decimalAsString: decimals.length ? { scales: decimals.sort() } : null, timestampGrammars: acc.tg, cursorKinds: acc.cur, cursorKeys: Array.from(acc.ck).slice(0, 12), constraintNames: Array.from(acc.cn).slice(0, 20), errorTables: Array.from(acc.tbl).slice(0, 20), errorCodes: Object.keys(acc.ec).slice(0, 20) };
  return { technologies: Array.from(techs.values()).sort((a, b) => a.name.localeCompare(b.name)), serialization };
}

module.exports = { detect, grammarClaims, collect };
