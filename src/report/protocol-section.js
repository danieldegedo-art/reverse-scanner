"use strict";

// Report block for the v3 M4 protocol decoders (facts.protocols, built by
// src/analyzers/protocols.js). Rendered at the end of section 7. Everything
// here is value-free at source: identifiers (operation, type, field, table,
// column, event, procedure, tool and model names), key names, value types,
// templated topics and counts. Full data: bundle.json facts.protocols
// (graphql.sdl = schema.partial.graphql, realtime.asyncapi = AsyncAPI 3.0).

const pad = (s, n) => { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); };
const list = (a, n) => { const x = (a || []).slice(0, n); return x.join(",") + ((a || []).length > n ? ",+" + ((a || []).length - n) : ""); };
const SDL_LINES = 80;

function renderProtocols(push, pr) {
  if (!pr) return;
  push("");
  push("  DECODED PROTOCOLS (from observed traffic: GraphQL, real-time, BaaS, Next.js RSC, AI streams; value-free):");
  const st = pr.stats || {};
  const dec = Object.entries(st.decoders || {});
  push("  Decoders: " + (dec.length ? dec.map(([id, s]) => id + " " + (s.inputs || 0) + " body(ies)" + (s.frames ? "/" + s.frames + " frame(s)" : "") + " -> " + (s.records || 0) + " record(s)" + (s.errors ? " [" + s.errors + " error(s)]" : "")).join("; ") : "none matched") + "  (requests decoded " + (st.requestsDecoded || 0) + "/" + (st.requests || 0) + ", channels decoded " + (st.channelsDecoded || 0) + ")");
  if (!pr.graphql && !pr.realtime && !pr.baas && !pr.next && !pr.ai && !pr.protobuf) {
    push("    No GraphQL, real-time framing, PostgREST / tRPC / JSON-RPC / Firestore, RSC, AI-stream or protobuf / gRPC-web traffic was recognised in the captured bodies and frames.");
    push("    (NOT DETERMINED for traffic whose bodies were not captured.)");
  }
  graphql(push, pr.graphql);
  realtime(push, pr.realtime);
  baas(push, pr.baas);
  next(push, pr.next);
  ai(push, pr.ai);
  protobuf(push, pr.protobuf);
  if ((pr.caps || []).length) push("  Caps hit (output truncated): " + pr.caps.join("; "));
}

function graphql(push, g) {
  if (!g) return;
  const c = g.counts || {};
  push("");
  push("  GraphQL: " + c.operations + " operation(s) on " + (g.endpoints || []).length + " endpoint(s); partial schema " + c.types + " type(s), " + c.fields + " field(s) (" + c.confirmedFields + " CONFIRMED, " + c.placeholders + " placeholder type(s)). No introspection was sent.");
  if (g.introspectionByPage) push("    The page itself sent " + g.introspectionByPage + " introspection document(s) (counted, not used).");
  push("    Operations (one endpoint row per operation name):");
  for (const o of (g.operations || []).slice(0, 40)) {
    const where = o.endpoint || (o.channel ? "WS " + o.channel : o.base);
    const out = o.outcomes || {};
    const parts = [pad((o.op || "?"), 13) + (o.name || "(anonymous)"), where];
    if (o.count > 1) parts.push("x" + o.count);
    if (o.sources && o.sources.length) parts.push("via=" + o.sources.join("/"));
    if (o.persisted) parts.push("persisted" + (o.apqHashes ? "(" + o.apqHashes + " hash)" : ""));
    if (o.roots && o.roots.length) parts.push("roots=[" + list(o.roots, 6) + "]");
    if (o.vars && o.vars.length) parts.push("vars=[" + list(o.vars.map((v) => v.name + ":" + v.type), 6) + "]");
    else if (o.varsSent && o.varsSent.length) parts.push("vars sent=[" + list(o.varsSent.map((v) => v.name + ":" + v.kind), 6) + "]");
    parts.push("data=" + (out.data || 0) + " errors=" + (out.errors || 0) + (out.noResponse ? " no-response=" + out.noResponse : "") + (out.persistedNotFound ? " persisted-not-found=" + out.persistedNotFound : ""));
    if (o.errorCodes && o.errorCodes.length) parts.push("codes=[" + list(o.errorCodes, 4) + "]");
    push("    * " + parts.join("  "));
  }
  if ((g.operations || []).length > 40) push("    ... and " + (g.operations.length - 40) + " more (facts.protocols.graphql.operations).");
  if ((g.rejected || []).length) push("    Fields rejected by the server (\"Cannot query field\"): " + list(g.rejected.map((r) => (r.type || "?") + "." + r.field), 12));
  if (g.responsesOnly) push("    " + g.responsesOnly + " response(s) without a document (persisted queries): their fields are INFERRED from response keys (may be aliases).");
  const sdl = String(g.sdl || "").split("\n").filter((l) => l && !/^# (from observed|Per-field|the field and|response had|aliases\)|observed \(no|variable declarations)/.test(l));
  if (sdl.length > 1) {
    push("    Partial schema (schema.partial.graphql" + (sdl.length > SDL_LINES ? ", first " + SDL_LINES + " of " + sdl.length + " lines" : "") + "):");
    for (const l of sdl.slice(0, SDL_LINES)) push("      " + l);
    if (sdl.length > SDL_LINES) push("      ... full text in bundle.json facts.protocols.graphql.sdl");
  }
}

function realtime(push, r) {
  if (!r) return;
  push("");
  push("  Real-time capability map: " + r.sockets.length + " socket(s)/stream(s); AsyncAPI 3.0 document in bundle.json facts.protocols.realtime.asyncapi ('receive' = sent by the page).");
  for (const s of r.sockets.slice(0, 20)) {
    push("    * [" + s.confidence + "] " + (s.url || s.key) + "  " + (s.protocol || "unknown framing") + (s.subprotocol ? "  subprotocol=" + s.subprotocol : "") + "  " + s.kind + "  frames>=" + s.frames + (s.evidence && s.evidence.length ? "  (" + s.evidence.join(", ") + ")" : ""));
    if (s.namespaces && s.namespaces.length > 1) push("        namespaces: " + list(s.namespaces, 10));
    const msgs = (s.messages || []).filter((m) => !/^(ping|pong|heartbeat|ka|noop)$/.test(m.type) && m.name !== "heartbeat");
    for (const m of msgs.slice(0, 25)) {
      const label = m.name && m.name !== m.type ? m.type + " " + m.name : m.type;
      push("        " + (m.dir === "sent" ? "->" : "<-") + " " + pad(label, 34) + (m.topic ? " topic=" + m.topic : m.ns && m.ns !== "/" ? " ns=" + m.ns : "") + "  x" + m.n + "+" + (m.keys && m.keys.length ? "  keys=[" + list(m.keys, 10) + "]" : "") + (m.action ? "  action=" + m.action : "") + (m.handler ? "  (server handler)" : ""));
    }
    if (msgs.length > 25) push("        ... and " + (msgs.length - 25) + " more message signature(s)");
    for (const t of s.tables || []) push("        Supabase postgres_changes: " + t.schema + "." + t.table + (t.events.length ? " [" + t.events.join(",") + "]" : "") + (t.filters.length ? " filter=" + list(t.filters, 4) : "") + (t.columns.length ? " columns=" + list(t.columns.map((c) => c.name + (c.type ? ":" + c.type : "")), 12) : ""));
    if (s.models && s.models.length) push("        Turbo stream models: " + list(s.models, 8));
  }
  if (r.sockets.length > 20) push("    ... and " + (r.sockets.length - 20) + " more (facts.protocols.realtime.sockets).");
}

function baas(push, b) {
  if (!b) return;
  const p = b.postgrest;
  if (p) {
    push("");
    push("  PostgREST / Supabase (" + list(p.hosts, 3) + "): " + p.tables.length + " table(s), " + p.rpc.length + " rpc function(s)" + (p.services.length ? ", services: " + list(p.services.map((s) => s.service), 8) : ""));
    for (const t of p.tables.slice(0, 30)) {
      push("    * " + t.table + "  " + t.methods.join("/") + "  x" + t.calls + (t.total != null ? "  total rows (Content-Range)=" + t.total : "") + (t.statuses.length ? "  status=" + t.statuses.join("/") : ""));
      if (t.columns.length) push("        columns: " + list(t.columns, 20));
      if (t.embeds.length) push("        embeds (foreign keys): " + list(t.embeds.map((e) => e.name + (e.hints.length ? "!" + e.hints[0] : "") + (e.aliases.length ? " as " + e.aliases[0] : "")), 8));
      if (t.filters.length) push("        filters: " + list(t.filters, 12) + (t.order.length ? "  order: " + list(t.order, 6) : ""));
      if (t.rejectedColumns.length) push("        rejected columns (undefined column): " + list(t.rejectedColumns, 8));
    }
    for (const f of p.rpc.slice(0, 20)) push("    * rpc/" + f.fn + "(" + list(f.args, 10) + ")  x" + f.calls);
    if (p.errors.length) push("    error codes: " + list(p.errors.map((e) => e.code + " x" + e.n), 8));
  }
  if (b.trpc) {
    push("");
    push("  tRPC procedures: " + b.trpc.length);
    for (const t of b.trpc.slice(0, 30)) push("    * " + pad(t.type || "?", 9) + t.proc + "  x" + t.calls + (t.ok < t.calls ? "  failed=" + (t.calls - t.ok) : "") + (t.errors.length ? " [" + list(t.errors, 3) + "]" : "") + (t.input.length ? "  input=[" + list(t.input, 8) + "]" : "") + (t.output.length ? "  output=[" + list(t.output, 8) + "]" : ""));
  }
  if (b.jsonrpc) {
    push("");
    push("  JSON-RPC methods: " + b.jsonrpc.length);
    for (const m of b.jsonrpc.slice(0, 30)) push("    * " + m.method + (m.odoo ? " (" + m.odoo.model + "." + m.odoo.method + ")" : "") + "  x" + m.calls + (m.paramKeys.length ? "  params=[" + list(m.paramKeys, 8) + "]" : "") + (m.errors.length ? "  errors=" + list(m.errors, 4) : "") + "  " + m.endpoint);
  }
  if (b.pocketbase) {
    push("");
    push("  PocketBase collections: " + b.pocketbase.length);
    for (const c of b.pocketbase.slice(0, 30)) push("    * " + c.collection + "  x" + c.calls + "  " + list(c.actions, 4) + (c.fields.length ? "  fields=[" + list(c.fields, 12) + "]" : "") + (c.expand.length ? "  expand=[" + list(c.expand, 6) + "]" : "") + (c.query.length ? "  query=" + list(c.query, 6) : "") + (c.structural ? "" : "  (path only: INFERRED)"));
  }
  if (b.firestore) {
    push("");
    push("  Firestore collections: " + b.firestore.length);
    for (const c of b.firestore.slice(0, 30)) push("    * " + c.collection + "  queries=" + c.queries + " docs=" + c.docs + (c.writes ? " writes=" + c.writes : "") + (c.fields.length ? "  fields=[" + list(c.fields.map((f) => f.name + ":" + f.type), 12) + "]" : "") + (c.refs.length ? "  refs=[" + list(c.refs, 6) + "]" : "") + (c.filters.length ? "  filters=[" + list(c.filters, 6) + "]" : ""));
  }
}

function next(push, n) {
  if (!n) return;
  push("");
  const f = n.flight;
  push("  Next.js / React Server Components: " + (f ? f.responses + " Flight payload(s), " + f.rows + " row(s), " + f.errorRows + " error row(s), " + f.serverRefs + " server reference(s)" : "no Flight payload decoded") + "; " + n.actions.length + " server action id(s); " + n.rscRequests + " RSC request(s), " + n.prefetches + " prefetch(es)");
  const routes = Array.from(new Set([].concat(n.routerRoutes || [], (f && f.routes) || [])));
  if (routes.length) push("    App routes (router state tree / Flight): " + list(routes, 20));
  if (f) for (const c of f.components.slice(0, 25)) push("    * client component " + c.name + (c.routes.length ? "  route=" + list(c.routes, 3) : "") + (c.props.length ? "  props=[" + list(c.props, 10) + "]" : ""));
  for (const a of n.actions.slice(0, 20)) push("    * server action " + a.id + "  " + a.endpoint + "  x" + a.calls + (a.statuses.length ? "  status=" + a.statuses.join("/") : "") + (a.revalidated ? "  revalidated=" + a.revalidated : ""));
}

function ai(push, a) {
  if (!a) return;
  push("");
  push("  AI streaming endpoints: " + a.length + " (generated text is counted, never kept)");
  for (const e of a.slice(0, 20)) {
    push("    * " + e.endpoint + "  format=" + list(e.providers, 3) + "  streams=" + e.streams + (e.models.length ? "  models=" + list(e.models, 5) : "") + "  text=" + e.text.chars + " chars/" + e.text.deltas + " deltas" + (e.finish.length ? "  finish=" + list(e.finish, 4) : "") + (e.structural ? "" : "  (single frame type: INFERRED)"));
    if (e.tools.length) push("        tools: " + list(e.tools.map((t) => t.name + "(" + list(t.argKeys, 6) + ") x" + t.calls), 10));
  }
}

function protobuf(push, pb) {
  if (!pb) return;
  push("");
  push("  Protobuf / gRPC-web / Connect methods: " + pb.methods.length + " (wire schemas: field numbers and wire types; names are not on the wire) -> " + pb.protoFile);
  const d = pb.descriptors;
  if (d) {
    push("    Schema shipped in the client code (" + list(d.sources, 3) + "): " + d.files.length + " .proto file(s), " + d.messages + " message(s), " + d.enums + " enum(s), " + d.services + " service(s) with " + d.methodsDeclared + " rpc(s)" + (d.files.length ? "  [" + list(d.files, 4) + "]" : ""));
    push("    Joined to observed calls: " + d.methodsJoined + " method(s); fields seen on the wire " + d.fieldsSeen + ", declared but not seen " + d.fieldsNotSeen + ", on the wire only " + d.wireOnly + (d.contradicted ? ", CONTRADICTED wire types " + d.contradicted : ""));
  }
  const shape = (t) => (t ? t.fields.slice(0, 10).map((f) => f.no + ":" + (f.message ? "msg{" + f.message.fields.length + "}" : f.type) + (f.repeated ? "[]" : "")).join(",") + (t.fields.length > 10 ? ",+" + (t.fields.length - 10) : "") : "not observed");
  for (const m of pb.methods.slice(0, 30)) {
    push("    * " + (m.kind === "grpc" ? "/" + m.fullService + "/" + m.rpc : m.method + " " + m.host + m.template) + "  " + m.framing.join("/") + "  x" + m.calls + (m.serverStreaming ? "  server-streaming" : "") + (m.compressed ? "  compressed=" + m.compressed + " (not decoded)" : ""));
    if (m.descriptor) {
      const names = (j) => (j ? j.fields.slice(0, 10).map((f) => (f.name || "field_" + f.no) + "=" + f.no + (f.status === "seen" ? "" : f.status === "not seen" ? "(not seen)" : "(wire only)") + (f.contradicted ? "(CONTRADICTED)" : "")).join(",") + (j.fields.length > 10 ? ",+" + (j.fields.length - 10) : "") : "not observed");
      push("        " + (m.descriptor.request || "?") + " {" + names(m.requestJoin) + "} -> " + (m.descriptor.response || "?") + " {" + names(m.responseJoin) + "}  [" + m.descriptor.label + ": " + (m.descriptor.how === "declared" ? "the client's service declares this rpc" : "matched by the Request / Response naming convention") + "]");
    } else push("        request {" + (m.requestSeen ? shape(m.request) : "not observed") + "}  response {" + (m.responseSeen ? shape(m.response) : "not observed") + "}");
  }
}

module.exports = { renderProtocols };
