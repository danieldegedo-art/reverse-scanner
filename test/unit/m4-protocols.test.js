"use strict";

// v3 M4 unit tests: protocol decoders (src/protocols/*), the protocols
// analyzer (facts.protocols: GraphQL partial SDL, real-time catalog +
// AsyncAPI, BaaS, Next.js, AI streams, graph claims), the ingest reducers
// for Next.js headers, B4 (one endpoint row per GraphQL operation), value-
// freeness (planted canaries never reach a record) and ReDoS bounds.

const test = require("node:test");
const assert = require("node:assert");
const reg = require("../../src/protocols/registry");
const gdoc = require("../../src/protocols/graphql-doc");
const gql = require("../../src/protocols/graphql");
const C = require("../../src/protocols/common");
const flight = require("../../src/protocols/flight");
const postgrest = require("../../src/protocols/postgrest");
const trpc = require("../../src/protocols/trpc");
const realtime = require("../../src/protocols/realtime");
const nh = require("../../src/protocols/next-headers");
const P = require("../../src/analyzers/protocols");
const { apiEndpoints } = require("../../src/analyzers/derive");

// Planted values: none of these may appear in any decoder output.
const K = {
  email: "m4canary.person@example.org", name: "Zebulon Quixotefield", token: "tok_M4CANARY_9f8e7d6c5b4a",
  text: "M4CANARY secret message body", id: "m4canary-user-0451", slug: "m4canary-private-post", gen: "M4CANARY generated answer",
};
const leaks = (v) => { const s = JSON.stringify(v); return Object.entries(K).filter(([, x]) => s.includes(x) || s.includes(x.toLowerCase())).map(([k]) => k); };
const body = (text, meta) => reg.decodeBody({ text, meta }, { fpKey: "unit-key" });
const frames = (fs, meta, state) => reg.decodeFrames(fs, meta, { fpKey: "unit-key", state: state || {} });
const J = JSON.stringify;

test("registry: every M4 decoder is registered from BUILTINS", () => {
  // Other milestones register their own decoders too (e.g. M7 infra body signals).
  for (const m of ["./ai-stream", "./firestore", "./flight", "./graphql", "./jsonrpc", "./postgrest", "./realtime", "./trpc"]) assert.ok(reg.BUILTINS.includes(m), m + " in BUILTINS");
  body("{}", { url: "https://x.test/", dir: "response" });
  const ids = reg.list().map((d) => d.id);
  for (const id of ["graphql", "realtime", "postgrest", "trpc", "jsonrpc", "firestore", "flight", "ai-stream"]) assert.ok(ids.includes(id), id + " registered: " + ids.join(","));
});

test("graphql-doc: parser flattens aliases, fragments, type conditions, args and variables without literals", () => {
  const doc = gdoc.parse(`query GetFeed($first: Int = 10, $ids: [ID!]!) @live {
    me: viewer { ...U }
    feed(first: $first, filter: { tag: "${K.text}", owner: $ids }, sort: NEWEST) @include(if: true) {
      ... on Article { title body }
      ... on Video { url(size: 3) }
    }
  }
  fragment U on User { id email }`, reg.makeBudget());
  const flat = gdoc.flatten(doc);
  assert.strictEqual(flat.operations.length, 1);
  const op = flat.operations[0];
  assert.strictEqual(op.op, "query"); assert.strictEqual(op.name, "GetFeed");
  assert.deepStrictEqual(op.vars.map((v) => v.name + ":" + gdoc.printType(v.ty, v.w)), ["first:Int", "ids:[ID!]!"]);
  const p = op.fields.map((f) => f.p.join(".") + (f.on ? "@" + f.on : ""));
  for (const x of ["me", "me.id@User", "me.email@User", "feed", "feed.title@Article", "feed.url@Video"]) assert.ok(p.includes(x), x + " in " + p.join(" "));
  assert.strictEqual(op.fields.find((f) => f.p.join(".") === "me").f, "viewer");
  const feed = op.fields.find((f) => f.f === "feed");
  assert.deepStrictEqual(feed.a.map((a) => a.n + ":" + a.k), ["first:var", "filter:obj", "sort:enum"]);
  assert.deepStrictEqual(leaks(flat), []);
  assert.throws(() => gdoc.parse("query { a(", reg.makeBudget()), gdoc.GqlSyntaxError);
});

test("graphql: POST, batch, GET + APQ, errors and responses are decoded value-free", () => {
  const url = "https://api.x.test/graphql";
  const q = { operationName: "GetUser", query: "query GetUser($id: ID!) { user(id: $id) { __typename id name } }", variables: { id: K.id } };
  const req = body(J(q), { url, method: "POST", mime: "application/json", dir: "request" });
  const op = req.records.find((r) => r.kind === "graphql.operation");
  assert.ok(op && op.name === "GetUser" && op.op === "query" && op.src === "post", J(req));
  assert.deepStrictEqual(op.varsSent.map((v) => v.name + ":" + v.k), ["id:string"]);
  const batch = body(J([q, { operationName: "Two", query: "mutation Two { logout }" }]), { url, method: "POST", mime: "application/json", dir: "request" });
  assert.deepStrictEqual(batch.records.filter((r) => r.kind === "graphql.operation").map((r) => [r.name, r.index, r.src]), [["GetUser", 0, "batch"], ["Two", 1, "batch"]]);
  const res = body(J({ data: { user: { __typename: "User", id: K.id, name: K.name } } }), { url, method: "POST", mime: "application/json", status: 200, dir: "response" });
  const r = res.records.find((x) => x.kind === "graphql.response");
  assert.ok(r.hasData && !r.hasErrors);
  assert.ok(r.paths.some((x) => x.p.join(".") === "user" && x.tn && x.tn[0] === "User"));
  const err = body(J({ errors: [{ message: 'Cannot query field "secretField" on type "User". Did you mean "name"?', extensions: { code: "GRAPHQL_VALIDATION_FAILED" } }] }), { url, method: "POST", mime: "application/json", dir: "response" });
  assert.deepStrictEqual(err.records[0].rejected, [{ field: "secretField", type: "User" }]);
  const apqUrl = url + "?operationName=Feed&variables=" + encodeURIComponent(J({ after: K.token })) + "&extensions=" + encodeURIComponent(J({ persistedQuery: { version: 1, sha256Hash: "c".repeat(64) } }));
  const get = body(J({ errors: [{ message: "PersistedQueryNotFound", extensions: { code: "PERSISTED_QUERY_NOT_FOUND" } }] }), { url: apqUrl, method: "GET", mime: "application/json", dir: "response" });
  const gop = get.records.find((x) => x.kind === "graphql.operation");
  assert.ok(gop.persisted && gop.name === "Feed" && /^hmac-sha256:[0-9a-f]{24}$/.test(gop.apq.fp), J(gop));
  assert.ok(get.records.find((x) => x.kind === "graphql.response").persistedNotFound);
  for (const x of [req, batch, res, err, get]) assert.deepStrictEqual(leaks(x), []);
  // A GET with only operationName on a GraphQL path: a document-less operation
  // resolved by name (allow-listed); off a GraphQL path it is nothing.
  const byName = body(J({ data: { me: null } }), { url: url + "?operationName=Me&variables=" + encodeURIComponent(J({ email: K.email })), method: "GET", mime: "application/json", status: 200, dir: "response" });
  const bn = byName.records.find((x) => x.kind === "graphql.operation");
  assert.ok(bn && bn.name === "Me" && bn.persisted && bn.apq.kind === "operation-name", J(byName.records));
  assert.deepStrictEqual(leaks(byName), []);
  assert.strictEqual(body("[]", { url: "https://x.test/api/search?operationName=Me", method: "GET", mime: "application/json", dir: "response" }).records.length, 0);
  // A ?query= on a non-GraphQL URL is not an operation.
  assert.strictEqual(body("[]", { url: "https://x.test/search?query=" + encodeURIComponent(K.text), method: "GET", mime: "application/json", dir: "response" }).records.filter((x) => x.kind === "graphql.operation").length, 0);
});

test("realtime: Socket.IO, Supabase/Phoenix, graphql-ws, ActionCable, STOMP, SignalR are recognised; payloads reduced to keys and types", () => {
  const sio = frames([
    { dir: "received", text: '0{"sid":"' + K.token + '","upgrades":[],"pingInterval":25000,"pingTimeout":20000}' },
    { dir: "sent", text: "40/chat," }, { dir: "sent", text: '42/chat,["chat message",{"text":"' + K.text + '","to":"' + K.email + '"}]' },
    { dir: "received", text: '42/chat,["chat message",{"text":"' + K.text + '"}]' }, { dir: "received", text: "2" }, { dir: "sent", text: "3" },
  ], { url: "wss://x.test/socket.io/?EIO=4&transport=websocket" });
  const ev = sio.records.find((r) => r.proto === "socket.io" && r.name === "chat message" && r.dir === "sent");
  assert.ok(ev && C.tplString(ev.ns) === "/chat" && ev.keys.includes("text"), J(sio.records));
  assert.ok(sio.records.some((r) => r.proto === "engine.io" && r.type === "open" && r.handshake));
  const sb = frames([
    { dir: "sent", text: J(["1", "1", "realtime:public:messages", "phx_join", { config: { broadcast: { self: false }, postgres_changes: [{ event: "*", schema: "public", table: "messages", filter: "room_id=eq." + K.id }] }, access_token: K.token }]) },
    { dir: "received", text: J([null, null, "realtime:public:messages", "postgres_changes", { data: { schema: "public", table: "messages", type: "INSERT", columns: [{ name: "id", type: "int8" }, { name: "body", type: "text" }], record: { id: 7, body: K.text } }, ids: [1] }]) },
  ], { url: "wss://p.supabase.co/realtime/v1/websocket?vsn=2.0.0" });
  const join = sb.records.find((r) => r.type === "phx_join");
  assert.strictEqual(join.proto, "supabase-realtime");
  assert.deepStrictEqual(join.tables, [{ event: "ALL", schema: "public", table: "messages", filterColumn: "room_id", filterOp: "eq" }]);
  assert.deepStrictEqual(sb.records.find((r) => r.type === "postgres_changes").columns, [{ name: "id", type: "int8" }, { name: "body", type: "text" }]);
  const gw = frames([
    { dir: "sent", text: J({ type: "connection_init", payload: { authToken: K.token } }) },
    { dir: "sent", text: J({ id: "1", type: "subscribe", payload: { query: "subscription OnMsg { msg { id } }" } }) },
    { dir: "received", text: J({ id: "1", type: "next", payload: { data: { msg: { id: K.id } } } }) },
  ], { url: "wss://x.test/graphql", wsProtocol: "graphql-transport-ws" });
  assert.ok(gw.records.some((r) => r.proto === "graphql-transport-ws" && r.type === "next" && r.name === "OnMsg"), J(gw.records));
  const gwAnon = frames([{ dir: "sent", text: J({ id: "2", type: "subscribe", payload: { query: "{ a }" } }) }], { url: "wss://x.test/graphql" });
  assert.ok(gwAnon.records.some((r) => r.name === "{anonymous}"), J(gwAnon.records));
  const stream = Buffer.from(J("gid://shop/Order::Item/" + K.id)).toString("base64") + "--" + "ab12".repeat(10);
  const ac = frames([{ dir: "sent", text: J({ command: "subscribe", identifier: J({ channel: "Turbo::StreamsChannel", signed_stream_name: stream }) }) }, { dir: "sent", text: J({ command: "message", identifier: J({ channel: "ChatChannel", room: K.id }), data: J({ action: "speak", body: K.text }) }) }], { url: "wss://x.test/cable" });
  assert.deepStrictEqual(ac.records[0].model, { app: "shop", class: "Order.Item" });
  assert.strictEqual(ac.records[1].action, "speak");
  const stomp = frames([{ dir: "sent", text: "SUBSCRIBE\nid:sub-0\ndestination:/topic/rooms/12345/messages\n\n\u0000" }], { url: "wss://x.test/ws", wsProtocol: "v12.stomp" });
  assert.strictEqual(C.tplString(stomp.records[0].topic), "/topic/rooms/{id}/messages");
  const sr = frames([{ dir: "sent", text: J({ protocol: "json", version: 1 }) + "\u001e" }, { dir: "received", text: J({ type: 1, target: "ReceiveMessage", arguments: [K.name, K.text] }) + "\u001e" }], { url: "wss://x.test/hubs/chat" });
  assert.ok(sr.records.some((r) => r.proto === "signalr" && r.handshake) && sr.records.some((r) => r.proto === "signalr" && r.type === "invocation"), J(sr.records));
  for (const x of [sio, sb, gw, ac, stomp, sr]) assert.deepStrictEqual(leaks(x), []);
});

test("realtime: signatures are deduped with power-of-two checkpoints", () => {
  const st = {};
  const many = Array.from({ length: 20 }, () => ({ dir: "received", text: J({ type: "tick", value: 1 }) }));
  const out = frames(many, { url: "wss://x.test/ws" }, st);
  assert.deepStrictEqual(out.records.filter((r) => r.name === "tick").map((r) => r.n), [1, 2, 4, 8, 16]);
});

test("postgrest: select embeds, filters, rpc, Content-Range and rejected columns -> identifiers only", () => {
  const sel = postgrest.parseSelect("id,title,author:profiles!posts_author_id_fkey(name,avatar_url),comments!inner(count),meta->>tag::text", reg.makeBudget());
  assert.ok(sel.embeds.some((e) => e.name === "profiles" && e.hint === "posts_author_id_fkey" && e.alias === "author"), J(sel));
  assert.ok(sel.columns.some((c) => c.name === "id") && sel.columns.some((c) => c.rel === "author" && c.name === "avatar_url"));
  const url = "https://p.supabase.co/rest/v1/posts?select=id,title&email=eq." + encodeURIComponent(K.email) + "&or=(slug.eq." + K.slug + ",views.gt.5)&order=created_at.desc";
  const q = body(J([{ id: 1, title: K.text }]), { url, method: "GET", mime: "application/json", status: 206, headers: { "content-range": "0-0/1234" }, dir: "response" });
  const r = q.records[0];
  assert.strictEqual(r.table, "posts"); assert.strictEqual(r.total, 1234);
  assert.deepStrictEqual(r.filters.map((f) => f.col + "." + f.op), ["email.eq", "slug.eq", "views.gt"]);
  const rpc = body(J({ query_text: K.email }), { url: "https://p.supabase.co/rest/v1/rpc/search_posts", method: "POST", mime: "application/json", dir: "request" });
  assert.strictEqual(rpc.records[0].fn, "search_posts"); assert.deepStrictEqual(rpc.records[0].args, ["query_text"]);
  const bad = body(J({ code: "42703", message: "column posts.secret_col does not exist" }), { url: "https://p.supabase.co/rest/v1/posts?select=secret_col", method: "GET", mime: "application/json", status: 400, dir: "response" });
  assert.deepStrictEqual(bad.records[0].rejectedColumn, { table: "posts", column: "secret_col" });
  for (const x of [q, rpc, bad]) assert.deepStrictEqual(leaks(x), []);
});

test("tRPC, JSON-RPC and Firestore: procedure / method / collection identifiers, never values", () => {
  assert.deepStrictEqual(trpc.procsOf(new URL("https://x.test/api/trpc/post.byId,user.me")), ["post.byId", "user.me"]);
  const t = body(J([{ result: { data: { json: { id: 1, email: K.email } } } }, { error: { json: { message: K.text, code: -32001, data: { code: "UNAUTHORIZED", httpStatus: 401, path: "user.me" } } } }]), { url: "https://x.test/api/trpc/post.byId,user.me?batch=1&input=" + encodeURIComponent(J({ 0: { json: { id: K.id } } })), method: "GET", mime: "application/json", status: 207, dir: "response" });
  assert.deepStrictEqual(t.records.map((r) => [r.proc, r.ok, r.errorCode || null]), [["post.byId", true, null], ["user.me", false, "UNAUTHORIZED"]]);
  const j = body(J({ jsonrpc: "2.0", method: "cart.add", params: { sku: K.id }, id: 991 }), { url: "https://x.test/rpc", method: "POST", mime: "application/json", dir: "request" });
  assert.strictEqual(j.records[0].method, "cart.add"); assert.deepStrictEqual(j.records[0].paramKeys, ["sku"]);
  const fsu = "https://firestore.googleapis.com/v1/projects/my-app/databases/(default)/documents:runQuery";
  const fq = body(J({ structuredQuery: { from: [{ collectionId: "posts" }], where: { fieldFilter: { field: { fieldPath: "authorId" }, op: "EQUAL", value: { stringValue: K.id } } } } }), { url: fsu, method: "POST", mime: "application/json", dir: "request" });
  assert.deepStrictEqual(fq.records[0].filters, [{ field: "authorId", op: "EQUAL" }]);
  const fd = body(J([{ document: { name: "projects/my-app/databases/(default)/documents/posts/" + K.id, fields: { title: { stringValue: K.text }, author: { referenceValue: "projects/my-app/databases/(default)/documents/users/" + K.id } } } }]), { url: fsu, method: "POST", mime: "application/json", status: 200, dir: "response" });
  assert.deepStrictEqual(fd.records[0].fields, [{ name: "title", type: "string" }, { name: "author", type: "reference", ref: "users" }]);
  for (const x of [t, j, fq, fd]) assert.deepStrictEqual(leaks(x), []);
});

test("flight: rows, client components with routes and props, error rows, server references, router tree", () => {
  const txt = '0:{"P":null,"b":"bId","f":[[["",{"children":["blog",{"children":[["slug","' + K.slug + '","d"],{"children":["__PAGE__",{}]}]}]},"$undefined","$undefined",true],"$L1"]]}\n'
    + '1:I["123",["static/chunks/app/blog/%5Bslug%5D/page-abc123.js"],"LikeButton"]\n'
    + '2:["$","$L1",null,{"postId":"$h3","likes":3,"children":"' + K.text + '"}]\n'
    + '3:{"id":"7f3a9c0b1d2e3f405162738495a6b7c8d9e0f1a2","bound":null}\n4:E{"digest":"99"}\n5:T' + Buffer.byteLength(K.text).toString(16) + "," + K.text + "\n";
  const out = body(txt, { url: "https://x.test/blog/" + K.slug + "?_rsc=1", method: "GET", mime: "text/x-component", dir: "response" });
  const r = out.records.find((x) => x.kind === "rsc.flight");
  assert.strictEqual(r.errors, 1); assert.strictEqual(r.serverRefs, 1); assert.strictEqual(r.textBytes, Buffer.byteLength(K.text));
  assert.deepStrictEqual(r.components.map((c) => [c.name, C.tplString(c.routes[0].route), c.props]), [["LikeButton", "/blog/{slug}", ["postId", "likes"]]]);
  assert.deepStrictEqual(r.routes.map(C.tplString), ["/blog/{slug}"]);
  assert.deepStrictEqual(leaks(out), []);
  assert.strictEqual(C.tplString(flight.routeOfChunk("static/chunks/app/(shop)/docs/%5B...path%5D/@modal/page-1234567.js").route), "/docs/{path__all}/slot_modal");
});

test("ai-stream: Anthropic, OpenAI and Vercel AI SDK v5 streams -> provider, models, tools; text counted only", () => {
  const anth = ["message_start", { type: "message_start", message: { id: "msg_1", model: "claude-3-5-sonnet-20241022", usage: { input_tokens: 3 } } }, "content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: K.gen } }, "content_block_start", { type: "content_block_start", index: 1, content_block: { type: "tool_use", id: "t", name: "get_weather", input: {} } }, "content_block_delta", { type: "content_block_delta", index: 1, delta: { type: "input_json_delta", partial_json: '{"city":"' + K.name + '"}' } }, "message_stop", { type: "message_stop" }];
  let sse = ""; for (let i = 0; i < anth.length; i += 2) sse += "event: " + anth[i] + "\ndata: " + J(anth[i + 1]) + "\n\n";
  const a = body(sse, { url: "https://x.test/api/chat", method: "POST", mime: "text/event-stream", dir: "response" }).records.find((x) => x.kind === "ai.stream");
  assert.strictEqual(a.provider, "anthropic");
  assert.deepStrictEqual(a.models, [{ id: "claude-3-5-sonnet", stamp: 20241022 }]);
  assert.deepStrictEqual(a.tools, [{ name: "get_weather", calls: 1, argKeys: ["city"] }]);
  assert.strictEqual(a.text.chars, K.gen.length);
  const v5 = ['{"type":"start"}', '{"type":"text-delta","id":"t","delta":"' + K.gen + '"}', '{"type":"tool-input-available","toolCallId":"c","toolName":"searchDocs","input":{"q":"' + K.text + '"}}', '{"type":"finish"}', "[DONE]"].map((d) => "data: " + d + "\n\n").join("");
  const v = body(v5, { url: "https://x.test/api/chat", method: "POST", mime: "text/event-stream", headers: { "x-vercel-ai-ui-message-stream": "v1" }, dir: "response" });
  const vr = v.records.find((x) => x.kind === "ai.stream");
  assert.strictEqual(vr.provider, "vercel-ai-v5"); assert.deepStrictEqual(vr.tools.map((t) => t.name), ["searchDocs"]);
  assert.deepStrictEqual(leaks(a).concat(leaks(v)), []);
  // A plain JSON API is not an AI stream.
  assert.strictEqual(body(J({ model: "x", choices: [] }), { url: "https://x.test/api", method: "GET", mime: "application/json", dir: "response" }).records.filter((x) => x.kind === "ai.stream").length, 0);
});

test("ingest: next-action keeps only the hex id; next-router-state-tree keeps structure only", () => {
  const { redactHeaderValue } = require("../../src/redact/ingest");
  assert.strictEqual(redactHeaderValue("next-action", "7F3A9C0B1D2E3F405162738495A6B7C8D9E0F1A2"), "7f3a9c0b1d2e3f405162738495a6b7c8d9e0f1a2");
  assert.ok(!String(redactHeaderValue("next-action", K.token)).includes(K.token));
  const tree = encodeURIComponent(J(["", { children: ["blog", { children: [["slug", K.slug, "d"], { children: ["__PAGE__?" + J({ q: K.text }), {}] }] }] }, null, "refetch", true]));
  const v = redactHeaderValue("next-router-state-tree", tree);
  assert.strictEqual(v, "rs-tree:/blog/{slug}");
  assert.ok(/^\[REDACTED:len=\d+\]$/.test(nh.reduceRouterStateTree("%7Bnot json " + K.text)));
  assert.strictEqual(nh.actionId("x".repeat(40)), null);
});

// ---- analyzer -------------------------------------------------------------
function syntheticBundle() {
  const reqRec = (url, method, reqBody, respBody, extra) => {
    const e = extra || {};
    const meta = Object.assign({ url, method, mime: e.mime || "application/json", status: 200 }, e.headers ? { headers: e.headers } : {});
    return Object.assign({ requestId: "r" + Math.random().toString(36).slice(2, 8), url, method, resourceType: "fetch", status: 200, mimeType: e.mime || "application/json", reqHeaders: e.reqHeaders || {}, respHeaders: {},
      reqDecoded: reqBody != null ? body(typeof reqBody === "string" ? reqBody : J(reqBody), Object.assign({}, meta, { dir: "request" })) : null,
      decoded: respBody != null ? body(typeof respBody === "string" ? respBody : J(respBody), Object.assign({}, meta, { dir: "response" })) : null });
  };
  const g = "https://app.test/graphql";
  const requests = [
    reqRec(g, "POST", { operationName: "GetUser", query: "query GetUser($id: ID!) { user(id: $id) { __typename id name posts(first: 2) { edges { node { id } } } } }", variables: { id: K.id } }, { data: { user: { __typename: "User", id: K.id, name: K.name, posts: { edges: [{ node: { id: "p1" } }] } } } }),
    reqRec(g, "POST", { operationName: "Rename", query: "mutation Rename($n: String!) { rename(name: $n) { ok secretField } }", variables: { n: K.name } }, { errors: [{ message: 'Cannot query field "secretField" on type "RenamePayload".' }] }),
    reqRec(g + "?operationName=Feed&extensions=" + encodeURIComponent(J({ persistedQuery: { version: 1, sha256Hash: "d".repeat(64) } })), "GET", null, { data: { feed: [{ __typename: "Post", id: "1" }] } }),
    reqRec("https://p.supabase.co/rest/v1/posts?select=id,author:profiles!posts_author_id_fkey(name)&email=eq." + encodeURIComponent(K.email), "GET", null, [{ id: 1, author: { name: K.name } }], { headers: { "content-range": "0-0/42" } }),
    reqRec("https://app.test/api/trpc/post.byId?input=" + encodeURIComponent(J({ json: { id: K.id } })), "GET", null, { result: { data: { json: { id: 1 } } } }),
    reqRec("https://app.test/blog/x", "POST", null, '0:{"a":"$@1","f":"","b":"b"}\n1:I["9",["static/chunks/app/blog/%5Bslug%5D/page-abcdef.js"],"LikeButton"]\n', { mime: "text/x-component", reqHeaders: { "next-action": "7f3a9c0b1d2e3f405162738495a6b7c8d9e0f1a2", "next-router-state-tree": "rs-tree:/blog/{slug}" } }),
    reqRec("https://app.test/api/chat", "POST", null, 'data: {"type":"start"}\n\ndata: {"type":"text-delta","id":"t","delta":"' + K.gen + '"}\n\ndata: {"type":"tool-input-available","toolCallId":"c","toolName":"lookup","input":{"q":1}}\n\ndata: [DONE]\n\n', { mime: "text/event-stream", headers: { "x-vercel-ai-ui-message-stream": "v1" } }),
  ];
  const ws = frames([
    { dir: "received", text: '0{"sid":"' + K.token + '","upgrades":[],"pingInterval":1,"pingTimeout":1}' }, { dir: "sent", text: "40" },
    { dir: "sent", text: '42["chat message",{"text":"' + K.text + '"}]' }, { dir: "received", text: '42["chat message",{"text":"' + K.text + '","user":{"id":5}}]' },
  ], { url: "wss://app.test/socket.io/?EIO=4&transport=websocket" });
  const gw = frames([
    { dir: "sent", text: J({ type: "connection_init" }) }, { dir: "received", text: J({ type: "connection_ack" }) },
    { dir: "sent", text: J({ id: "1", type: "subscribe", payload: { operationName: "OnMessage", query: "subscription OnMessage { messageAdded { __typename id } }" } }) },
    { dir: "received", text: J({ id: "1", type: "next", payload: { data: { messageAdded: { __typename: "Message", id: K.id } } } }) },
  ], { url: "wss://app.test/graphql", wsProtocol: "graphql-transport-ws" });
  return { tool: { name: "rs", version: "t" }, scan: { target: "https://app.test/", startedAt: "2026-01-01T00:00:00Z" }, sourceMaps: {}, passes: [{ label: "primary", evidence: { role: { kind: "primary", state: "guest" }, requests, channels: [
    { url: "wss://app.test/socket.io/?EIO=4&transport=websocket", kind: "websocket", sent: 2, received: 2, decoded: ws, respHeaders: {} },
    { url: "wss://app.test/graphql", kind: "websocket", sent: 2, received: 2, decoded: gw, respHeaders: { "sec-websocket-protocol": "graphql-transport-ws" } },
  ] } }] };
}

test("analyzer: GraphQL operations split per name (B4), partial SDL with per-field confidence, never values", () => {
  const bundle = syntheticBundle();
  const pr = P.run({ bundle, facts: {} }).facts.protocols;
  assert.deepStrictEqual(leaks(pr), []);
  const ops = pr.graphql.operations.map((o) => [o.name, o.endpoint || "WS " + o.channel]);
  assert.deepStrictEqual(ops, [["GetUser", "POST app.test/graphql#GetUser"], ["Rename", "POST app.test/graphql#Rename"], ["Feed", "GET app.test/graphql#Feed"], ["OnMessage", "WS app.test/graphql"]]);
  const sdl = pr.graphql.sdl;
  assert.match(sdl, /type Query \{[^}]*user\(id: ID!\): User {2}# CONFIRMED/);
  assert.match(sdl, /feed: \[Post\] {2}# INFERRED \(response only\)/);
  assert.match(sdl, /type RenamePayload \{ {2}# name from a server validation error\n {2}ok: Unknown_RenamePayload_ok {2}# INFERRED/);
  assert.match(sdl, /rejected by the server: secretField/);
  assert.ok(!/secretField:/.test(sdl), "a rejected field is not typed");
  assert.match(sdl, /type Unknown_User_posts_edges_node \{/);
  assert.match(sdl, /type Subscription \{[^}]*messageAdded: Message {2}# CONFIRMED/);
  assert.ok(!/__schema|IntrospectionQuery/.test(sdl));
  // B4 in the endpoint map (derive.apiEndpoints).
  const rows = apiEndpoints(bundle.passes[0].evidence.requests, () => true).map((e) => e.method + " " + e.hp);
  assert.ok(rows.includes("POST app.test/graphql#GetUser") && rows.includes("POST app.test/graphql#Rename") && rows.includes("GET app.test/graphql#Feed"), rows.join(" | "));
  assert.strictEqual(P.operationOf({ reqDecoded: { records: [{ kind: "graphql.operation", name: "A" }, { kind: "graphql.operation", name: "B" }] } }), "A+B");
});

test("analyzer: realtime catalog with confidence and an AsyncAPI 3.0 document; BaaS, Next.js and AI facts", () => {
  const pr = P.run({ bundle: syntheticBundle(), facts: {} }).facts.protocols;
  const sio = pr.realtime.sockets.find((s) => s.protocol === "socket.io");
  assert.strictEqual(sio.confidence, "CONFIRMED");
  assert.ok(sio.messages.some((m) => m.name === "chat message" && m.dir === "sent"));
  const gw = pr.realtime.sockets.find((s) => s.url === "wss://app.test/graphql");
  assert.strictEqual(gw.protocol, "graphql-transport-ws"); assert.ok(gw.evidence.includes("subprotocol"));
  const doc = pr.realtime.asyncapi;
  assert.strictEqual(doc.asyncapi, "3.0.0");
  for (const op of Object.values(doc.operations)) {
    assert.ok(/^(send|receive)$/.test(op.action));
    const ch = op.channel.$ref.replace("#/channels/", "");
    assert.ok(doc.channels[ch], "channel " + ch);
    for (const m of op.messages) { const parts = m.$ref.split("/"); assert.ok(doc.channels[parts[2]].messages[parts[4]], m.$ref); }
  }
  const chat = Object.values(doc.components.messages).find((m) => m.name === "chat message");
  assert.strictEqual(chat.payload.type, "object"); assert.ok(chat.payload.properties.text);
  const t = pr.baas.postgrest.tables.find((x) => x.table === "posts");
  assert.strictEqual(t.total, 42); assert.deepStrictEqual(t.embeds[0].hints, ["posts_author_id_fkey"]); assert.ok(!t.columns.includes("author"));
  assert.deepStrictEqual(pr.baas.trpc.map((x) => [x.proc, x.endpoint]), [["post.byId", "GET app.test/api/trpc#post.byId"]]);
  assert.deepStrictEqual(pr.next.actions.map((a) => a.id), ["7f3a9c0b1d2e3f405162738495a6b7c8d9e0f1a2"]);
  assert.deepStrictEqual(pr.next.routerRoutes, ["/blog/{slug}"]);
  assert.deepStrictEqual(pr.ai.map((a) => [a.endpoint, a.providers[0], a.tools.map((x) => x.name)]), [["POST app.test/api/chat", "vercel-ai-v5", ["lookup"]]]);
  assert.deepStrictEqual(leaks(pr), []);
});

test("analyzer: graph claims fuse in the knowledge graph (Operation partOf per-operation Endpoint)", () => {
  const bundle = syntheticBundle();
  const pr = P.run({ bundle, facts: {} }).facts.protocols;
  const facts = { protocols: pr };
  const g = require("../../src/analyzers/bkg").run({ bundle, facts }, ["protocols"]).facts.bkg;
  const nodes = g.nodes || (g.graph && g.graph.nodes) || [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const op = byId.get("Operation:graphql:GetUser");
  assert.ok(op, "operation node: " + nodes.filter((n) => n.type === "Operation").map((n) => n.id).join(","));
  assert.strictEqual(op.label, "CONFIRMED");
  const edges = g.edges || [];
  assert.ok(edges.some((e) => e.type === "partOf" && e.from === "Operation:graphql:GetUser" && e.to === "Endpoint:POST app.test/graphql#GetUser"));
  assert.strictEqual(byId.get("Field:graphql:User.name").label, "CONFIRMED");
  assert.strictEqual(byId.get("Field:graphql:Post.id").label, "INFERRED");
  assert.ok(byId.get("Entity:table:posts") && byId.get("Entity:table:profiles"));
});

test("report: protocol block renders value-free and only when facts exist", () => {
  const { renderProtocols } = require("../../src/report/protocol-section");
  const lines = []; const push = (s) => lines.push(s == null ? "" : s);
  renderProtocols(push, null);
  assert.strictEqual(lines.length, 0);
  renderProtocols(push, P.run({ bundle: syntheticBundle(), facts: {} }).facts.protocols);
  const txt = lines.join("\n");
  assert.match(txt, /DECODED PROTOCOLS \(from observed traffic/);
  assert.match(txt, /query +GetUser {2}POST app\.test\/graphql#GetUser/);
  assert.match(txt, /\[CONFIRMED\] wss:\/\/app\.test\/socket\.io\//);
  assert.deepStrictEqual(leaks(txt), []);
});

// ---- ReDoS: every regex over untrusted text, 1 MB adversarial input < 50 ms
test("ReDoS: decoder helpers and decoders stay bounded on 1 MB adversarial inputs", () => {
  const MB = 1024 * 1024;
  const adversarial = ["a".repeat(MB), "a1".repeat(MB / 2), " a".repeat(MB / 2), "-".repeat(MB), "/".repeat(MB), "{".repeat(MB), "[".repeat(MB), '"\\'.repeat(MB / 2), "0".repeat(MB), "a.".repeat(MB / 2), ":".repeat(MB), "(".repeat(MB), "!".repeat(MB), "\n".repeat(MB), "%5B".repeat(MB / 3)];
  const slow = [];
  // Regex helpers: < 50 ms. Whole decoder runs (JSON.parse of 1 MB, budget
  // accounting, sanitizing) get 250 ms: they are bounded by the work budget,
  // not by a regex.
  const time = (label, fn, limit) => { const t0 = process.hrtime.bigint(); try { fn(); } catch (e) { /* bounded failure is fine */ } const ms = Number(process.hrtime.bigint() - t0) / 1e6; if (ms >= (limit || 50)) slow.push(label + " " + ms.toFixed(1) + " ms"); };
  for (const [i, s] of adversarial.entries()) {
    time("ident#" + i, () => C.ident(s)); time("nameOf#" + i, () => C.nameOf(s)); time("eventName#" + i, () => C.eventName(s));
    time("tpl#" + i, () => C.tpl(s)); time("isIdSegment#" + i, () => C.isIdSegment(s)); time("modelId#" + i, () => C.modelId(s));
    time("readErrors#" + i, () => gql.readErrors([{ message: 'Cannot query field "' + s, extensions: { code: s } }, { message: 'Unknown argument "a" on field "' + s }]));
    time("routeOfChunk#" + i, () => flight.routeOfChunk("static/chunks/app/" + s + "page.js"));
    time("actionId#" + i, () => nh.actionId(s)); time("rsTree#" + i, () => nh.reduceRouterStateTree(s));
    time("parseSelect#" + i, () => postgrest.parseSelect(s, reg.makeBudget()));
    time("procsOf#" + i, () => trpc.procsOf(new URL("https://x.test/api/trpc/" + s.slice(0, 64 * 1024))));
    time("textFrame#" + i, () => realtime.textFrame(s, { budget: reg.makeBudget(), fpKey: null, state: {} }, {}, "sent", {}), 250); // includes JSON.parse of 1 MB
    time("frame#" + i, () => frames([{ dir: "sent", text: s }], { url: "wss://x.test/ws" }), 250);
    time("sse#" + i, () => body("event: " + s + "\ndata: " + s, { url: "https://x.test/s", method: "GET", mime: "text/event-stream", dir: "response" }), 250);
    time("flight#" + i, () => body("0:" + s, { url: "https://x.test/?_rsc=1", method: "GET", mime: "text/x-component", dir: "response" }), 250);
    time("gql#" + i, () => body(J({ query: s.slice(0, 256 * 1024) }), { url: "https://x.test/graphql", method: "POST", mime: "application/json", dir: "request" }), 250);
    time("postgrest-url#" + i, () => body("[]", { url: "https://p.supabase.co/rest/v1/t?select=" + encodeURIComponent(s.slice(0, 64 * 1024)) + "&a=eq." + s.slice(0, 1000), method: "GET", mime: "application/json", dir: "response" }), 250);
    time("firestore-url#" + i, () => body("{}", { url: "https://firestore.googleapis.com/v1/projects/p/databases/d/documents/" + s.slice(0, 64 * 1024), method: "GET", mime: "application/json", dir: "response" }), 250);
  }
  assert.deepStrictEqual(slow, []);
});
