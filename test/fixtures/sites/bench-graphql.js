"use strict";

// v3 M4 GraphQL bench site: a page that talks GraphQL the ways real apps do -
// a named POST query with __typename, a batched POST, a mutation the server
// rejects ("Cannot query field"), a persisted GET (APQ hash + variables), an
// APQ miss, and a graphql-transport-ws subscription. Personal-looking values
// (CANARIES) are only ever sent at runtime (request variables, literals in a
// mutation, response data, socket frames): none may reach a decoder record,
// facts.protocols or the report. TRUTH is what the decoders must recover.

const { html, json, wsAccept } = require("../server");
const { makeCanaries } = require("../../lib/canary");

const C = makeCanaries("m4gql");
const HASH = "5f3a0c1e2d4b6a7980f1e2d3c4b5a69788f7e6d5c4b3a2918f7e6d5c4b3a2910";
const MISS = "0aa1bb2cc3dd4ee5ff60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6";

const TRUTH = {
  host: "gql.m4bench.test",
  operations: {
    GetViewer: { op: "query", endpoint: "POST gql.m4bench.test/graphql#GetViewer" },
    ListPosts: { op: "query", endpoint: "POST gql.m4bench.test/graphql#ListPosts" },
    Stats: { op: "query", endpoint: "POST gql.m4bench.test/graphql#Stats" },
    UpdateProfile: { op: "mutation", endpoint: "POST gql.m4bench.test/graphql#UpdateProfile" },
    Feed: { persisted: true, endpoint: "GET gql.m4bench.test/graphql#Feed" },
    Trending: { persisted: true, persistedNotFound: true },
    OnNotification: { op: "subscription", channel: "gql.m4bench.test/graphql" },
  },
  // Type.field -> confidence the partial SDL must give
  fields: {
    "Query.viewer": "CONFIRMED", "Viewer.id": "CONFIRMED", "Viewer.name": "CONFIRMED", "Viewer.plan": "CONFIRMED", "Plan.tier": "CONFIRMED",
    "Query.posts": "CONFIRMED", "Post.title": "CONFIRMED", "Post.author": "CONFIRMED", "Author.id": "CONFIRMED", "Query.stats": "CONFIRMED",
    "Mutation.updateProfile": "INFERRED", "UpdateProfilePayload.ok": "INFERRED",
    "Query.feed": "INFERRED", "FeedItem.kind": "INFERRED",
    "Subscription.notificationAdded": "CONFIRMED", "Notification.message": "CONFIRMED",
  },
  args: { "Query.posts": "first: Int!, after: String", "Mutation.updateProfile": "input: Unknown_Mutation_updateProfile_input" },
  rejected: ["UpdateProfilePayload.internalNote"],
  // Section 7 endpoint rows (derive.apiEndpoints, B4): one per operation.
  endpointRows: ["POST gql.m4bench.test/graphql#GetViewer", "POST gql.m4bench.test/graphql#ListPosts+Stats", "POST gql.m4bench.test/graphql#UpdateProfile", "GET gql.m4bench.test/graphql#Feed", "GET gql.m4bench.test/graphql#Trending"],
  subprotocol: "graphql-transport-ws",
};

const page = `<!doctype html><html><head><title>GraphQL bench</title></head><body><h1>GraphQL bench</h1>
<script>
(async () => {
  const seed = await (await fetch("/seed.json")).json();
  const gql = (body) => fetch("/graphql", { method: "POST", headers: { "content-type": "application/json", "apollographql-client-name": "bench-web" }, body: JSON.stringify(body) }).then((r) => r.json());
  await gql({ operationName: "GetViewer", query: "query GetViewer { viewer { __typename id name plan { __typename tier renewsAt } } }", variables: {} });
  await gql([
    { operationName: "ListPosts", query: "query ListPosts($first: Int!, $after: String) { posts(first: $first, after: $after) { __typename id title author { __typename id } } }", variables: { first: 2, after: seed.cursor } },
    { operationName: "Stats", query: "query Stats { stats { total } }" },
  ]);
  await gql({ operationName: "UpdateProfile", query: "mutation UpdateProfile { updateProfile(input: { displayName: \\"" + seed.name + "\\", email: \\"" + seed.email + "\\" }) { ok internalNote } }" });
  const ext = (h) => encodeURIComponent(JSON.stringify({ persistedQuery: { version: 1, sha256Hash: h } }));
  await fetch("/graphql?operationName=Feed&variables=" + encodeURIComponent(JSON.stringify({ search: seed.search, first: 5 })) + "&extensions=" + ext("${HASH}"));
  await fetch("/graphql?operationName=Trending&variables=%7B%7D&extensions=" + ext("${MISS}"));
  const ws = new WebSocket("ws://" + location.host + "/graphql", "graphql-transport-ws");
  ws.onopen = () => ws.send(JSON.stringify({ type: "connection_init", payload: { authToken: seed.token } }));
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.type === "connection_ack") ws.send(JSON.stringify({ id: "a1", type: "subscribe", payload: { operationName: "OnNotification", query: "subscription OnNotification { notificationAdded { __typename id message } }", variables: {} } }));
    if (msg.type === "complete") document.title = "GraphQL bench done";
  };
})();
</script></body></html>`;

function handleGraphql(req, res, ctx) {
  const url = ctx.url;
  if (req.method === "GET") {
    const name = url.searchParams.get("operationName");
    if (name === "Feed") return json(res, { data: { feed: [{ __typename: "FeedItem", id: "f1", kind: "post", note: C.search }, { __typename: "FeedItem", id: "f2", kind: "ad", note: null }] } });
    return json(res, { errors: [{ message: "PersistedQueryNotFound", extensions: { code: "PERSISTED_QUERY_NOT_FOUND" } }] });
  }
  let body; try { body = JSON.parse(ctx.body.toString("utf-8")); } catch (e) { return json(res, { errors: [{ message: "bad json" }] }, 400); }
  const one = (b) => {
    if (b.operationName === "GetViewer") return { data: { viewer: { __typename: "Viewer", id: C.uuid7, name: C.personName, plan: { __typename: "Plan", tier: "pro", renewsAt: "2026-02-01T00:00:00Z" } } } };
    if (b.operationName === "ListPosts") return { data: { posts: [{ __typename: "Post", id: "p1", title: C.article, author: { __typename: "Author", id: C.username } }] } };
    if (b.operationName === "Stats") return { data: { stats: { total: 57 } } };
    if (b.operationName === "UpdateProfile") return { errors: [{ message: 'Cannot query field "internalNote" on type "UpdateProfilePayload".', locations: [{ line: 1, column: 120 }], extensions: { code: "GRAPHQL_VALIDATION_FAILED" } }] };
    return { errors: [{ message: "unknown operation" }] };
  };
  return json(res, Array.isArray(body) ? body.map(one) : one(body));
}

module.exports = {
  hosts: [TRUTH.host],
  CANARIES: { email: C.email, personName: C.personName, search: C.search, uuid7: C.uuid7, username: C.username },
  TRUTH,
  upgrade(req, socket, ctx) {
    if (ctx.url.pathname !== "/graphql") { socket.destroy(); return; }
    const ws = wsAccept(req, socket, (text) => {
      let m; try { m = JSON.parse(text); } catch (e) { return; }
      if (m.type === "connection_init") ws.send(JSON.stringify({ type: "connection_ack" }));
      if (m.type === "subscribe") {
        setTimeout(() => ws.send(JSON.stringify({ id: m.id, type: "next", payload: { data: { notificationAdded: { __typename: "Notification", id: "n1", message: "Hello " + C.personName } } } })), 50);
        setTimeout(() => ws.send(JSON.stringify({ id: m.id, type: "next", payload: { data: { notificationAdded: { __typename: "Notification", id: "n2", message: C.email } } } })), 100);
        setTimeout(() => ws.send(JSON.stringify({ id: m.id, type: "complete" })), 150);
      }
    }, { protocol: "graphql-transport-ws" });
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") return html(res, page);
    if (p === "/seed.json") return json(res, { cursor: C.uuid7, name: C.personName, email: C.email, search: C.search, token: "public-anon-token" });
    if (p === "/graphql") return handleGraphql(req, res, ctx);
    return json(res, { error: "not found" }, 404);
  },
};
