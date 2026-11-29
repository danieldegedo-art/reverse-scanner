# v3 research 02: protocol and wire-format decoding (passive)

Angle: every channel a modern backend uses that is not plain REST. Each one is decoded only from traffic the page itself produced and code the page itself loaded. The goal is to rebuild the backend's schemas, handlers, topics and data model from that alone.
Scratch prototypes (verified, not repo code): `/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/protocols/exp/`
(`pbwire.js`, `rtframes.js`, `gqldoc.js`).

## 1. TL;DR

1. **Decode before redact, then persist only shapes.** Protocol decoders run in the body worker on raw bytes, the same way the secret scanner does. They emit only value-free records (identifiers, types, key sets, counts, keyed HMACs). Today the raw payloads are reduced to key names or `binary` at ingest, so all protocol structure is lost before any analyzer runs.
2. **GraphQL, with the server as witness.** Parse every document the page sends or ships: string literals, graphql-tag/codegen AST object literals, Relay artifacts, persisted-query manifests. A response with no `errors` is the server's own proof that the whole document validated. That proof, plus `__typename` in the response, gives a partial SDL with CONFIRMED fields, arguments and union members, and no introspection is needed. APQ hashes are matched to bundle documents by re-hashing printed candidates.
3. **Next.js App Router decode.** This covers the RSC Flight rows (`I`, `HL`, `E`, `T`, `$h` server refs) and the router state tree (the server's file-system routes, including dynamic param names). It also maps each `Next-Action` id to its function name: the client bundle carries `createServerReference("<42-hex>", callServer, void 0, findSourceMapURL, "name")`, and `x-action-revalidated` shows which caches a mutation invalidates.
4. **Real-time capability map (AsyncAPI 3.0 export).** Framing decoders cover Socket.IO/Engine.IO, SignalR, Phoenix/Supabase/LiveView, ActionCable/Turbo, graphql-ws, STOMP, MQTT, DDP, Pusher/Reverb, Firebase RTDB and Firestore WebChannel. They turn frames into catalogs of event names, hub methods, topics (with IDs templated) and tables. The prototype handled 100k Socket.IO frames in about 100 ms.
5. **BaaS query grammars expose the database directly.** PostgREST/Supabase `select=`/embeds/`!fk` hints/`rpc/<fn>`/`Content-Range`, Hasura and PostGraphile naming, Firestore `structuredQuery` and typed values, OData `$metadata` (when the page fetched it), Strapi, Directus, PocketBase, Parse, JSON:API, tRPC+superjson, Odoo `call_kw` and GWT-RPC. Each yields tables, columns, foreign keys and server functions.
6. **Protobuf without guessing.** Recover `.proto` files from bundles: protobuf-es v2 embeds a base64 `FileDescriptorProto` in `fileDesc("...")`, which the prototype decoded to a full `.proto`. ts-proto, google-protobuf, protobuf.js and grpc-web descriptors are also covered. Descriptors are joined to the observed `/pkg.Service/Method` calls. Where no descriptor exists, a schema-less wire decoder infers field types across samples (INFERRED only).
7. **AI backend fingerprinting from streams.** Decode OpenAI chat/Responses, Anthropic, Gemini, Vercel AI SDK v4 data stream and v5 UI-message stream (`x-vercel-ai-ui-message-stream: v1`, verified), and LangGraph streams. Output: model ids, tool names and argument keys, step and finish structure, token usage. Text is counted, never kept.
8. **Fix four capture bugs first** (section 2): a dangling `else` re-fetches every POST body once per header, `jsonKeys` garbles array frames, WS/SSE keys skip `safeKey`, and protocol headers are redacted.

## 2. What exists today

The capture is honest but protocol-blind. Each of these was checked by reading the code; B1 and B2 were also reproduced in scratch.

| # | Where | What happens | Consequence |
|---|---|---|---|
| B1 **bug** | `src/engine/pass.js:350-352` | `for (hk of headers) if (/^authorization.../) {...}` is followed by `else if (params.request.hasPostData) fetchPostData(...)`. The `else` binds to the `if` inside the loop. It was introduced in M8 (3b390f2) when the header loop was inserted between `if (postData) scan` and its `else`. | For every POST, `Network.getRequestPostData` runs once **per non-auth header**: 3 calls for a 4-header request in the repro, `dangling.js`. Each call journals `rs.postData` and secret-scans the body again. The bodies that actually need fetching (over 64 KB, `postData` absent) are fetched only by accident, and never when the request carries just an auth header. |
| B2 **bug** | `pass.js:157-160` `jsonKeys` | `Object.keys(Array.isArray(o) ? o[0] : o)`. | Phoenix v2 frames `["3","3","realtime:...","phx_join",{}]` produce keys `["0","1"]`, the characters of the string `"13"` (verified). SignalR (`\x1e`-terminated), Socket.IO (`42[...]`) and SockJS (`a[...]`) frames produce `[]` (verified). |
| B3 privacy | `pass.js:363,366` and `network.js:133` | WS/SSE key names are journaled without `safeKey`. `safeKey` (`mask.js:88-93`) also passes letter-led IDs such as Firebase uids. | ID-keyed maps (`{"<uid>": {...}}`) put user IDs into the journal. This needs map-key collapse to `{id}`. |
| B4 | `capture-helpers.js:20-33`, `:24`; `mask.js:30,54`; `derive.js:139-160` | GraphQL POST is reduced to the keys `query,variables,operationName`. Batched arrays keep only `[0]`. In GET/APQ, `extensions`, `query` and operation names of 20+ mixed-case characters are masked. Endpoints are grouped by method+host+path. | All operations collapse into one `/graphql` row. The v2 gap-audit item "Record the GraphQL operationName" (`docs/research/01-gap-audit.md:124`) is still open. |
| B5 | `pass.js:45` `TEXT_MIME`; `:270`; `:286-287`; `workers/tasks.js:120-174` | `application/grpc-web(+proto)`, `grpc-web-text`, `x-protobuf`, `proto`, `msgpack`, `cbor`, `octet-stream` and `multipart/mixed` end as `skippedType`. A base64 body is decoded as UTF-8 (lossy). The worker's `body` op handles text only. | gRPC-web, Connect-proto, GraphQL `@defer`/multipart subscriptions, MsgPack and CBOR responses are never seen. |
| B6 | `ingest.js:128` deletes `postDataEntries`; `pass.js:317` `maxPostDataSize: 65536` | Binary request bodies (grpc-web, protobuf, msgpack) are lost. The M120 `postData` string is lossy for binary (v2 `02-capture-engine.md:25`). | No request-message decoding. |
| B7 | `pass.js:361` (`opcode === 1` only); `ingest.js:185-189` | Binary WS frames are reduced to `payloadShape:"binary"`. Text frames get secret scan plus `jsonKeys`, with no subprotocol framing. | No Socket.IO event names, SignalR hub methods, MQTT topics, STOMP destinations or Phoenix topics. |
| B8 | `ingest.js:24-45` `KEEP_HEADER_VALUES` | `next-action`, `next-router-state-tree`, `rsc`, `x-action-revalidated`, `grpc-status`, `grpc-message`, `connect-protocol-version`, `content-range`, `prefer`, `accept-profile`, `x-inertia*`, `hx-*`, `x-livewire`, `apollographql-client-name/version`, `x-amz-target`, `x-client-info`, `x-goog-api-client`, `x-hasura-role` and `x-vercel-ai-*` all become `[REDACTED:len=N]`. | The cheapest protocol signals are discarded. |
| B9 | `src/analyzers/js/extractors.js:91-106` | GraphQL static extraction is regex over string literals: operation type, name and first root token. It misses AST object literals (`{kind:"Document",definitions:[...]}`), graphql-tag/loader `loc.source.body`, Relay `params{id,text,operationKind}`, codegen `__meta__:{hash:'sha256:...'}` (verified in codegen's example), variables, arguments and fragments. Persisted hashes are cut to 12 hex characters (`:105`) and never bound to a document. `introspection` is set by any literal containing `__schema` (`:101`), so GraphiQL or devtools bundles cause false positives. | A shallow operation list. |
| B10 | `collectors/inpage/globals-probe.js:30-32`; `extractors.js:122-123` | `__APOLLO_STATE__`, `__NEXT_DATA__`, `__NUXT_DATA__`, `__remixContext` and `self.__next_f` are detected **by presence only**. Their raw text already reaches the worker (`pass.js:587`) and is only secret-scanned. | Hydration state, the richest schema evidence on SSR sites, is ignored. |
| B11 | `pass.js:50,358-361` | `MAX_WS_FRAMES_SCANNED=400` per socket, both directions combined. Frames beyond the cap are not scanned, and nothing journals the drop (counts survive in `channel.sent/received`). | Coverage is not stated honestly for chatty sockets. |
| B12 | v2 `02-capture-engine.md:25` | Chromium 120 has no `Network.streamResourceContent`, so an unfinished stream gives no body. | Long-lived SSE, grpc-web server streams and multipart subscriptions are invisible unless they finish within the pass. EventSource-API messages are seen. |
| B13 | `src/report/txt.js:396-424` | Re-implements `derive.apiEndpoints` (`derive.js:139-160`). | Drift risk once GraphQL and RPC splitting lands. |

What works and should be reused:
- The channel model: URL, handshake status, response headers including `sec-websocket-protocol` (kept by `ingest.js:43`), and sent/received counts and bytes (`network.js:27,122-133`).
- EventSource event names (`pass.js:366`).
- `text/x-component` is in `TEXT_MIME`.
- Inline scripts, URLs and post bodies already flow raw into the worker (`pass.js:197-205`).
- JS bundles are stored **scrubbed** in the blobstore (`store/blobstore.js:16`), so bundle-side extractors can be re-run offline. API bodies are not stored, so traffic-side decoding happens live only. Disclose this in the report.
- The worker pool has per-task timeouts (`workers/pool.js:57`) and an inline fallback. It runs one worker (`engine/context.js:47`).

## 3. Capabilities to add (ranked by leverage)

### Common design: decoder plugins and the value-free record contract (prerequisite)

All of this goes in a new pure module tree, `src/protocols/` (no Electron, no fs). It is loaded by `workers/tasks.js` and by the analyzers.

```
src/protocols/registry.js     static list (no dynamic loading)
src/protocols/sniff.js        classify(meta, head) -> [{proto, score, signals[]}]
src/protocols/shapes.js       value-free JSON/CBOR/MsgPack shape trees + identifier policy
src/protocols/{graphql,flight,realtime,rpc,baas,ai,legacy,codecs,bundle}/*.js
src/collectors/protocols.js   reducer over rs.proto / rs.protoSig events
src/analyzers/protocols.js    merge -> facts.protocols (SDL, .proto, AsyncAPI, route/action maps)
src/report/protocol-section.js
```

Plugin interface (pure, deterministic, bounded):

```js
{ id: "socketio", version: 1, transports: ["ws-text","http-body","http-req"],
  sniff(meta, head) -> 0..1,          // meta = {path, method, ct, wsProtocol, hdr:{kept values}}, head = first 512 B
  decode(input, ctx, budget) -> { records:[...valueFree], state, stats:{units,bytes,errors,truncated} } }
```

- **Budget.** A deterministic op counter: 1 per byte or token, default 2e6 per task. Exhausting it throws `Budget` and the task returns `truncated:true`. Wall-clock is backstopped by the existing 30 s pool timeout. Depth cap 32 (protobuf 8). Every cap appears in `stats` and is journaled as `rs.dropped`.
- **Value-free state.** Socket decoders return small state (`{signalr:"messagepack"}`, `{sio:{pendingAttachments:1,event:"upload"}}`). The main thread keeps it per socket and passes it back. The worker stays stateless, which works with pool size above 1, with inline fallback, and on replay.
- **Identifier policy** (`shapes.js`), applied to every record before it leaves the worker, then `guardValue`:
  - Schema identifiers (field, type, table, column, event, method and route names) are kept if they match `^[A-Za-z_$][\w$.:\\\-/ ]{0,79}$` and `looksSensitiveValue()` is false. Otherwise they become `[ident:len=N]`.
  - Topics and paths are templated per segment. Numeric, uuid, hex (16+), and `[A-Za-z0-9_-]{20,}` segments become `{id}`. A keyed `fingerprint()` is kept for distinct counts and cross-protocol joins. Verified on `private-App.Models.User.17` → `private-App.Models.User.{id}` and `/users/<uid>/orders` → `/users/{id}/orders`.
  - **Map-key collapse.** An object with 8 or more keys where at least 70% look like IDs becomes `{t:"map", keyKind, of:mergedShape}`. This fixes B3.
  - **Values.** Strings are reduced to a format class (email, url, iso-date, uuid, jwt, hex, base64, html, text, enum-candidate) plus a length bucket. Numbers become kind plus log10 bucket. Booleans are kept.
  - **Enum values** are kept only if they match `^[A-Z][A-Z0-9_]{1,39}$|^[a-z][a-z0-9_]{1,30}$` **and** either (a) the schema or descriptor declares the position an enum, or (b) they are seen on 3 or more distinct entity HMACs with 12 or fewer distinct values. Otherwise only the cardinality is recorded.
  - IDs, tokens, free text, article text, chat text and LLM text are never kept.
- **Detection confidence.** Signals are combined as `score = 1 - Π(1 - w_i)`. Weights: structural parse of 90% or more of the bytes 0.7; content-type or subprotocol 0.5; URL or header convention 0.4; bundle library present 0.3.
  - CONFIRMED requires a structural parse plus at least one independent signal.
  - INFERRED: score 0.6 or higher.
  - Below 0.6 the protocol is listed as "unclassified" with counts. This is never "none".
- **Journal events.** `rs.proto {ref, proto, conf, signals, records, stats}` for bodies. `rs.protoSig {socket, sigs:[{id,dir,n,keys}], seq:[small ints, cap 2000]}` for streams. The per-socket sequence of signature ids is a value-free timeline for state-machine inference by the flow angle.

### C0. Capture plumbing and bug fixes: S/M, about 350 lines

Prerequisite for everything below.

1. **B1.** Wrap the header loop in braces at `pass.js:350-352` and restore `if (postData) ...; else if (hasPostData) fetchPostData(...)`. Add a unit test with a 5-header request that asserts one `rs.postData`.
2. **Binary bodies.** `pass.js:45` gains `BIN_PROTO_MIME = /(grpc|protobuf|x-protobuf|\/proto\b|msgpack|cbor|bson|avro|thrift|x-java-serialized|hessian|octet-stream|multipart\/mixed|x-gwt-rpc)/i`.
   - At `:286-287`, binary bodies are not converted to UTF-8. The base64 string is passed to a new worker op `proto` together with value-free `meta`.
   - Caps: `maxProtoBodyBytes` 512 KB per body and 8 MB per pass. `octet-stream` is decoded only for first-party hosts or when a sniff signal fires.
   - Binary bodies are **never stored** (STORABLE_MIME is unchanged).
3. **Text bodies.** In `tasks.js` op `body`, call `protocols.decodeBody(text, meta)` for JSON, HTML, text, x-component, event-stream, x-script and multipart. Inline scripts at `pass.js:587` also get `protocols.decodeState()`.
4. **WS/SSE frames.** At `pass.js:357-366`, buffer raw frames per socket in the main thread (bounded at 64 frames or 256 KB) and flush to worker op `frames` every 250 ms. Include binary frames (base64 to Buffer in the worker). Caps per socket: 2,000 decoded frames and 4 MB, then 1-in-20 sampling plus counts, with `rs.dropped{socket,frames,bytes}`. Directions are counted separately. Fix B2 by deleting `jsonKeys`, since the decoders replace it.
5. **Request bodies.** Also send raw `postData`, or `postDataEntries[].bytes` once the deletion at `ingest.js:128` is removed for the raw path, to op `reqbody` (GraphQL, tRPC, server-action args, gRPC, Livewire, WebChannel). Raw URLs of API-like requests go to op `url` (PostgREST, OData, Strapi, X-style `/graphql/<id>/<Op>`).
6. **Headers.** Add enum-like protocol headers to `KEEP_HEADER_VALUES` (`ingest.js:24-45`), still guarded: `next-action`, `rsc`, `next-router-prefetch`, `next-router-segment-prefetch`, `x-action-revalidated`, `grpc-status`, `grpc-encoding`, `grpc-accept-encoding`, `grpc-timeout`, `x-grpc-web`, `x-user-agent`, `connect-protocol-version`, `connect-timeout-ms`, `content-range`, `prefer`, `preference-applied`, `accept-profile`, `content-profile`, `x-inertia`, `x-inertia-version`, `x-inertia-partial-component`, `x-inertia-partial-data`, `x-livewire`, `hx-request`, `hx-trigger`, `hx-trigger-name`, `hx-target`, `hx-boosted`, `hx-reswap`, `hx-retarget`, `turbo-frame`, `x-sveltekit-action`, `x-remix-response`, `apollographql-client-name`, `apollographql-client-version`, `apollo-require-preflight`, `x-apollo-operation-name`, `x-amz-target`, `x-amzn-errortype`, `x-amz-user-agent`, `x-client-info`, `x-goog-api-client`, `x-hasura-role`, `x-vercel-ai-data-stream`, `x-vercel-ai-ui-message-stream`, `openai-model`, `openai-version`, `x-signalr-user-agent`, `wicket-ajax`.
   - `grpc-message` is kept scrubbed and capped at 200 characters.
   - URL-valued headers (`next-url`, `hx-current-url`, `hx-redirect`, `hx-push-url`, `x-remix-redirect`, `x-inertia-location`) go to `URL_HEADER_VALUES`.
   - `next-router-state-tree` gets a structural reducer (segments kept, dynamic values masked).
7. **Batches.** `capture-helpers.js:24` iterates up to 20 array elements (GraphQL, tRPC and JSON-RPC batches).
8. **Evidence.** `model/evidence.js:43` adds `protocols: d("protocols")`, and `collectors/index.js:78-90` registers the `protocols` collector.

Confidence: N/A (plumbing). Risk: postMessage volume on chatty sockets, mitigated by batching and caps. Privacy: raw data stays in memory and the worker, exactly like today's secret scan.

### C1. GraphQL schema reconstruction: L, about 1,300 lines (the highest-leverage decoder)

**Why it feels like magic.** Operation documents, `__typename` and the server's validation behaviour together produce a typed partial SDL: types, fields, arguments, input types, enums, unions and interfaces. Introspection is not needed. Each line cites the request that proves it.

- **Sources.**
  - Traffic: POST JSON, batched arrays, GET `query`/`variables`/`extensions`, `multipart/mixed;deferSpec=20220824` incremental payloads, Apollo Router `multipart/mixed;subscriptionSpec=1.0`, graphql-ws `subscribe`/`next`, legacy `start`/`data`, graphql-sse.
  - Persisted forms: Apollo `extensions.persistedQuery.sha256Hash` (verified in apollo-client source), GraphQL-over-HTTP `documentId`, Meta `doc_id` plus `fb_api_req_friendly_name`, X-style `/graphql/<queryId>/<OperationName>` (unverified).
  - Bundles: string and template literals, graphql-tag `loc.source.body`, AST object literals, Relay `params` (unverified shape), codegen `__meta__.hash` (verified), Apollo `persisted-query-manifest.json`, Relay `queryMap.json`.
  - Hydration: `__APOLLO_STATE__` and Apollo SSR transport, Relay record source, urql `ssr`, `__NEXT_DATA__.props.pageProps.__APOLLO_STATE__`.
- **Parser.** A zero-dependency spec lexer and executable-document parser. The prototype `gqldoc.js` covers operations, variables, fragments, inline fragments, aliases, directives and literal hiding. It parsed 400 operations (46 KB) in 17 ms. Literal arguments become `<string|int|float|boolean>` (Apollo-signature style), and enum literals are kept as identifiers.
- **AST object literals.** A tolerant JS-object-literal reader takes tokenizer offsets from `js/tokenizer.js`. It accepts identifier or string keys and string, number, `!0`/`!1`, `null`, `void 0`, array and object values. Any other token aborts that literal. Output is AST → printed document. Never `eval`.
- **APQ binding.**
  1. For each bundle document `d`, build candidates: raw text, plus `print_v16(d)` and `print_v15(d)`, each with and without `addTypename` (Apollo sends `print(operation.query)` after cache transforms; the transform part is unverified). Fragments are appended in Apollo's order.
  2. Compute `sha256` of every candidate and index `hash → d`.
  3. An observed `sha256Hash` or `documentId` that hits the index is **CONFIRMED** bound. Misses are listed as "persisted operation, document not in client code" with the operation name if it was sent.
  - Cost: at most 4 hashes per document, about 1 ms per 100 documents.
- **Response typing.** The worker turns each response into a value-free shape tree. The analyzer walks the operation's selection set over that tree:

```
type(root) = Query|Mutation|Subscription
for selection s at parent P, response node r:
  T = r.__typename ?? typeCondition(s) ?? Placeholder(P.s.field)
  addField(P, s.field, {args:[name:varType|enum|<lit>], out:kind(r), nullSeen:r===null, list:Array.isArray(r)})
  for "... on X" with r.__typename==X: addPossibleType(abstract(P.field), X)
unify placeholders when: same fragment spread at both positions | same __typename later | same id-HMAC at both
```

- **Confidence.**
  - CONFIRMED: the field is in a document the page **sent**, whose response has `data` and no `errors` (the server validated the whole document), and its parent type is pinned by root, `__typename` or fragment condition. An argument "accepts `$v: T`" is CONFIRMED; exact argument nullability is INFERRED. A list is CONFIRMED when an array is seen. Nullable is CONFIRMED when a null is seen; never-null stays UNKNOWN.
  - INFERRED: documents only in bundles (possibly dead code), scalar names from value classes (`DateTime?` from ISO strings), and normalized-cache fields. `@client` fields from bundle documents are marked local.
  - CONTRADICTED: the server rejected that document in traffic the page made ("Cannot query field ...").
- **Hasura, PostGraphile and pg_graphql conventions** (`*_by_pk`, `insert_*_one`, `*_aggregate`, `where:{col:{_eq}}`, `allXs`, `xById`, `nodeId`, `xCollection`) map to database tables and columns. These are INFERRED unless the URL or headers confirm the engine (`/v1/graphql` plus `x-hasura-*`, `/graphql/v1` on Supabase).
- **Output.**
  - `schema.partial.graphql`: SDL with `# rs: CONFIRMED by req p1:42` comments and `# fields observed: n (completeness UNKNOWN)`.
  - An operations table: name, type, persisted, hash bound, endpoint, roots, variables, count, statuses, `errors[].extensions.code`.
  - Endpoint rows split per operation, which fixes B4 in `derive.js` and the report.
- **Risks.** Printer drift across graphql-js versions lowers the APQ match rate (fall back to INFERRED by name). Very large codegen bundles are bounded by the budget.

Prior art: Apollo usage-reporting signatures; Apollo, Relay and codegen persisted-document formats; InQL (which parses introspection; ours never needs it); Clairvoyance (active, out of scope).

### C2. Next.js App Router, RSC Flight and server actions: M/L, about 600 lines

**What it decodes.** The server's route tree, client-component inventory, server-function catalog with real names, and cache-invalidation effects of mutations.

- **Flight parser.** It follows the format verified from `ReactFlightClient.js`.
  - Row grammar: hex `id` `:` tag. `T` rows are `T<hexlen>,<text>`. Binary typed-array rows use `A O o U S s L l G g M m V` plus `b` (bytes). Newline rows use `I` (module ref), `H` (hint; Next shows `HL`), `E` (error), `D`/`W`/`N`/`J` (dev and profiling), `R r X x C` (streams), and the default JSON model.
  - In-string encodings: `$L` lazy, `$@` promise, `$h` server reference (React 19), `$F` (older), `$S`, `$Q`, `$W`, `$K`, `$B`, `$D`, `$n`, `$u`, `$Z`, `$T`, `$i`.
  - Input: `text/x-component` bodies, and `self.__next_f.push([1,"..."])` chunks concatenated from inline scripts. The meanings of push types 0, 2 and 3 are unverified.
  - Output, value-free:
    - Tag counts.
    - `I` rows as client components: module id, chunks and export name.
    - Element tuples `["$","$L5",key,{props}]` as component plus prop **key** shapes (the server-to-client contract).
    - `E` digests (count only).
    - `$h`/`$F` refs as action ids present.
    - `T` text as bytes only.
- **Router state tree.** Taken from the root flight row (key names vary by Next version, unverified) and from the `next-router-state-tree` request header. Segments like `["slug","<masked>","d"|"c"|"oc"]`, `(group)`, `@slot` and `__PAGE__` give the file-system route tree with dynamic param names and parallel routes. Build id comes from the root row's `b` key. Pages Router is covered via `__NEXT_DATA__`: page, query keys, `gssp`/`gsp`/`isFallback`, which give the rendering mode per route.
- **Server actions.** A POST carrying the `Next-Action: <id>` header (kept by C0) has a `text/plain` body produced by `encodeReply`, reduced to argument shapes, or a multipart body whose field names are `$ACTION_ID_*`/`$ACTION_REF_*`/`$ACTION_KEY`. Its response is Flight whose root carries the action result shape, plus the `x-action-revalidated` header.
  - Bundle extractor: `createServerReference("([0-9a-f]{40,42})", \w+, void 0, \w+, "(\w+)")` gives **id → function name**. The form was verified in the Next.js SWC fixture `client-graph/2/output.js`. Older versions without the name argument fall back to source maps when they are public.
  - Confidence: an observed id that matches a bundle id with a name is CONFIRMED (handler name and usage). A bundle-only id is INFERRED ("reachable server function").
  - Closure-bound args (`$$ACTION_...` encrypted bound args) are **never** decrypted.
- **Same model for sibling frameworks** (S/M each; each one is a small decoder):

| Framework | Wire evidence | What it reveals about the backend |
|---|---|---|
| React Router 7 / Remix | `*.data` single-fetch, `text/x-script` (verified), turbo-stream flat indexed array; `_data=routes/...` (classic) | Route module ids (server file names), loader/action presence, loader data shapes |
| SvelteKit | `__data.json` devalue `{type, nodes:[{data, uses:{params,url,parent,dependencies,search_params}}]}`; `POST ?/name` plus `x-sveltekit-action` | Server load-function dependency graph; form action names |
| Nuxt 3/4 | `__NUXT_DATA__` / `_payload.json` (devalue), `config.public`, `/__nuxt_island/<Comp>_<hash>.json` | `useFetch` keys (often API paths), runtime config, server component names |
| Astro | `<astro-island component-url component-export props client>`, `POST /_actions/<name>`, `/_server-islands/<Name>` | Island components and prop shapes, action names, server islands |
| Inertia.js | `data-page` JSON on the root element, `X-Inertia` XHR page objects, partial-reload headers; Ziggy `routes` object | `component` (= server page and controller), prop shapes, paginator envelope, and **with Ziggy, the full Laravel named-route table** (uri, methods, params) |
| Livewire 3 (and 2) | `wire:snapshot` attrs, `POST /livewire/update {components:[{snapshot,calls:[{method}]}]}`; v2 `wire:initial-data` `serverMemo.dataMeta.models` | Component names, public property names, synthesizer classes (`mdl` → Eloquent model class, `enm` → PHP enum class); v2 model **relations** and DB connection (unverified) |
| Hotwire / Rails | `text/vnd.turbo-stream.html` actions and targets, `<turbo-cable-stream-source signed-stream-name>`, ActionCable identifiers, ActiveStorage signed ids | `dom_id` model names; signed stream name = base64 JSON before `--sig`, decoded to `gid://<app>/<Model>/{id}` (app module and model names); `BAh` prefix = Marshal serializer (unverified) |
| htmx | `hx-get/post/put/delete` attrs, `HX-Request`/`HX-Trigger` request headers, `HX-Trigger` response events | Static endpoint inventory with methods (INFERRED), observed (CONFIRMED), server-fired event names |
| Phoenix LiveView | `/live/websocket` v2 arrays, `phx_join` with `url`/`params`/`session`, `event` payload `event` name, `phx-click` attrs; `data-phx-session` = `SFMyNTY.<etf>.<sig>` | `handle_event` names; the ETF payload (term_to_binary, `0x83`) holds LiveView, router **module names** (unverified) |
| Blazor (Server / WASM) | `/_blazor` SignalR (`blazorpack` = MessagePack hub protocol), `BeginInvokeDotNetFromJS` args, `<!--Blazor:{...}-->` markers, `blazor.boot.json` | .NET assembly and `[JSInvokable]` method names, WASM component `typeName` (unverified), assembly list |
| Angular SSR | `<script id="ng-state" type="application/json">` TransferState | HttpClient transfer-cache entries may carry the **server-side request URL** (internal hosts) (unverified) |
| Vaadin Flow / GWT-RPC | UIDL `?v-r=uidl` JSON, `for(;;);` prefix; `text/x-gwt-rpc` pipe-delimited body `7\|0\|n\|base\|strongName\|com.x.Service\|method\|types...` | Vaadin version and node tree; GWT **service interface, method and Java parameter types** |
| Qwik | `qwik/json`, `?qfunc=<hash>` plus `X-QRL` | Function hashes, loader ids (low value) |

### C3. Real-time capability map and AsyncAPI export: L, about 900 lines

- **Decoders.** The prototype `rtframes.js` is verified on samples, and each decoder returns a signature `{proto, kind, name, topic, keys}`:
  - Engine.IO v4/Socket.IO v5: type digits, `\x1e`-separated polling payloads, namespace and ack id, `5n-` binary placeholders (spec verified).
  - SignalR: JSON `\x1e` records; MessagePack with a VarInt length prefix and `[1,headers,invId,target,args]` (spec verified).
  - Phoenix v1 objects and v2 arrays, Supabase `realtime:*` with `postgres_changes` mapped to schema, table and filter column, LiveView `lv:*`.
  - ActionCable `identifier` JSON, graphql-transport-ws and legacy (spec verified), STOMP `destination`, SockJS `a[...]` wrapping Meteor DDP (`sub` name, `method`, `added.collection` plus field keys), Pusher/Reverb/Soketi (`pusher:subscribe` channel, Laravel event class names such as `App\Events\MessageSent`), Firebase RTDB (`{t:"d",d:{a:"q",b:{p}}}` listen and put paths), MQTT 3.1.1/5 binary (CONNECT, PUBLISH topic, SUBSCRIBE topic list).
  - To add: Ably (JSON `action` codes, or msgpack when `format=msgpack`), Centrifugo (JSON `subscribe.channel`, or protobuf subprotocol), AppSync (`start` payload `data` JSON string to the GraphQL decoder; the `header=` URL param base64 JSON keeps the host only and drops `Authorization`), Convex sync (`ModifyQuerySet` `udfPath` = backend function names).
  - Firestore WebChannel (HTTP long-poll). Request form field `reqN___data__` JSON gives `addTarget.query.structuredQuery.from[].collectionId`, `where.fieldFilter.field.fieldPath` and `op`, and `documents` target paths templated. The response is length-prefixed `text/plain` chunks with `documentChange.document.fields` typed values (`stringValue`, `integerValue`, `timestampValue`, **`referenceValue`** = FK, `mapValue`, `arrayValue`). This gives collections, field types and references (unverified field-level details).
- **Per-socket catalog.** Signature to `{dirs, count, first/last t, key union, shapes}`, with topic templates and subscription-to-message causality: the first `next`/`data` after a `subscribe` with the same id, or the topic echo. Direction semantics: client-sent names are **server handlers** (`socket.on`, hub methods, `handle_event`, DDP methods). Server-sent names are push events.
- **Output.** An AsyncAPI 3.0 document: channels (templated topics), messages (payload JSON-Schema from shapes), and operations (`send`/`receive` from the client's perspective). A report table includes protocol, confidence and drop counts.
- **Confidence.** CONFIRMED needs the subprotocol, URL convention (`/socket.io/?EIO=4`, `/_blazor`, `/cable`, `/live/websocket`) or open/handshake packet, plus at least 2 valid frames. Name or topic semantics ("server handler") are INFERRED.
- **Performance.** Prototype: 100k frames in 100 ms on a modern core. Assume roughly 5x slower on the 2015 Air (unverified), so the 2,000-frame cap costs about 10 ms per socket.

### C4. BaaS and query-grammar decoders (the database revealed): M/L, about 700 lines

These decoders take raw URLs and bodies in the worker. They output identifiers and operators, never filter values.

| Backend | Grammar decoded | Reveals |
|---|---|---|
| PostgREST / Supabase | `/rest/v1/<table>`; `select=a,b,alias:c,rel!fk_name(x)`, embeds, `col=op.value` with ops eq, neq, gt, lt, like, ilike, in, is, cs, cd, ov, fts..., `or=(...)`, `order=c.desc.nullslast`, `on_conflict`; `/rpc/<fn>`; headers `Prefer` (`count=exact`, `return=`), `Accept-Profile`/`Content-Profile` (schema), `Content-Range: 0-24/1234`; errors `{code:"42703"\|"PGRST116",message,hint}` | Tables, columns, **FK constraint names and relations**, Postgres functions, schema names, row counts, SQLSTATE classes; `/storage/v1/object/<bucket>`, `/functions/v1/<name>`, `/auth/v1/*` give bucket and edge-function names |
| Hasura / PostGraphile / pg_graphql | Via C1 naming conventions, `x-hasura-role`, `errors[].extensions.code` | Tables, relations, aggregates, roles |
| Firestore (REST/RPC) and RTDB REST | `documents:runQuery`, `:batchGet`, `/<path>.json?orderBy=&equalTo=` | Collections, typed fields, references |
| OData v2/v4 | `$select`, `$expand`, `$filter` (identifiers), `$orderby`, `$count`; a `$metadata` CSDL XML body **if the page fetched it** (SAP UI5 does) | EntityTypes, Properties with Edm types, NavigationProperties: a full EDM model, CONFIRMED |
| JSON:API | `include=a,b.c`, `fields[type]=`, response `data.relationships` | Resource types and an explicit relationship graph |
| Strapi v4/v5, Directus, PocketBase, Parse | `/api/<plural>?populate=&filters[f][$eq]=`, `documentId`; `/items/<coll>?fields=a,b.*&filter={...}`; `/api/collections/<c>/records?expand=`; `/parse/classes/<C>?where=&include=`, `/parse/functions/<fn>` | Content types, fields, relations, Cloud Code function names |
| tRPC v10/v11 | `/api/trpc/a.b,c.d?batch=1&input={"0":{"json":..,"meta":{"values":{"createdAt":["Date"]}}}}`, responses `result.data.json`, errors `data.{code,httpStatus,path,zodError}`, httpBatchStream JSONL, WS `{method:"subscription",params:{path}}` | **Procedure names**, input and output shapes, superjson field types (Date, Map, Set, BigInt), zod validation structure |
| JSON-RPC 2.0 (incl. Odoo, Ethereum) | `method`, `params` shapes; Odoo `/web/dataset/call_kw` `{model, method, kwargs.fields}` | RPC method catalog; Odoo ORM **model and field names** |
| Algolia / Typesense / Meilisearch | `indexName`, `attributesToRetrieve`, `facets`, `query_by` | Search indexes and attributes |

Confidence: an identifier present in a request whose response was 2xx is CONFIRMED ("table/column exists and is readable by this role"). A 4xx with a SQLSTATE or PGRST code is CONTRADICTED for that identifier, or "exists but denied" when the code says so. Supabase and Firebase project ids come from hosts or JWT `ref` and are already masked by the secrets layer. Never use the anon key ourselves (section 6).

### C5. AI-backend stream decoders: M, about 350 lines

- **Inputs.** `text/event-stream` and NDJSON bodies (completed streams), and EventSource messages.
- **Frame recognisers.**
  - OpenAI: `chat.completion.chunk` with `model`, `system_fingerprint`, `choices[].delta.tool_calls[].function.name`, final `usage`; Responses API `event: response.*`.
  - Anthropic: `message_start.message.model`, `content_block_start.type=tool_use name`, `message_delta.usage`.
  - Gemini: `candidates`, `usageMetadata`, `modelVersion`.
  - AI SDK v4 `x-vercel-ai-data-stream: v1` line prefixes `0:` text, `9:` tool call, `a:` tool result, `e:`/`d:` finish and usage, `f:` start, `g:` reasoning, `h:` source. The prefixes come from knowledge and are unverified; the header is verified.
  - AI SDK v5 `x-vercel-ai-ui-message-stream: v1` (verified), with `{"type":"text-delta"|"tool-input-available"|"tool-output-available"|"start"|"finish"|...}`; `tool-input-available` verified in the repo.
  - LangServe and LangGraph `event: updates` (node names as keys), Ollama NDJSON (`model`, `done`).
- **Output.** Provider (CONFIRMED when 2 or more distinct frame types match a provider schema), model ids, tool catalog (names plus argument **key** shapes, i.e. the server-side functions the agent can call), reasoning and RAG-source presence, token-usage distributions per route (cost meters and plan limits; feeds the business-rules angle). Text deltas: count and characters only.

### C6. gRPC-web, Connect, Twirp and protobuf: L, about 1,000 lines

- **Framing.** gRPC-web frames are `flag(1) len(4, BE) msg`. Flag `0x80` marks trailers (`grpc-status:..\r\n` text), and `0x01` marks a compressed frame, inflated with `zlib.*Sync({maxOutputLength})` (verified guard: `ERR_BUFFER_TOO_LARGE`). `grpc-web-text` is base64 per chunk. Connect uses unary `application/proto`/`json` with `Connect-Protocol-Version: 1`, GET `?connect=v1&encoding=&message=<b64>`, and streams `application/connect+proto` envelopes (flag `0x02` is the end-stream JSON trailer); errors are `{code,message,details}`. Twirp uses `/twirp/pkg.Svc/Method`.
- **Service and method names.** The path `/pkg.Service/Method` gives these CONFIRMED.
- **Descriptor recovery from bundles** (worker, bounded):
  - protobuf-es v2: `fileDesc("<base64>")`, a serialized `FileDescriptorProto`. **Verified**: `pbwire.js` printed the official example back into a full `.proto` with nested map entries. `serviceDesc` gives services.
  - protobuf-es v1: `proto3.makeMessageType("pkg.M", () => [{no, name, kind, T}])`.
  - connect-es v1: `{typeName:"pkg.Svc", methods:{x:{name,I,O,kind}}}`.
  - ts-proto: `writer.uint32(10).string(message.id)` gives tag 10, i.e. field 1, LEN.
  - google-protobuf: `case 1: var value = reader.readString(); msg.setId(value)`.
  - protobuf.js: JSON `{"nested":{...{"fields":{"id":{"type":"string","id":1}}}}}`, or static `switch(t>>>3){case 1: m.id=r.string()`.
  - grpc-web: `new MethodDescriptor('/pkg.Svc/M', MethodType.UNARY, Req, Res)`.
  - Status: everything other than protobuf-es v2 is unverified in this session.
- **Schema-less wire decoder** (prototype `pbwire.js`). Wire types 0, 1, 2 and 5; groups are rejected. Field number range is 1 to 2^29-1, excluding 19000-19999. For LEN payloads the order is message (clean full parse, depth up to 8), then string (fatal UTF-8 plus printable, preferred over message when the max field number exceeds 64), then packed (exact varint run), then bytes.
- **Inferring field types across samples**, per `(msgPath, fieldNo)`:
  - varint values all 0 or 1 → bool;
  - small values, 8 or fewer distinct → enum;
  - zigzag-decoded magnitude at least 2^16 smaller than raw on 90% or more of samples → sint;
  - i64 that decodes as a finite double with exponent in [-30, 30] on 90% → double;
  - repeated fieldNo in one message → repeated.
- **Confidence.** A descriptor matched to the observed method, with every wire field consistent, is CONFIRMED (names and types). Schema-less output is INFERRED (field numbers and type guesses only), and any conflict is shown. Output: `.proto` files (recovered or `// inferred` stubs) and method stats.
- Google's own JSPB (`[null,"x",[...]]` positional arrays, batchexecute) is detection only.

### C7. Legacy server-state decoders: M, about 450 lines

These are structure-only parsers that never instantiate anything.

- **ASP.NET ViewState.** `__VIEWSTATE` raw from the HTML document body in the worker. A `/wE` prefix is ObjectStateFormatter `FF 01` (verified base64). Parse the token tree (pairs, triplets, arrays, strings, type refs) to get control-tree depth, string count and **type names** (System.* vs app namespaces).
  - Trailing 20 or 32 bytes after the graph: "MAC likely present" (INFERRED). A non-`/wE` blob is "encrypted or other". `__VIEWSTATEGENERATOR` (page type hash) and `__EVENTVALIDATION` give counts.
- **JSF ViewState.** A short `-?\d+:-?\d+` value is server-state (Mojarra style). `H4sI` (gzip, verified) wrapping `rO0AB` (Java serialization `ACED0005`, verified) is **client-side state**. Parse `TC_CLASSDESC` names to get Mojarra or MyFaces, PrimeFaces and app classes, and report unencrypted client state as an info/INFERRED posture finding. PrimeFaces `PrimeFaces.cw("Type","widget",{id})` gives the component inventory.
- **Wicket.** `?2-1.0-form-submit`, `wicket:interface=` and `Wicket-Ajax` headers give component paths and page versions.
- **Value-format sniffer.** Extends `valueShape` (`mask.js:96-108`) for cookies, storage and hidden fields:
  - Java serialized `rO0AB`, PHP serialized `a:\d+:{`/`O:\d+:"`, pickle `gAS`/`gAN`, Ruby Marshal `BAh`;
  - ASP.NET Core Data Protection `CfDJ8`, Laravel `eyJpdiI6` ({iv,value,mac}), Flask/itsdangerous `.eJ`, Rails `..--..`, Express `s:`;
  - `JSESSIONID` `.jvmRoute` suffix (node names = cluster topology).
  - Status: prefixes are from knowledge (unverified) except base64 magic checks. Coordinate with the auth and stack angles.

### C8. Generic binary codecs: M, about 500 lines

MessagePack (full type table; ext types as id plus length), CBOR (RFC 8949 major types; tags kept as numbers), BSON (length-checked documents), Avro object container (`Obj\x01` magic: the embedded writer **schema** JSON is CONFIRMED), Thrift binary/compact (strict version word plus **method name** string), Hessian (`H\x02\x00`/`c\x01\x00` plus method), FlatBuffers and Cap'n Proto (detection only: file identifier and segment table). All feed `shapes.js`. They apply to bodies, WS binary frames and base64 fields found in JSON.

## 4. Moonshots

1. **Cross-protocol entity graph ("one backend model").** Unify GraphQL types, protobuf messages, PostgREST tables, Firestore collections, Socket.IO payloads and RSC props into one entity model.
   - Evidence: (a) the same keyed HMAC of an ID value in different places (GraphQL `Article.id`, a WS `article:update.id`, a URL `/articles/{id}`, a Firestore reference); (b) key-set Jaccard of 0.6 or more with type agreement; (c) temporal causality (a mutation or action, then a push event on a topic, then a refetch of a query, giving "action X mutates entity Y and notifies channel Z").
   - Verdict: feasible, about 600 lines.
   - MVP: HMAC joins for `id`-named fields across C1, C3 and C4, plus mutation → push-event edges within 2 s on the same socket.
2. **Known-schema fingerprinting.** Vendored DATA: hashed field-path sets of public SaaS GraphQL and OpenAPI schemas (Shopify Storefront and Admin per version, Contentful, Hygraph, Saleor, commercetools, WPGraphQL, Magento, BigCommerce, Strapi, Sanity).
   - Observed CONFIRMED fields go into a MinHash and are compared against the signatures, giving "backend = Shopify Storefront API 2025-01". Version is CONFIRMED when the URL carries it.
   - Then report which known fields the site's client does not use (dead surface) without requesting anything.
   - Verdict: feasible; the cost is data upkeep. MVP: the 5 commerce and CMS schemas.
3. **Grammar induction for unknown framings.** For WS or body streams no decoder claims:
   - correlate byte positions with frame length (finds length prefixes);
   - compute per-offset entropy and value cardinality (finds type tags);
   - try delimiter discovery (`\x1e`, `\n`, `\0`, `|`).
   - Then cluster frames by inferred type and emit "message type k: n frames, layout `[tag u8][len varint][...]`".
   - Prior research: Discoverer (USENIX Sec 2007), NEMESYS (WOOT 2018), Netzob (GPL-3.0: ideas only).
   - Verdict: research-grade. MVP: length-prefix and type-byte detectors only (about 200 lines).
4. **AI agent topology.** From LangGraph `updates` node keys, AI SDK tool steps and multi-step `finish-step` sequences, reconstruct the agent graph (nodes, tools, loop bounds) and RAG presence per route, plus token-cost distributions that hint at plan quotas.
   - Verdict: feasible for SDK-based apps. MVP: an ordered tool-step automaton per conversation.
5. **WASM and .NET metadata from first-party binaries the page loaded.** Parse ECMA-335 `#~`/`#Strings` tables of Blazor app DLLs (webcil-wrapped) for TypeDef, Field and MethodDef names. Shared DTO assemblies reveal server models. Also parse WASM `export` and `name` sections (Rust/Go frontends).
   - Verdict: feasible (about 700 lines), but it needs binary capture of `octet-stream`/`wasm`, so it is an opt-in. MVP: type and namespace list.

## 5. Prior art

| Tool / paper | License | What to borrow / how ours is better | URL |
|---|---|---|---|
| protoscope | Apache-2.0 (verified) | Wire-format text notation and LEN heuristics. Ours adds cross-sample type inference and descriptor joins | https://github.com/protocolbuffers/protoscope |
| blackboxprotobuf | MIT (verified) | Type-guess precedence and editable typedefs. Ours stays value-free and is JS-native | https://github.com/nccgroup/blackboxprotobuf |
| protobuf-inspector | ISC (verified) | Heuristic chunk classification | https://github.com/mildsunrise/protobuf-inspector |
| pbtk | GPL-3.0 (verified): **ideas only** | Extracting `.proto` from JS and other apps. We re-implement from formats | https://github.com/marin-m/pbtk |
| protobuf-decoder (web) | MIT (verified) | UI for nested decode | https://github.com/pawitp/protobuf-decoder |
| protobuf-es | Apache-2.0 (unverified) | `fileDesc` embedding (verified via code search) is the descriptor source | https://github.com/bufbuild/protobuf-es |
| Clairvoyance | Apache-2.0 (verified) | **Active** ("did you mean") probing: out of scope. We get schema from server-validated observed documents | https://github.com/nikitastupin/clairvoyance |
| InQL | Apache-2.0 (verified) | Query generation from schemas (inverse direction). Borrow the SDL printing layout | https://github.com/doyensec/inql |
| graphql-cop | MIT (verified) | Active security checks: out. Borrow the list of server-error signatures | https://github.com/dolevf/graphql-cop |
| graphql-path-enum | unverified | Path enumeration over a known schema, usable on our partial SDL | https://gitlab.com/dee-see/graphql-path-enum |
| Escape GraphQL tooling | unverified | Mostly active DAST: out | https://escape.tech |
| Apollo persisted queries / manifest | MIT (unverified) | Hash definition `sha256(print(query))` (verified in source); manifest format | https://github.com/apollographql/apollo-client |
| graphql-codegen persisted documents | MIT (unverified) | `__meta__.hash: 'sha256:...'` (verified in example) | https://github.com/dotansimha/graphql-code-generator |
| rsc-parser | MIT (verified) | Flight row parsing UI. Ours adds router-tree, action-name and prop-shape extraction | https://github.com/alvarlagerlof/rsc-parser |
| devalue | MIT (verified) | Format reference (we parse; never `uneval`) | https://github.com/Rich-Harris/devalue |
| turbo-stream | MIT (verified) | React Router single-fetch format reference | https://github.com/jacob-ebey/turbo-stream |
| mitmproxy2swagger | unverified | Traffic-to-OpenAPI idea. Ours covers non-REST and AsyncAPI | https://github.com/alufers/mitmproxy2swagger |
| badsecrets | GPL-family (verified header): **do not use** | Offline known-key ViewState/JSF checks. We only detect format (section 6) | https://github.com/blacklanternsecurity/badsecrets |
| Discoverer / NEMESYS / Netzob | papers; Netzob GPL-3.0 | Protocol grammar inference (Moonshot 3) | https://www.usenix.org/legacy/event/sec07/tech/full_papers/cui/cui.pdf |
| Specs used | — | Socket.IO v5 protocol, graphql-ws PROTOCOL.md, SignalR HubProtocol.md, React Flight client (all verified), AsyncAPI 3.0 (output format) | github raw URLs in section 9 |

## 6. Must NOT do

- No introspection (`__schema`/`__type`) queries, no field-suggestion ("did you mean") probing, no sending APQ hashes to test existence, no GraphiQL or `/v1/metadata` fetches. Server error text is used only when the page's own request caused it.
- No replay, modification or crafting of gRPC, Connect, tRPC, JSON-RPC, server-action or Livewire calls. No invoking server-action ids found in bundles.
- No WebSocket injection, extra subscriptions or topic guessing. Never keep a socket open beyond the page's own lifetime.
- Never use public BaaS keys (Supabase anon, Firebase config, Algolia search key, Parse app id) to query anything, even "read-only". Never fetch `$metadata`, `blazor.boot.json`, WSDL or `_payload.json` the page did not request.
  - A new opt-in for these would be "schema discovery". This report recommends against it (section 8).
- No decryption or MAC cracking: ViewState/JSF known machine keys, Next.js encrypted bound args, Rails signed or encrypted cookies, Data Protection payloads. No Java, PHP, pickle or Marshal deserialization: we parse descriptors only. No `eval` of Flight dev payloads (`$E`), Nuxt 2 `uneval` IIFEs or WASM.
- Never persist message payload values, chat or LLM text, RSC `T` text, LiveView diffs, raw IDs in topics or paths, Firestore document names with IDs, or `connection_init`, AppSync `header=` or Pusher `auth` tokens.
- No `Fetch` interception or `takeResponseBodyAsStream` to read streams mid-flight by default (it changes timing and can hang; v2 analysis).

## 7. Tests & fixtures

- **New fixture site** `test/fixtures/sites/protocols.js`, with ground truth shipped next to it as `schema.graphql`, `*.proto` and `asyncapi.yaml`:
  - GraphQL: POST, batched, GET plus APQ, `@defer` multipart, graphql-ws, an error case.
  - gRPC-web: binary and text, trailers, a compressed frame.
  - Connect: unary proto/json and GET.
  - Bundles: protobuf-es v2 `fileDesc`, ts-proto and google-protobuf snippets, and Next-style `createServerReference(...)`.
  - Next-style surfaces: `text/x-component` plus `self.__next_f`, `Next-Action` POST, `x-action-revalidated`.
  - Framework payloads: React Router `.data` (`text/x-script`), SvelteKit `__data.json`, `__NUXT_DATA__`, Inertia `data-page` plus Ziggy, Livewire update, Turbo Stream, htmx.
  - Sockets: Socket.IO (open, namespace, ack, binary attachment, polling), SignalR JSON and MessagePack, Phoenix v2 and Supabase join, ActionCable, STOMP, MQTT binary, DDP over SockJS, Pusher.
  - Streams: SSE for OpenAI, Anthropic and AI SDK v4/v5.
  - Grammars and legacy state: PostgREST-like URLs plus `Content-Range`, Firestore-like WebChannel, a synthetic ViewState, JSF gzip plus Java-serialized state, MsgPack and CBOR bodies.
  - `test/fixtures/server.js:123-150` needs binary (opcode 2) send support.
- **Metrics.**
  - SDL and `.proto` field precision and recall against ground truth. Targets: precision ≥ 0.98 for CONFIRMED and ≥ 0.85 for INFERRED.
  - APQ bind rate on vectors produced once by a real Apollo client (vendored as test data).
  - Sniffer confusion matrix on 200 or more labelled units per protocol, plus negatives (plain JSON with `type`/`event` keys, numeric strings, CSV, random bytes). Target false-positive rate ≤ 1% at CONFIRMED.
  - Action-id → name map exact.
  - AsyncAPI validates structurally.
- **Privacy.** Inject unique canaries (emails, UUIDs, tokens, article sentences, chat text) into every payload and field. Grep journal, bundle, HAR and reports: zero canaries, `guardStats().hits === 0`.
- **Robustness.**
  - Fuzz each decoder with random and truncated bytes: no uncaught throw; budget respected; under 50 ms per 64 KB on CI (scale ×5 for the target laptop).
  - B1 regression: one `rs.postData` per request.
  - B2 regression: Phoenix v2 gives no `"0"`/`"1"` keys.
- **Performance e2e.** A socket at 50 frames/s for 5 minutes in Record mode: main-thread event latency p95 ≤ 20 ms, caps hit and disclosed.

## 8. User decisions

1. **Capture binary bodies and binary WS frames by default** (raw stays in memory and the worker; only shapes persist; caps of 512 KB per body, 8 MB per pass, 4 MB per socket)? **Recommend yes.**
2. **Enum-value policy** (section 3, common design): keep enum-like values under the declared-or-low-cardinality rule? **Recommend yes.** The alternative is cardinality only.
3. **Keep public code identifiers verbatim in reports**: GraphQL operation names, document sha256, `Next-Action` ids, procedure, hub and event names, table and column names? **Recommend yes.** They ship in public bundles. Topic and path IDs are always templated.
4. **Schema-discovery opt-in** (fetching `$metadata`, `blazor.boot.json` or `_payload.json` the page did not request)? **Recommend no.** If wanted, model it like the existing "well-known metadata" opt-in: same-origin GETs, at most 5, listed in the report.
5. **Electron upgrade** to a Chromium with `Network.streamResourceContent` (newer than M120; exact version unverified) to read long-lived SSE, grpc-web and multipart streams passively? **Recommend evaluate in v3.x.** It is the only clean fix for B12.
6. **Write our own GraphQL lexer, parser and printer (about 600 lines) or vendor graphql-js** (MIT, large)? **Recommend our own.** The prototype parses 46 KB in 17 ms.
7. **Vendor public SaaS schema fingerprints** (hashed DATA, Moonshot 2)? **Recommend yes, later.**
8. **Report a ViewState or JSF "MAC absent / client state unencrypted" inference as a posture finding** (info, INFERRED, no key testing)? **Recommend yes.**

## 9. Verification log

**Verified in this session:**
- **B1:** reproduced the dangling `else` in `/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/protocols/dangling.js` (3 calls for 4 headers). Its origin in commit 3b390f2 was confirmed with `git log -L`.
- **B2:** reproduced `jsonKeys` on Phoenix v2, Socket.IO, SignalR and SockJS frames.
- **Repo code** read and cited for B3 to B13.
- **protobuf-es v2 `fileDesc("<base64>")`** found via `gh search code`. My prototype `exp/pbwire.js` decoded it to a full `.proto` (`example.User` with nested `ProjectsEntry`).
- **Next.js** `createServerReference("00ab21ef…48b", callServer, void 0, findSourceMapURL, "foo")`, a 42-hex id with the name as the 5th argument, plus the `__next_internal_action_entry_do_not_use__` comment, from the SWC fixture via code search.
- **React Flight row tags and `$` encodings:** `$h` is the server reference in current main, from raw `ReactFlightClient.js`.
- **Apollo** `sha256(print(query))` and the APQ retry flow, from raw `persisted-queries/index.ts`.
- **Specs read from GitHub raw:** Socket.IO v5 packet format, graphql-transport-ws message types and close codes, and SignalR hub protocol (JSON `\x1e`, MessagePack VarInt framing, type numbers).
- **Code search:** React Router `text/x-script`, AI SDK v5 `x-vercel-ai-ui-message-stream: v1` and `tool-input-available`, AI SDK v4 `x-vercel-ai-data-stream: v1`, codegen `__meta__.hash 'sha256:…'`.
- **Magic prefixes** (computed locally): `FF01`→`/wE=`, gzip→`H4sI`, `ACED0005`→`rO0AB`. The `zlib maxOutputLength` guard gives `ERR_BUFFER_TOO_LARGE`. The prototypes ran under Node 22.
- **Prototype benchmarks** (modern CPU): `rtframes.js` decoded 18 sample frame types correctly after one regex fix (100k Socket.IO frames in 100 ms); `gqldoc.js` parsed 400 operations (46 KB) in 17 ms.
- **Licenses** read from LICENSE files: blackboxprotobuf MIT, protoscope Apache-2.0, pbtk GPL-3.0, protobuf-inspector ISC, Clairvoyance Apache-2.0, InQL Apache-2.0, graphql-cop MIT, pawitp/protobuf-decoder MIT, rsc-parser MIT, devalue MIT, turbo-stream MIT, badsecrets GPL-family.

**Unverified (from knowledge; marked in text):**
- **Formats:** Relay artifact `params` shape; Firestore WebChannel field details; Livewire v2/v3 snapshot synthesizer keys; Phoenix `SFMyNTY` ETF session; Blazor comment markers; Angular TransferState URL field; Nuxt island path; Astro action and server-island paths; SvelteKit `uses` keys; Next root-row keys and `__next_f` push types 0, 2 and 3; turbo-stream encoding details; AI SDK v4 line prefixes; cookie and serializer prefixes other than the computed ones; ts-proto, google-protobuf, protobuf.js and grpc-web codegen patterns; whether Apollo hashes after `addTypename`; graphql-js v15/v16 print differences; Chromium version adding `streamResourceContent`; the 5x slowdown on the 2015 Air.
- **Prevalence:**
  - W3Techs via a search snippet only: Next.js on 18.2% of the top 10k sites, Feb 2026.
  - graphql-ws about 11.3M weekly downloads (socket.dev, undated).
  - socket.io-client 8M+ weekly (secondary 2026 guide).
  - No reliable Postman or State-of-JS protocol percentages were found.
  - The section 3 ranking is judgement from these data points plus ecosystem defaults: GraphQL in big consumer apps; Next App Router; Socket.IO; SSE/AI; Supabase and Firebase in generated apps; tRPC; Laravel Livewire and Inertia; .NET SignalR and Blazor; gRPC-web; legacy ViewState and JSF.
- **Blocked hosts** (DNS-blocked in this sandbox, so not fetched): relay.dev, api.npmjs.org, w3techs.com. They must be allowed in the session's network settings to check the figures above.
