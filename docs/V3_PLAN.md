# Magic Backend Decoder — v3 plan

Status: **CONFIRMED and complete (Core + Ext); refocused on paywall and access-gate mapping (section 6).** Progress: M0-M8 done (safety sprint; Electron 43.8.13; architecture spine; API contract; protocol decoders; JS code intelligence with the vendored acorn; data model and ID forensics; infrastructure, stack and services; authorization matrix + gates G0-G6, bot / WAF / rate-limit posture, flow alignment, value provenance, flags / experiments, price catalog, meter rules). M9 done (Part 0, trust table, authorization v2 + scope lock + first-party suggestions, exports hub, change radar + release cadence, disclosure draft, Ask the backend; pass.js split into src/engine/pass/ modules - context, targets, ingest, bodies, probes, record, teardown; toLegacyData removed - the report is a template over the bundle and its facts). M10 done (Backend Atlas, observation planner, decoded-backend panel, in-app Atlas viewer, the knowledge graph inside the app window, multi-session Record Flow with SPA soft steps). M11 done: 14 bench fixtures (incl. seeded procedural backend and RPC twins, PocketBase, Next RSC, Connect / gRPC-web, a recorded flow state machine) scored by one runner with a CI ratchet; calibration passes the CONFIRMED gate (n >= 73, 0 false positives) for 11 of 12 claim families (technology stays at corroboration); the weekly Docker bench runs Petstore, VAmPI, Juice Shop, DVGA and crAPI through a tap proxy with a test-only operator script. Extensions done: plan-tier lattice, flow miner, client validation mirror, digital twin (opt-in), protobuf wire decoding with `.proto` recovery from client codegen (protobuf-es / connect-es / protobuf.js) joined to observed gRPC-web / Connect calls, and WebAssembly module analysis. Moonshots remain future work.

Based on 10 research reports in `docs/research/v3/` (about 4,400 lines). Agents wrote them in
parallel, read the code at file:line, ran prototypes, and checked web sources:

| # | Report | Headline result from prototypes |
|---|---|---|
| 01 | API surface and spec inference | Path templates P = R = 1.00 on a Conduit-like session; 44k observations in 155 ms; 0 of 715 planted values leaked |
| 02 | Protocol and wire-format decoding | GraphQL parser: 400 ops in 17 ms. A full `.proto` was recovered from a bundle. Socket.IO: 100k frames in 100 ms |
| 03 | Data model and ID forensics | 6 of 6 planted foreign keys found; about 20 ID formats decoded against public examples; German-tank confidence interval covered the true count in 96.0% of simulations |
| 04 | Infrastructure, topology and tech stack | Official header examples (cf-ray, x-amzn-trace-id, traceparent, ETag mtimes) decode correctly; AWS ranges fit in 63 KB and 1M IP lookups take 94 ms |
| 05 | Behavior, authorization and business logic | Value-provenance graph: 3 of 3 planted edges among 480k noise values, 0 false edges, 2.7 s |
| 06 | JS code intelligence | Airflow's own client against its OpenAPI spec: 165 of 168 paths and 165 of 165 operationIds recovered |
| 07 | Magic layer, moonshots and UX | Knowledge graph is 788 KB for about 600 endpoints. Atlas renders under the strict CSP. OpenAPI, AsyncAPI and CycloneDX exports validate against their official schemas |
| 08 | Capture engine and platform | Verified: Electron 43.x is the last line that runs on macOS 12. Its security support ends on **2027-01-05** |
| 09 | Benchmark, calibration, safety and ethics | Scorer formulas verified. An unkeyed body hash gave an email back to a dictionary attack in 22 ms |
| 10 | Codebase audit | e2e 26 of 26 and unit 76 of 78 pass. 7 ways sensitive data reaches disk; a 10.7 s ReDoS |

---

## 0. What "magic" means, and the rules that stay

**Product.** *Magic Backend Decoder: it decodes what your browser can see of a backend. Every
claim comes with evidence, and every gap is named.*

From a normal, human-driven browsing session (or the tool's own passive page loads) it rebuilds:
- the **API contract**: OpenAPI 3.1, AsyncAPI 3, a GraphQL SDL and `.proto` files;
- the **protocols**: GraphQL, RSC/server actions, gRPC-web/Connect, Socket.IO, SignalR, Phoenix,
  PostgREST and others;
- the **data model**: entity-relationship diagram, foreign keys, and what the ID formats reveal;
- the **services and infrastructure**: edge, gateway and origin layers, clouds and regions, tech
  stack, releases;
- the **authorization model**: an access matrix per session tier, the gate types, and the credential
  each gate keys on;
- the **business rules**: plans, prices, meters and experiments;
- the **user flows**: state machines and request dependency chains.

It also says, with measured precision, how far each claim can be trusted.

**Ten "magic moments" the plan delivers:**
1. *"Where did this ID come from?"* Every request is linked to the response that produced its
   values. Example: `GET /plans → planId → POST /checkout/session → sessionId → Stripe`.
2. A **partial GraphQL schema without introspection**. The server's own acceptance of the page's
   queries is the proof.
3. A **`.proto` recovered** from the site's own JavaScript and joined to the observed gRPC calls.
4. **Next.js server-action ids mapped to real function names**, and the server's route tree
   rebuilt.
5. **The database shows through**: PostgREST/Supabase/Firestore queries reveal tables, columns and
   foreign keys. IDs reveal creation times, shards and workers. Record counts are estimated with
   honest error bars.
6. **"Behind CloudFront in Frankfurt, origin on AWS eu-central-1, Envoy mesh, Rails 7"**, decoded
   from headers, IP ranges, timings and ETag formats.
7. **Access matrix**: for each endpoint, guest gets 401, free gets a soft-deny, subscriber gets 200
   with field `fullText`. "Client-side-only gate" is detected when the API returns the content
   while the UI shows a wall.
8. **Experiments currently running**, with their traffic splits and targeting attributes, read from
   flag payloads the page already loaded.
9. **Part 0, "Decoded Backend"**: a written explanation of how the backend works, where each
   sentence cites evidence. **Backend Atlas**: an interactive offline map of the whole backend.
10. **"How much to trust this"**: each label shows its precision as measured on the Decoder Bench.

**Ground rules from v2 that stay unchanged and are now enforced harder:**
- Observe-only.
- Evidence or NOT DETERMINED.
- Nothing sensitive at rest.
- Zero runtime npm dependencies (one possible exception is decision D2).
- Must run on the 2015 MacBook Air.

New in v3:
- **Decode before redact; persist only shapes.** Raw bodies, frames and URLs live in a per-pass,
  memory-only *raw tier*. Decoders run in workers on raw bytes and emit only value-free records:
  types, key paths, formats, lengths, counts and per-run keyed fingerprints. The journal stores
  those records, so replay stays deterministic.
- **One value-publication policy** (`src/redact/publish.js`) decides every value that may appear
  in any artifact. The default is no value. Examples are always synthesized.
- **Calibrated labels.** CONFIRMED / INFERRED / UNKNOWN / CONTRADICTED is the single vocabulary
  across findings and claims. A rule may emit CONFIRMED only if its measured bench precision has a
  Wilson-95% lower bound of 0.95 or more. Otherwise it is capped at INFERRED.
- **Scope lock.** Decoding covers only the authorized registrable domain plus hosts you declare.
  Third-party APIs (Stripe, Auth0, analytics) get integration-level facts only, labelled OUT OF
  SCOPE.

Permanently out of scope (unchanged, with these additions): introspection queries; "did you mean"
probing; sending APQ hashes; replaying requests across sessions (Autorize-style); using harvested
public keys (Supabase anon, Firebase, Algolia, LaunchDarkly) against vendor APIs; decrypting
ViewState, encrypted bound args or `encryptedFeatures`; deserializing Java, PHP, pickle or Marshal
data; Hashids decoding; CAPTCHA or bot-detection evasion; any tool-driven clicking or typing
outside `test/`.

---

## 1. Milestones

Every capability is tagged **[Core]** (v3.0), **[Ext]** (v3.x) or **[Moon]** (research-grade). Each
milestone ships on its own, with all tests green, as one commit. Line counts are estimates that
include tests.

### M0 — Safety & honesty sprint (M, ~1,600 lines) — fixes about 50 confirmed defects
The decoders would multiply today's holes, so these come first. Each item below was confirmed by
reading the code, and most were reproduced in scratch.

**Sensitive data reaching disk [Core]**
1. **Unkeyed SHA-256/384 of every body** (`workers/tasks.js:29-36`, `engine/pass.js:305`,
   `collectors/network.js:154`, `report/formats.js:87`) works as a dictionary oracle: an email in a
   `/me` body was recovered in 22 ms. Fix: keep unkeyed hashes only for script, stylesheet, font,
   image, wasm and manifest. Use keyed HMACs for every other body.
2. **Chromium issue reports** carry raw cookie values (`Audits.issueAdded.rawCookieLine`). Browser
   log and console text keeps raw URLs and emails. Fix: a per-CDP-event field allowlist replaces
   `deepRedact`; unknown fields are dropped and counted. Add one `redactFreeText()`.
3. **DOM text from logged-in pages**: headings, account-menu link text ("Hi, Name ▾") and the
   title (`collectors/inpage/domscan.js:45-52,153-165`; `report/txt.js:196,210-211`). Fix: counts
   and shapes only. h1 and title become an opt-in, printed but never journaled.
4. **Blobstore**: inline source maps hide base64 secrets, and JSONP or user-data JS is stored
   verbatim. Fix: admission rules and scrubbing of `data:` maps.
5. **Raw netlog** with full URLs stays in the scan folder after a crash (`engine/backstop.js:155-193`).
   Fix: drop it (see decision D8).
6. **Screenshots** on session passes keep headlines legible (`engine/profiles.js:23,28`). Fix:
   off by default (decision D7).
7. **URL redaction gaps** (`redact/mask.js:30,43-58`). These survive verbatim today: emails under
   20 characters, @handles, card and phone numbers, free-text search, GraphQL GET `variables`,
   12-character reset tokens, 17–20 digit snowflakes, short `cus_…` IDs, and `user_id=` values.
   Fix: typed placeholders (`{int}`, `{snowflake}`, `{prefixed:cus}`, `{email}`). JSON query values
   go through a structure-preserving walk.
8. **WS/SSE keys skip `safeKey`** (`pass.js:157-160,363,366`), and ID-keyed maps put user IDs in
   the journal. Fix: `safeKey` plus map-key collapse.
9. `maskValue` shows the first 4 characters of short secrets. The leak guard has no PII tier. Fix:
   `guardPii()` reuses the existing `content/pii.js` detectors.

**Correctness and honesty [Core]**
10. **Dangling `else`** (`pass.js:350-352`) runs `getRequestPostData` once per non-auth header. It
    never runs when the only headers are auth headers, and it re-scans each body N times.
11. **ReDoS**: `URL_SECRET_HINT` (`pass.js:46`) is quadratic and takes 10.7 s on a 400 KB
    `data:` URL, which freezes the main process.
12. **Login check only on the first session** (`analyzers/session-verdict.js:17`). A logged-out
    2nd or 3rd session feeds tier comparisons as if it were authenticated.
13. **Overclaimed CONFIRMED**: paywall C4/C5 ("server-side enforced / no leak") ignore body caps.
    Frontend framework hits are CONFIRMED from one weak or page-reported signal (`summary.js:54`).
    "None found" or "no … observed" is printed without checking that capture ran (`txt.js:441,507`,
    `static-section.js:16`). Caps stored as `arr.dropped` disappear in JSON.
14. **Checks that can never fire**: UUIDv1 and ObjectId posture checks, and `diff.js` `{uuid}`/`{hex}`
    templates, run on URLs that are already redacted (`posture/checks.js:305-310`, `model/diff.js:17`).
    Disclosure-header findings print `[REDACTED:len=N]`, because ingest redacted the value first
    (`posture/headers.js:107-117` vs `redact/ingest.js:24-45`).
15. **False positives**: date paths (`/2024/11/29/story`) are flagged as IDOR candidates
    (`checks.js:309-311`). `cdnjs.cloudflare.com` is classed as "Cloudflare" (`derive.js:46`,
    `domscan.js:140`).
16. **Endpoint view**: the endpoint map and summary use the primary pass only (`evidence.js:172`,
    `txt.js:62`, `summary.js:32`). There are four endpoint normalizers that disagree. `txt.js:396-417`
    duplicates `derive` and never prints backstop-only endpoints. `diff.js:54` truncates at 100
    without saying so.
17. **Robustness**:
    - the journal stream has no error handler, so a full disk crashes the app;
    - `runPass` has no `try/finally`, which leaks windows, debugger and listeners;
    - child targets stay paused if journaling throws;
    - events after the journal closes are dropped silently.
18. **Tool requests**:
    - source maps are fetched with live session cookies;
    - tool fetches follow redirects off-site;
    - robots.txt returning 5xx means "crawl everything", against RFC 9309;
    - the crawl deny-list misses buy, confirm and token links;
    - lazy chunks ignore `Retry-After`;
    - opt-ins stay on across launches;
    - a failed salt decrypt is still reported as "stable".
19. **Probe safety**: `vendor-probe.js:14` `typeof window[g]` runs page getters. Fix: read property
    descriptors instead.
20. **Ingest fidelity**:
    - `response.timing` is deleted, so the HAR has fake timings (`ingest.js:140`, `formats.js:88`);
    - SRI and sha256 are computed over a UTF-8 re-encoding, not the wire bytes (`pass.js:287`);
    - the backstop matches by URL set, so "CDP saw X of Y" overstates coverage, and its 5000 cap
      drops entries silently;
    - the base64 flag on binary POST data is ignored;
    - the body budget is first-come first-served, so late API bodies are lost.

**Test infrastructure [Core]**
21. Two unit files `require("electron")` at import (`engine/crawl.js:13`, `engine/metadata.js:10`,
    `sourcemaps.js:9`), which hides 11 tests. CI covers this up by installing Electron in the unit
    job. Fix:
    - move the pure parsers into their own modules;
    - add a no-electron loader guard;
    - drop `npm ci` from the unit job.
22. `compareGolden` auto-creates a missing golden and passes (`test/lib/golden.js:33`), and e2e
    skips silently when Electron is missing. Fix: both must fail in CI.
23. **Canary sweep**: plant 12 canary types (email, short email, @handle, name, Luhn card, IBAN,
    phone, UUIDv7, ObjectId, fake JWT, search text, article shingles) in every channel. Assert they
    are absent from every file under userData, the IPC stream and stdout, in 12 encodings (raw,
    URL, base64/url, hex, JSON, `\u`, HTML entity, digits-only, shingles).
24. **Coverage gate**: `--experimental-test-coverage` with thresholds (lines/branches/functions
    88/54/68, ratcheting up), plus a "loads every pure module" test. Today 21 files (2,636 lines)
    are never loaded by unit tests.
25. Docs drift: README says unit tests need no Electron; the v2 plan still reads "DRAFT", cites six
    reports (five exist) and promises DOMSnapshot, which was never built.

### M1 — Platform: Electron 28.3.3 → 43.8.x (M, ~700 lines)
- **Why now.** Electron 28 (Chromium 120) has been end-of-life since 2024-06-11, and `npm audit`
  lists 45 advisories, including a use-after-free in offscreen painting, which the scanner uses.
  43.x (Chromium 150, Node 24) is the **last line that runs on macOS 12 Monterey**, and it gets
  security fixes only until **2027-01-05**. See decision D1 for what happens after that.
- **Migration.** About 6 call sites change. Add a **CDP capability probe** at startup that records
  each feature used and its availability in the bundle. Rebaseline the goldens. Replace the two
  deprecated CDP calls.
- **Capture upgrades this unlocks:**
  - durable messages (bodies survive navigations);
  - per-profile buffer sizing (today 24/4 MB against Chromium's 200/20 MB default);
  - binary API bodies (protobuf, gRPC-web, msgpack, CBOR) and binary WS frames;
  - `Network.streamResourceContent` for SSE, RSC Flight, NDJSON, multipart, grpc-web and LLM
    token streams, read chunk by chunk without interception;
  - initiator stacks (top frames; async depth 8 in deep) that map each endpoint to the code that
    called it.
- **Netlog.** Removed. Coverage now comes from a per-request ledger of CDP vs `webRequest`, with
  the fixture server log as ground truth in tests.

### M2 — Architecture spine (L, ~2,600 lines)
Every decoder plugs into this. It merges what reports 01, 02, 03, 05, 07, 08 and 10 each proposed
in some form.
1. **Explicit pass roles + `pass.js` split.** `spec.role = {state, sessionId, kind:
   primary|compare|crawl|rescan|leak|record}` replaces label regexes. `pass.js` (871 lines) splits
   into `targets` (attach, resume first), `ingest`, `bodies` (queue, sha256 memo), `probes`
   (registry), `record` and `teardown` (`finally`).
2. **Ephemeral raw tier.** Per pass and memory-only; never journaled; zero-filled at pass end.
   Caps are 16/48/96 MB (quick/standard/deep); a binary body is capped at 512 KB; JS at 12 MB and
   WASM at 20 MB. The body budget is split 60% API and 40% code. ArrayBuffers are handed to
   workers by transfer.
3. **Decoder contract.** A pure plugin `{id, version, sniff(meta, head), decode(input, ctx, budget)
   → {records, state, stats}}`. It runs in a deterministic op budget (2e6 ops, depth cap) and
   outputs value-free records only. Every cap is journaled as `rs.dropped`. The worker stays
   stateless, so pool size 2, the inline fallback and replay all produce the same results.
4. **Shape digest** (`src/protocols/shapes.js`). One capped walk per JSON, hydration, WS/SSE or
   cache body emits key paths, type unions, presence, nullability, format classes, length and
   log-magnitude buckets, enum candidates, and per-run fingerprints of ID-like values. Map-key
   collapse and the >2^53 integer guard are built in. Reports 01, 02, 03 and 05 all consume it.
5. **Canonical identity** (`src/model/ids.js`). One endpoint normalizer and templater replaces the
   four existing ones: method, host, path template, plus operation (GraphQL name, RPC method,
   procedure). Templating is **schema-gated**: a path position becomes a parameter only if its
   values look like IDs or their responses share one shape. A cardinality-only rule merged 300
   resources into one endpoint and swallowed `/products/new`.
6. **Value-publication policy** (`src/redact/publish.js`). Examples are synthesized. Enum literals
   need to be code-attested, or seen in ≥3 records across ≥2 contexts, at most 12 distinct, with
   no PII-named field. Times decoded from IDs are published as month buckets only when n ≥ 5, and
   the user's own account ID is never decoded. Cursors publish structure only. Public code
   identifiers are published verbatim. Business facts are published only when seen by a guest or
   shown on the page.
7. **Backend Knowledge Graph `rs.bkg/1`.**
   - Nodes: Service, Host, Endpoint, Operation, Schema, Field, Entity, Relation, AuthScheme,
     Cookie, Role/State, Plan, Flag, Flow/Step, Vendor, Technology, Region, Release, Finding,
     Evidence.
   - Decoders write **claims** (node or edge, signal, evidence ref, for or against). They never
     set labels themselves.
   - **Fusion** uses subjective logic (b = r/(r+s+2), u = 2/(r+s+2)) weighted per signal class.
     The **label gate** then reads the calibration file (M11).
   - CONTRADICTED is kept with both sides. A semantic diff across scans drives the change radar.
8. **Analyzer DAG.** Each analyzer declares its inputs and outputs. The DAG is topologically
   sorted and rejects cycles and duplicate producers. Facts are frozen once written, and each
   analyzer sees a read-only view. `toLegacyData` is removed, and the renderers become templates
   over facts. That shrinks `txt.js` (763 lines) to layout code.
9. **`rs.bundle/2`** with `migrate1to2()`, so baselines keep diffing:
   - per-pass evidence shards;
   - `summary.json`, so the history view stops parsing 50 bundles on the main thread;
   - a `contradicted` confidence;
   - a coverage ledger (caps, drops, late events, unknown fields);
   - a tool-request ledger (credential mode, redirects, bytes).
10. **Performance.**
    - sha256 memo for body and JS analysis: 2–4× less worker time;
    - pool size `min(2, cpus-1)` with priorities, plus a lazily started parse worker;
    - async gzip;
    - analyzers and renderers in a worker;
    - targets on the Air: under 40 µs of main-thread CPU per CDP event, and the UI never blocked
      for more than 100 ms.

### M3 — API contract decoder (L, ~2,800 lines) [report 01]
- **[Core]** Typed URL shapes (`rs.urlShape`) built from the raw URL: segment type, length and
  per-run fingerprint.
- **[Core]** Path templating:
  - priors from JS templates;
  - typed segments settle themselves;
  - trie merge with a variance test;
  - parameters named by value provenance (`{slug}` and `{username}` match the spec exactly, 3 of 3;
    naming from the neighbouring segment got 0 of 3).
- **[Core]** Request and response JSON Schema per status code, from the shape digest: unions,
  required vs optional, nullability, formats, maps, recursion and discriminators.
- **[Core]** Operation identity and API-style classifier: REST, JSON:API, HAL, OData, GraphQL,
  JSON-RPC, tRPC, gRPC-web, Connect, PostgREST, Firestore and framework envelopes.
- **[Core]** Contract metadata per operation:
  - auth scheme (CONFIRMED when guest gets 401 and a session gets 200);
  - pagination style, with cursor structure decoded in memory;
  - RateLimit, ETag, Idempotency-Key, version, Deprecation and Sunset headers;
  - error envelope (RFC 9457 and others).
- **[Core]** Merge of static and network endpoints:
  - base URLs and axios instances joined to their calls;
  - "in code, never called" vs "called";
  - fixes the `static.js:55` base-path mismatch.
- **[Core]** Exports: OpenAPI 3.1 with `x-rs-confidence`, `x-rs-evidence`, `x-rs-observed` (no
  values) and `links`; Postman 2.1; `.d.ts`; "API Atlas" report section.
- **[Ext]** OpenAPI 3.2 (SSE); an off-by-default, value-free "LLM pack" export.

### M4 — Protocol decoders (XL, ~5,000 lines) [report 02]
Pure plugins in `src/protocols/`, with a sniffer whose combined score is 1 − Π(1 − wᵢ).
CONFIRMED requires a structural parse plus one independent signal.
- **[Core] GraphQL.**
  - Our own lexer, parser and printer, covering traffic, batches, APQ, `@defer` multipart and
    graphql-ws.
  - Bundle documents: strings, AST object literals, Relay, codegen and persisted manifests.
  - Hydration caches.
  - APQ binding by re-hashing candidates (CONFIRMED on a hit).
  - Partial SDL: a field is CONFIRMED when the page sent the document and the server answered with
    no `errors`. Hasura and PostGraphile naming map to tables.
- **[Core] Next.js App Router.**
  - RSC Flight row parser;
  - router state tree (file-system routes and dynamic param names);
  - `Next-Action` ids mapped to function names via `createServerReference(…, "name")`;
  - `x-action-revalidated` effects.
- **[Core] Real-time capability map → AsyncAPI 3.0.**
  - Protocols: Socket.IO/Engine.IO, SignalR (JSON and MessagePack), Phoenix, Supabase, LiveView,
    ActionCable/Turbo, graphql-ws, STOMP, MQTT, DDP, Pusher/Reverb, Firebase RTDB, Firestore
    WebChannel, AppSync and Convex.
  - Topics are templated.
  - Client-sent names are server handlers; server-sent names are push events.
- **[Core] BaaS query grammars.**
  - PostgREST/Supabase: `select=`, embeds, `!fk`, `rpc/`, `Content-Range`, SQLSTATE codes.
  - Also Hasura, Firestore, OData `$metadata` (only if the page fetched it), JSON:API, Strapi,
    Directus, PocketBase, Parse, tRPC+superjson, JSON-RPC/Odoo, Algolia, Typesense and
    Meilisearch.
- **[Core] AI-backend streams.** OpenAI chat and Responses, Anthropic, Gemini, Vercel AI SDK v4/v5
  and LangGraph. Output: provider, model ids, tool catalog with argument key shapes, and usage
  distributions. Text is counted, never kept.
- **[Ext] gRPC-web, Connect and Twirp.**
  - Framing, trailers and compression (`maxOutputLength` guard).
  - `.proto` recovered from protobuf-es `fileDesc`, connect-es, ts-proto, google-protobuf,
    protobuf.js and grpc-web codegen.
  - A schema-less wire decoder with type inference across samples (INFERRED only).
- **[Ext] Sibling frameworks**: React Router/Remix, SvelteKit, Nuxt, Astro, Inertia (plus the
  Laravel route table from Ziggy), Livewire, Hotwire, htmx, Blazor, Angular TransferState,
  Vaadin/GWT-RPC.
- **[Ext] Legacy and binary.**
  - ViewState and JSF structure parsers (type names; "client state unencrypted" as an info
    finding; never key-testing);
  - value-format sniffer for Java, PHP, pickle, Marshal, Data Protection, Laravel and Flask;
  - MessagePack, CBOR, BSON, Avro (schema CONFIRMED), Thrift, Hessian;
  - FlatBuffers and Cap'n Proto: detection only.
- **[Moon]** Known-schema fingerprinting ("backend = Shopify Storefront 2025-01", from hashed public
  SDL/OAS data); grammar induction for unknown framings; AI agent topology.

### M5 — JS code intelligence (L/XL, ~3,500 lines) [report 06]
- **[Core] A0 quick fixes**, measured on five real production frontends (804 files, 84.6 MB):
  - GraphQL on escaped text: Dagster 0 → 392 documents;
  - relative `api/` paths: MLflow 0 → 173;
  - `fetch(url, {method})` method lookback;
  - `${API_URL}` templates;
  - undisclosed per-file caps: Phoenix 101 → 410 operations;
  - deep-profile static results being dropped (`pass.js:773-780`);
  - webpack 5 chunk maps: MLflow 0 → 236 chunk URLs.
- **[Core] Vendored acorn 8.19.0 + acorn-walk 8.3.5** (decision D2). An "AST islands" stage runs in
  the parse worker: 12 MB file cap, 25 s per scan, 768 MB heap limit. acorn parsed 804 of 804
  files at 8.5 MB/s.
- **[Core] API-client decoder.**
  - Request descriptors, fetch/axios/ky/ofetch calls, constant and string folding, helper inlining,
    and wrapper inference through webpack export maps.
  - Result on Airflow: 165 of 168 paths, 165 of 165 operationIds and 95 of 95 query lists, with 1
    false positive.
  - Its OpenAPI skeleton feeds M3 as priors.
- **[Core] GraphQL schema mirror** from strings, Relay and DocumentNode. Phoenix gave 248 backend
  type names.
- **[Ext]** Bounded symbolic evaluator for bundler runtimes, which recovers the module graph.
- **[Ext]** Schema mirrors through one abstract interpreter: zod, yup, valibot, typebox, TS enums,
  RTK Query `createApi`, tRPC, Supabase, Firebase and error maps.
- **[Ext]** WASM section walk (toolchain, exports, crates: 89 ms for Airflow's Rust module).
- **[Ext]** Service-worker and Workbox manifests (precached routes).
- **[Ext]** Source maps beyond the inventory: `sourcesContent` runs through the same extractors.
- **[Ext]** Static decoding of obfuscator.io string arrays (decision D12). Control-flow
  unflattening is not built.
- **[Moon]** A library fingerprint DB for bundles without banners.

### M6 — Data model and ID forensics (L, ~2,300 lines) [report 03]
- **[Core] Entity typing.**
  - Type names come from, in order: `__typename`, JSON:API `type`, `@type`, Stripe-style
    `object`; types embedded in IDs (Relay, Shopify gid, GitHub node IDs); shared identity; key-set
    similarity (MinHash/Jaccard); the endpoint path.
  - Paging envelopes are unwrapped, and `/me` endpoints are renamed by foreign-key votes.
- **[Core] Foreign keys and cardinality.** Foreign keys come from fingerprint overlap combined with
  name, format and support. Cardinality comes from distinct parents per child. Output: a Mermaid
  ER diagram and DBML, with a confidence per relation.
- **[Core] ID decoder catalog** (about 20 formats): UUID v1/v6/v7, sequential GUID, ULID, TypeID,
  KSUID, ObjectId, Snowflake variants, Firebase push, cuid, Relay, GitHub old and new node IDs,
  Shopify gid, Spanner, Elasticsearch scroll. Plus a vendored prefix catalog.
- **[Core] Epoch and shift solver.** From (ID, `created_at`) pairs it recovers bit layout, time unit
  and custom epoch to about 10 ms. The residuals reveal clock skew and the server timezone.
- **[Core] DB/ORM fingerprints** from timestamp grammar, bigint and decimal sent as strings,
  version keys, naming conventions, cursor formats and constraint names in error texts.
- **[Ext] Volume estimation.** German tank estimate with an exact confidence interval, refused when
  a uniformity test fails; auto-increment step detection; inserts per day. Opt-in (decision D5).
- **[Ext]** Semantic field typing (money+currency, locale, geo, contact) and enum lifecycles.

### M7 — Infrastructure, topology and stack (L, ~3,300 lines) [report 04]
- **[Core] Ingest-time edge and trace header decoder.** It keeps only the decoded facts:
  - vendor and POP from cf-ray, x-amz-cf-pop, x-served-by, x-vercel-id and fly-request-id;
  - the epoch inside x-amzn-trace-id;
  - traceparent shape and Server-Timing phases;
  - Envoy and Kong latencies, x-runtime;
  - ETag format (nginx/Apache mtimes).
  Today all of these are redacted before any analyzer sees them.
- **[Core] Provider attribution.**
  - `remoteIPAddress`, captured today but never used, is matched against vendored, dated,
    checksummed IP ranges (AWS region and service, GCP, Azure, Cloudflare, Fastly and others) plus
    a PDDL ASN subset.
  - Certificate issuer, hostname patterns and HTTP/2 connection sharing are the second signal
    classes.
  - A maintainer tool refreshes the data.
- **[Core] Tech-stack engine `rs.techrules/1`.**
  - Seeded from the last MIT-licensed Wappalyzer data (6.10.54, 3,588 technologies; all later
    versions and forks are GPL or private).
  - Adds behavioural signals: ETag grammar, error-body shape, date-format runtime, cookie families.
  - CONFIRMED needs two independent signal classes.
- **[Core] Service-boundary inference.**
  - Per-endpoint feature views compared by weighted Jaccard, then average-linkage clustering
    (threshold 0.55) with must-link and cannot-link rules.
  - Output: "service cards" separated into edge, gateway and origin layers.
- **[Ext] Timing decomposition.** Kept ResourceTiming separates edge, origin and upstream time. A
  speed-of-light bound narrows the origin region behind a CDN.
- **[Ext] Release forensics.** Next.js buildId, ETag mtimes, Sentry release and environment, and
  asset-hash churn give a deploy timeline and cadence across stored scans.
- **[Ext] Public-config decoder** for back-end SaaS (Firebase, Supabase, Cognito, Contentful,
  Algolia, Auth0, Clerk, LaunchDarkly, Sentry, Datadog and about 70 more). Project identifiers are
  masked plus fingerprinted by default.
- **[Ext]** Read the TLS certificate chain already received (no extra request). New opt-in: DNS
  lookups through the system resolver, off by default.

### M8 — Behavior, authorization and business logic (XL, ~5,000 lines) [report 05]
- **[Core] Value-Provenance Graph** (shared with M3).
  - Producers: body leaves, Set-Cookie, Location, storage writes and WS frames.
  - Consumers: path, query, headers, cookies, bodies and frames, after URL, base64, JWT and
    JSON-in-string decoding.
  - Labels: CONFIRMED at ≥64 bits of entropy; INFERRED for low-entropy values that match by key
    name.
  - Special patterns: CSRF double-submit vs synchronizer token; OAuth `state` round trip; cursor
    pagination; cookie mints.
  - Output: causal chains, a Mermaid flowchart, OpenAPI `links`.
- **[Core] Authorization matrix**, endpoint × state.
  - Outcomes: allow, deny, soft-deny, login-redirect, challenge (never counted as authz), error, N/R.
  - Gate types G0–G6: public, personalized, authn-gated, tier-gated, **server field redaction**,
    **client-side-only gate**, inconsistent.
  - Credential keying (INFERRED, never replayed).
  - N/R cells print UNKNOWN, and the report states the comparable-core coverage %.
- **[Core] Experiments and flags decoder.**
  - Covers LaunchDarkly evalx, Statsig initialize (djb2 names mapped back from the site's own
    bundles), GrowthBook, the Optimizely datafile and PostHog.
  - Output: running experiments, splits and targeting attribute names, diffed per state.
- **[Core] Plan, price and trial catalog**, normalized with an ISO-4217 minor-unit table.
  - Sources: Stripe, Paddle, Chargebee, Recurly, Piano, Lemon Squeezy, RevenueCat and Zuora objects,
    schema.org Offer, and DOM price cards.
  - Displayed price equal to the checkout amount → CONFIRMED; different → **CONTRADICTED**.
- **[Core] Rate-limit and bot-management posture**, detect only: IETF RateLimit draft-11,
  `X-RateLimit-*`, 429 with Retry-After; Cloudflare, AWS WAF, DataDome, HUMAN, Akamai, Kasada,
  Imperva and CAPTCHA vendors. A challenged pass gets the coverage warning "not the real page".
- **[Core] Meter-rule inference.** Limit L, step, reset window (from cookie Max-Age or reset keys)
  and client vs server counter.
- **[Ext] Tier lattice (FCA).** Classifies the access model as a plan ladder (RBAC chain), add-on
  entitlements, flag-gated or metered.
- **[Ext] Flow miner** over Record Flow and SPA navigations: directly-follows graph,
  Heuristics-Miner, k-tails (k=2), Synoptic-style invariants and alignment across sessions.
  Output: a Mermaid `stateDiagram-v2`.
- **[Ext]** Client validation mirror, error and i18n state catalogs, enum lifecycles (for example
  Stripe subscription states).
- **[Moon]** Entitlement-rule synthesis that reports *all* minimal consistent rules (version
  spaces); trust-boundary map ("server echoes a client-sent amount": a candidate, NOT TESTED).

### M9 — Synthesis, narrative, exports and scope (L, ~2,400 lines) [reports 05, 07, 09]
- **[Core] Part 0, "Decoded Backend"**, at the top of every report:
  - deterministic sentences from about 40 templates over knowledge-graph queries;
  - status maps to the verb: CONFIRMED "is", INFERRED "is likely", CONTRADICTED "declares X but",
    UNKNOWN "NOT DETERMINED: needs …";
  - each sentence's confidence is the minimum over its facts, with E-index footnotes;
  - a C4 context and container summary.
- **[Core] "How much to trust this decode"**: a trust table with label counts and the bench
  precision and Wilson interval per claim family.
- **[Core] Exports hub, value-free**:
  - OpenAPI 3.1, AsyncAPI 3.0, GraphQL SDL, `.proto`;
  - DBML and Mermaid ERD;
  - CycloneDX 1.7 SBOM of client libraries, plus a SaaS BOM of third-party services;
  - Postman 2.1, `.d.ts`, `bkg.json`.
  Each export carries `x-rs-provenance` and the banner "reconstructed, not official".
- **[Core] Authorization v2 and scope lock.**
  - Record `{registrableDomain, hosts, basis, programUrl, expires}`; the preflight enforces scope
    and expiry.
  - Cross-domain first-party API hosts are *suggested* from page-made evidence, never added
    automatically.
  - Third-party APIs get integration facts only.
- **[Core] Change radar.** A semantic knowledge-graph diff across scans: new service, field or
  endpoint; removed operation; price test; release cadence. It extends `diff.json`.
- **[Ext] Disclosure pack** (RFC 9116 and ISO 29147 template; the tool never sends it).
- **[Ext] "Ask the backend".** A deterministic query engine over the knowledge graph (an LLM layer
  is decision D9).

### M10 — Backend Atlas + app UI (L, ~2,600 lines) [reports 07, 10]
- **[Core] `atlas.html`.** One self-contained offline HTML file with the same hashed CSP as today's
  report and `textContent` only.
  - Views: service map, endpoint explorer with the access matrix, schema and ER viewer, flows,
    timeline, diff and evidence drill-down.
  - Layouts: about 4 KB of hand-written force-directed and layered code, precomputed in a worker.
    No library is vendored.
- **[Core] App UI** stays vanilla JS.
  - It loads `summary.json` first, then graph shards in pages over IPC.
  - An evidence pane resolves `E` refs to redacted journal lines (validated IPC).
  - Live "the backend is materializing" progress during scans.
- **[Core] Coverage-guided Record Flow ("observation planner").** For each UNKNOWN cell or unseen
  route it suggests "open /library as session *free*: chunk 12 calls GET /api/downloads, whose
  gate is UNKNOWN". The human clicks; the tool never does.
- **[Core]** Multi-session Record Flow: the same flow recorded once per session, then aligned. SPA
  route changes become soft steps.
- **[Ext] Digital twin.** An offline, stateless mock server built from the knowledge graph, with
  synthesized values only, plus an Atlas "Try it" variant pointed at 127.0.0.1 (decision D10).

### M11 — Decoder Bench and calibration (L, ~2,500 lines) [report 09]. Starts right after M2 and grows with every decoder
- **[Core] 11 zero-dependency bench fixtures**, each with a `rs.bench-truth/1` file:
  - Conduit-like and Petstore-like REST;
  - a crAPI-like gateway with 3 services;
  - DVGA-like GraphQL, Socket.IO, Connect/gRPC-web;
  - PocketBase-like and PostgREST/Supabase-like;
  - Next-like RSC with server actions;
  - an ID zoo with decoys;
  - a flow state machine.
- **[Core] Pure scorer.**
  - Endpoint P/R/F1. Recall is gated on **`R_exercised`** (scored against what the page actually
    called, from the fixture server log), and under-generalized templates must be 0.
  - Schema field F1 and type accuracy; entity and relation F1.
  - Service clustering ARI and V-measure; stack P/R; protocol confusion matrix.
  - ID kind accuracy, with 0 false decodes on decoys; flow GED.
- **[Core] Calibration.**
  - Per rule-signature counts in a vendored, checksummed `vendor/calibration/decoder-bench-v1.json`,
    with Beta-prior pooling.
  - CONFIRMED requires a Wilson LB ≥ 0.95 (n ≥ 73 with no errors); INFERRED must meet ECE ≤ 0.05.
  - Runtime jackknife (leave one pass out) and cross-state agreement can demote a label, never
    promote it.
- **[Core] CI ratchet.** `thresholds.json` holds the minimums: endpoint F1 ≥ 0.95, schema field F1
  ≥ 0.90, ARI ≥ 0.8, CONFIRMED precision ≥ 0.97, INFERRED ECE ≤ 0.05.
- **[Core] Recorded-journal fixtures.** Unit tests replay decoders and compare to canonical-JSON
  goldens, without Electron. HMACs are renumbered so goldens stay stable across salts.
- **[Ext]** Weekly or on-demand docker bench in GitHub Actions against local copies of crAPI,
  Petstore, VAmPI, DVGA and Juice Shop, through a tap proxy. A test-only driver clicks for the
  "human".
- **[Moon]** Procedural "backend twins": a generator that draws random backends with truth files;
  failures shrink to a minimal case.
- **[Moon]** Learn-then-Test thresholds with a finite-sample precision guarantee.
- **[Moon]** Adversarial privacy auditor (dictionary confirmation, singling out, cross-scan
  linking).
- **[Moon]** Bring-your-own-spec self-calibration: the site owner imports their real OpenAPI or SDL
  offline and gets a per-target precision.

---

## 2. How the agents' proposals were merged (one design each)
| Topic | Reports that proposed it | Decision |
|---|---|---|
| Shape digest | 01 C1, 02 shapes.js, 03 C1, 05 | One `src/protocols/shapes.js` in the body worker (M2.4) |
| Value provenance | 01 C4, 05 §3.1 | One VPG (M8), which M3 consumes for parameter names and `links` |
| Knowledge graph | 07 §3.1, 10 A3 | `rs.bkg/1` with claims plus fusion (M2.7), stored in `rs.bundle/2` |
| Endpoint identity | 01 C2, 07 §3.2, 10 A3 | `model/ids.js`, schema-gated templating (M2.5) |
| Confidence | 07 fusion, 09 calibration | Fusion computes belief; the calibration file gates the label |
| Enum and example policy | 01, 02, 03, 07, 09, 10 | 09's `publish.js` rule set (M2.6) |
| Code vendoring | 01 "no", 06 "acorn yes" | acorn only, parse worker only (D2) |
| Netlog | 08 "keep in temp", 10 "drop" | Drop once the per-request coverage ledger lands (D8) |

## 3. Sequencing and size
```
M0 safety ──► M1 Electron 43 ──► M2 spine ──┬──► M3 API ──────┐
                                            ├──► M4 protocols  │
                                            ├──► M5 JS intel   ├──► M9 synthesis ──► M10 Atlas/UI
                                            ├──► M6 data model │
                                            ├──► M7 infra      │
                                            ├──► M8 behavior ──┘
                                            └──► M11 bench (grows with each decoder; calibration closes after M8)
```
- M0 to M2 run in sequence. M3 to M8 are independent once M2 lands, and each ships with its own
  bench fixture and truth file. They can be built in parallel by agents in isolated worktrees, then
  merged one at a time.
- **Size.** Core alone is about 22k lines; Core plus Ext is about 33k lines including tests. Today
  the codebase is about 11.5k in `src/`.
- **Riskiest pieces and their guards:**
  - raw-tier memory on 8 GB: hard caps plus zero-fill;
  - a new redaction hole: canary sweep plus PII guard plus adversarial auditor;
  - Electron 43 regressions: capability probe plus the full e2e suite;
  - decoder CPU on 2 cores: op budgets, a second worker, sha256 memo;
  - overconfident labels: calibration gate plus jackknife.
- **Delivery.** One commit per milestone on `claude/stoic-cerf-kpks82`, pushed after each. No pull
  request unless you ask. For the parallel decoder milestones, each worktree's commit is reviewed
  and merged in order.

---

## 4. Decisions needed from you (recommendation first)
1. **D1 Engine** (most urgent: support ends on 2027-01-05).
   - **Recommended:** upgrade to Electron 43.8.x now (M1). Before January, pick one of: (a) Linux on
     the Air, (b) OpenCore Legacy Patcher with macOS 13+, then move to Electron 45+, or (c) stay on
     43 with an "unpatched engine" banner in the UI and every report.
   - Never stay on 28.
2. **D2 Vendor acorn 8.19.0 + acorn-walk 8.3.5** (MIT, about 263 KB, no dependencies; loaded only
   in the parse worker). **Recommended: yes.** Without it, M5's API-client, schema-mirror and
   module-graph work stays regex-grade.
3. **D3 Vendored data files**, all pinned and checksummed:
   - MIT Wappalyzer 6.10.54 data (about 0.9 MB, stale since 2023) plus our own rules;
   - cloud IP ranges, with a maintainer refresh tool;
   - an iptoasn PDDL subset (under 1 MB);
   - an ID-prefix catalog, ISO 4217/3166 lists, the calibration file.

   **Recommended: yes.** Not included: the IEEE OUI registry, mermaid.js, dagre.
4. **D4 Fingerprint key.** **Recommended:** per-run and memory-only. Cross-scan record linking is
   off; if you want it, it uses a separate derived key and the report says "pseudonymous tracking
   ON".
5. **D5 Publication policy** as in M2.6. **Recommended: yes.** Two parts are opt-in: day-level
   times for public content, and the volume or growth estimate, which is business-sensitive.
6. **D6 Raw tier and binary capture on by default**, in memory only. Caps: 16/48/96 MB, 512 KB per
   binary body, JS 12 MB, WASM 20 MB, 60/40 API/code budget. **Recommended: yes.**
7. **D7 Screenshots** of session passes: **Recommended: off by default.** When on, 160 px and
   blurred.
8. **D8** **Recommended:** source maps are fetched without cookies by default ("with session" is an
   opt-in), and the netlog is dropped.
9. **D9 LLM layer.** **Recommended: off in v3.0**; deterministic engine only. A later opt-in would:
   send only the redacted knowledge graph, show a preview and ask approval per send, replace host
   names with placeholders, and run a citation validator. A local model is likely not viable on
   Monterey (unverified).
10. **D10 Opt-ins.**
    - DNS lookups through the system resolver: offer it, off by default.
    - Certificate Transparency (crt.sh): **recommended no.**
    - "Schema discovery" fetches (`$metadata`, `blazor.boot.json`): **no.**
    - Synthetic hover or scroll: **no.**
    - Digital twin with Atlas "Try it" on 127.0.0.1: **yes, as an opt-in later.**
11. **D11 Bench.**
    - Vendor the trimmed RealWorld (MIT) and Petstore (Apache-2.0) specs as test data;
    - run the docker bench weekly in GitHub Actions;
    - allow a test-only click driver confined to `test/`, plus a lint rule that `src/` never imports
      it;
    - make coverage thresholds a hard CI gate.

    **Recommended: yes to all.**
12. **D12 Static decoding of obfuscator.io string arrays. Recommended: yes.** Control-flow
    unflattening: no. Hashids: detect only.
13. **D13 Schema break to `rs.bundle/2`** with migration. Typed ID placeholders break diff
    baselines once, and the migration maps `{n}` to `{int}`. **Recommended: yes.**
14. **D14 Local cache reads.** Full reads of IndexedDB and localStorage caches under known keys:
    on, since they are local and passive. Calling page functions such as `cache.extract()`: off.
    **Recommended as stated.**
15. **D15 Branding.** "Magic Backend Decoder". Window and report title: "Decoded Backend — <host>".
    Avoid "full backend", "source code" and "internals" in UI copy. **Recommended: yes.**
16. **D16 Scope.** **Recommended:** build **Core + Ext** (M0–M11), and keep [Moon] items as
    follow-ups once the bench and calibration exist. Alternatives: Core only (about 22k lines, the
    fastest route to a calibrated decoder), or everything including moonshots.

## 5. Verification status
Each report ends with a verification log listing what was run, read or fetched, and what is
marked (unverified). Main open items:
- speed on the 2015 Air (all timings are from this container; estimated 3–5× slower there);
- some vendor payload shapes (Paddle, Chargebee, Split and others);
- Sonyflake and CockroachDB ID layouts;
- the eviction behaviour of durable bodies;
- a few framework formats (Relay artifacts, Livewire synthesizers, LiveView sessions);
- the exact UK Computer Misuse Act reform status.

These sites were blocked from this sandbox, so their facts came through mirrors or search
snippets: electronjs.org, arxiv.org, ietf.org, w3techs.com, eur-lex.europa.eu, crt.sh.

---

## 6. Refocus: paywall and access-gate mapping (v4)

The product now has one mission: given one URL behind a paywall, explain the
gate completely - what is gated, who may pass, which decision lets them pass
and where it is made, what the client receives and what the user sees, when
the wall appears, and how access is restored through the site's legitimate
paid path - and report uncertainty instead of guessing. The v3 decoders stay
and feed it; their output moved under "Expert detail". Decisions D1-D16 still
hold except where D17-D21 change them.

### Decisions (operator's answers)
- **D17 One paste box.** A login-looking URL (login, signin, auth, sso, ...)
  opens the login window; anything else is mapped; one click switches the
  guess.
- **D18 The per-site authorization covers every extra check, automatically:**
  the no-JavaScript load, **the load announcing Google's crawler (kept at the
  operator's explicit choice)**, the page's advertised alternates, lazy code
  chunks and source maps (cookie-less), robots.txt / well-known files, and the
  meter probe (up to 8 sibling articles, robots.txt honoured). Each is listed
  in the report with its outcome.
- **D19 Authorization scope:** the registrable domain, remembered 90 days,
  revocable, stored in `<userData>/reverse-scanner/authorizations.json` (no
  secret in it).
- **D20 Off-mission analysis** (header grade, secrets, PCI tables, SBOM,
  OpenAPI / Postman exports, Atlas, twin, disclosure draft) keeps running and
  writing its files, but leaves the UI and sits under "Expert detail".
- **D21 Record Flow** leaves the main screen; the report offers it as the
  next step when page loads alone cannot show how access comes back. The
  charge guard is always on and cannot be switched off from the app.

### Gate model (`src/analyzers/gate/`)
- Nine gate types voted from field names, error classes (closed vocabulary,
  classified in the body worker: the string never leaves it), request fields,
  address segments and the page's offers.
- Enforcement verdict precedence: risk control > variance > server-side
  denial > UI-only > server-issued decision > client-side entitlement > NOT
  DETERMINED. UI-only wins over a decision when the full content already
  reached the browser; the decision is still recorded in lifecycle stage 4.
- Labels: CONFIRMED needs two independent signals (different responses,
  passes, page vs network, or code), at least one direct; estimates without a
  full-text reference are capped at INFERRED; NOT DETERMINED carries the
  reason and what would settle it.
- Lifecycle: entry, identity, request, decision (producer, where, inputs and
  outputs as field names), outcome, wall UI (timing relative to the decision),
  upgrade path (never executed), restored access.

### Automatic plan (`src/engine/adaptive.js`)
Deep capture with adaptive loads: guests until the wall appears and stays,
while a counter moves, until a coming-and-going wall shows its pattern, or
through up to 8 sibling articles when reloads never move the meter (cap 12);
saved logins 2 loads, expired ones reported; Retry-After honoured once (<= 30
s) then stop; a bot challenge stops the scan.

### Zero-configuration app
One paste box; Enter opens the login window, saves the login (value-free
login check, "Save anyway?" when unsure, named after the site), asks the
one-time site authorization, or maps the page. Seven progress stages, a plain
answer card, one next action. No modes, profiles, toggles or options; the
internals are reachable for tests through `RS_*` variables only.

### Milestones (all committed and pushed on `claude/paywall-mapping-zero-config-ajnk3m`)
| # | Milestone | Acceptance |
|---|---|---|
| 1 | Gate model | one unit test per rule (gate-rules, 24) |
| 2 | Gate bench: 10 fixtures, 24 scenarios | verdict accuracy >= 0.95 per type, no wrong CONFIRMED, no leak |
| 3 | Automatic plan | e2e: 429 back-off, long 503 stop, expired login, bot challenge stop; unit tests for the policy |
| 4 | Site logins + per-site authorization | unit tests (matching, naming, 90 days, login check, store) |
| 5 | Zero-config UI | scripted UX e2e (paste, log in, Enter, paste, Enter); no settings control on screen |
| 6 | Report: answer first | plain-language unit test on the front part and every answer card; goldens reviewed |
| 7 | Docs + final run | this section |

### Measured results
Final run on this branch (Linux container, 4 cores, Electron 43 under xvfb):

| Suite | Result |
|---|---|
| Unit (`npm run test:unit`) | 368 / 368 pass (baseline 310); coverage gate lines 94 % / branches 72 % / functions 84 % (thresholds 87 / 56 / 68) |
| End to end (`npm run test:e2e`) | 42 / 42 pass in 5 min 28 s (baseline 39), incl. the scripted UX flow and the adaptive-plan tests |
| Gate bench (24 scenarios, automatic plan) | enforcement-verdict accuracy 1.00 for every gate type (metered article 7/7, credit 2/2, plan feature 2/2, AI model 2/2, workspace role 2/2, seat 1/1, trial expiry 2/2, API quota 2/2, usage quota 1/1, variance 1/1, risk control 2/2); type accuracy 1.00; walled / entitled states 1.00; meter limits 1.00; wrong CONFIRMED 0; planted values found in any output 0; 23 CONFIRMED and 1 INFERRED (the wall met on another article); median 31 s per scenario |
| Original 14 decoder fixtures | all ratchets pass; `bench-procgen` failed intermittently (3 under-generalized `/search/api/v2/shards/{id}` templates) in 2 of 3 full runs and passed in 10 of 10 shorter runs - a pre-existing timing sensitivity, not yet explained (see known limits) |
| Full bench wall time | about 12 min (baseline 1 min 17 s: 24 more scans, each on the deepest plan with the extra checks) |

Known limits:
- Gate signals come from names (fields, error codes, paths, offers): sites with
  minified or opaque APIs give more NOT DETERMINED answers.
- The bench is synthetic (24 scenarios, 1-7 per type): accuracy 1.00 there is
  not a calibrated precision on real sites; the calibration file has no
  gate-verdict family yet.
- Client-side entitlement never tests whether the server would also refuse
  (by design: no request the page did not make).
- Region variance is only seen through headers and assignment cookies; the app
  never changes location.
- The login check needs a visible log-out or account control; icon-only menus
  get "Save anyway?".
- `bench-procgen` flakes in long runs (above).
- Electron 43 security support ends on 2027-01-05 (D1).

Next highest-value improvement: calibrate the gate verdicts. Grow the gate bench
procedurally (as bench-procgen does for REST) to n >= 73 scenarios per verdict,
add recorded journals of consented real paywalls, and add a "gate-verdict"
family to `vendor/calibration/decoder-bench-v1.json`, so CONFIRMED is gated by
measured precision (Wilson lower bound >= 0.95) like every other claim family.

## 7. Second run: the whole paywall flow, every paywall endpoint, coverage (v4.1)

The first real scan (an app's upgrade page, with a saved login) showed what
the first version could not do: it stopped at the one page, read only part of
the site's code (served from a separate asset domain, which it treated as a
third party), could not say how much it missed, called a login redirect an
"article wall", let feature switches vote for a gate type, and listed the
crawler check as something it could not check. This section records the fix.

Decisions (operator-approved plan, 8 points):
- **D22 Follow the upgrade path on its own** (`src/engine/upgrade-walk.js`,
  `src/engine/paywall-path.js`). After the guest and login passes, from the
  page each state ended on, visit the upgrade, plan-variant, pricing,
  billing, checkout, subscription, trial, credits and seats pages the pages
  link to, as that state. GET page visits only; robots.txt; at most 15 pages
  per state and 40 in all; 2 links deep; >= 2 s apart; one back-off on
  429 / 5xx, then stop; a bot challenge stops the walk. Never followed: links
  that act (buy, pay, confirm, purchase, order, redeem, activate, claim, start
  a trial, cancel, delete, remove, log out, unsubscribe, downgrade, refund,
  apply a coupon), data addresses, files, other domains (a payment provider's
  hosted checkout is recorded as where the flow continues, never opened). The
  charge guard is on for every page the automatic plan loads.
- **D23 Click-only steps** (choosing a plan, opening the payment form) stay
  with the operator: "Walk through the upgrade yourself" (Record Flow,
  charge guard on) is always offered on the answer screen and is the next
  step on upgrade pages.
- **D24 The site's own code, completely.** A host that serves most of the
  page's scripts (>= 10 and >= 25 %, or the only code host of a page with
  none of its own) and is not a public CDN or a vendor counts as the site's
  code host, for reading only: code files, lazily loaded files and source
  maps (`src/shared/codehosts.js`). The automatic plan has its own code
  budget; each code file is read once per scan; capped lists say how many
  were dropped.
- **D25 Coverage in numbers** (`facts.gate.flow.coverage`): code files read of
  all found (by host; loaded by the pages, loaded later, source maps), upgrade
  pages visited of linked and why the rest were not, paywall endpoints called
  / code-only, limits reached, and an upper bound of what may be missed.
- **D26 Every paywall endpoint in one map** (`src/analyzers/gate/flow.js`):
  called (states, pages, statuses), code-only (never called), payment
  providers (integration facts only), each with why it counts: its address
  (checkout, payment method, subscription, billing, upgrade, plans and
  prices, trial, credits, coupon, usage limits, entitlement, seats) or the
  plan / billing / limit fields its answer carries. Feature switches
  (GrowthBook, Statsig, LaunchDarkly, flag maps) and interface text never
  count and never decide; a weak word ("feature", "product") alone does not
  tie an endpoint to the paywall.
- **D27 Honest framing of app pages.** A guest sent to the login page is the
  gate **Login required** (server-side denial for an HTTP redirect or a
  refused request; otherwise server-issued decision, INFERRED); the login
  screen's text is not article text; an upgrade / pricing / checkout page is
  reported as the upgrade path itself. The crawler-announcing load meeting a
  check is "the site checks crawlers (expected)". A page that never goes
  quiet is watched for the full settle time, not a failed capture.
- **D28 One results file.** `results.html` per scan (strict CSP, no script
  runs, nothing external, through the leak guard): answer, flow, every
  endpoint, coverage, lifecycle, could-not-check, next step, the full text
  report and the data as JSON (`rs.results/1`). "Download results" saves it
  to the Downloads folder as `<site>-paywall-map-<date>.html`.

### Measured results (second run)
Linux container, 4 cores, Electron 43 under xvfb, on this branch:

| Suite | Result |
|---|---|
| Unit | 391 / 391 pass (first run 368): code hosts, upgrade-path link rules and walk (depth, caps, back-off, challenge stop, failed page, query actions), the flow map and its text, coverage numbers, login gate, crawler check, feature switches, busy pages, the results file |
| End to end | 42 / 42 pass; the scripted UX test now also clicks "Download results" and checks the saved file, the flow list, the coverage lines and the walk-through button |
| Gate bench (25 scenarios) | verdict accuracy 1.00 for every type, now including login required (1/1); type, states and limits 1.00; wrong CONFIRMED 0; planted values in any output 0 |
| Upgrade-flow scenario | upgrade pages walked 9 / 9 (both states), paywall endpoints 12 / 12 (8 called incl. the payment provider, 4 code-only from a code file, a lazy file and a source map), requests to buy / confirm / cancel / log-out pages 0, hosted checkout recorded and not opened, the site's code 13 / 13 read from its separate asset domain |
| Original 14 decoder fixtures | all ratchets pass (bench-procgen passed in this run) |
| Full bench | 39 scans, about 15.5 min of scanning (median 28 s per scan) |
| Replay of the first real scan | the answer is now "Login required" (guest sent to the login page; the account sees the upgrade page); 7 called paywall endpoints, 11 payment-provider calls, 52 code-only paywall endpoints (the first report listed 7, from a list capped at 200); coverage 96 of 140 code files read, 44 not read because of the first run's reading limit - now named under "what couldn't be checked" |

Known limits (second run):
- Steps that need a click (choosing a plan in a dialog, opening the payment
  form) are only seen in the operator's walk-through; the walk only follows
  links (`<a href>`), not buttons that navigate by script.
- An upgrade path wider than 15 pages per state or deeper than two links is
  cut, and the cut is counted ("N linked upgrade pages were not opened").
- Code-only endpoints come from the code that was read; the "possibly
  missed" bound counts unread code files, not the requests they might name.
- The upgrade-flow fixture is one synthetic app; real sites vary more.
