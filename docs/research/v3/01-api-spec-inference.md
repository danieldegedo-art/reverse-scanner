# v3 research 01: API surface reconstruction and spec inference

Angle: work out the backend's API contract from what the browser observes. That
covers operations, path templates, parameters, request and response schemas per
status, auth, errors, pagination, API style and limits. No values are stored.
Scratch prototypes (not repo code): `/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/api-spec/proto/`
(`template.js`, `shape.js`, `eval.js`, `eval-shape.js`, `eval-prov.js`) and `.../api-spec/exp1.js`, `exp2.js`.

## 1. TL;DR

1. **Shape sketches at capture time.** The body worker already holds every raw JSON body (`src/workers/tasks.js:120-173`). Today it returns only 30 top-level keys. It should parse the body once and return a mergeable, value-free shape (types, presence counts, nullability, formats, lengths, enum candidates). Merging these gives per-operation request and response JSON Schemas for each status. This is the only possible point, because JSON is never stored (`src/store/blobstore.js:203-208`).
2. **Typed URL shapes at ingest.** Today `redactUrl` turns UUID, ObjectId, ULID, prefixed-ID and long-slug segments into `[REDACTED:len=N]` before any analyzer runs (verified). Add an `rs.urlShape` event, computed from the raw URL like `rs.urlSignals`. It records the class, length and a per-scan HMAC for each segment and query value.
3. **Template inference** in three steps: (a) templates found in the JS bundles (`/users/{EXPR}`) act as priors; (b) a typed segment class settles a segment directly; (c) otherwise siblings are merged in a trie when the variance tests pass (k≥3, fan-out ≥0.3, sub-resource veto). On a Conduit-like session the prototype scored P=1.00, with recall 1.00 over the operations that were exercised. It processes 44k observations in 155 ms. Without priors it does not merge two usernames into a template; that is the intended, honest result.
4. **HMAC value provenance.** ID-like response values are fingerprinted in memory only. They are matched to later path segments, query values and body fields. This gives exact parameter names (`{slug}`, `{username}`, `{id}`: 3 of 3, versus 0 of 3 from neighbour-segment naming, prototype), a request dependency graph and foreign-key edges between schemas. No value is stored at any point.
5. **Operation identity beyond the URL.** Operations are keyed by GraphQL operationName, JSON-RPC method, tRPC procedure, gRPC-web or Connect `/pkg.Service/Method`, Next.js `Next-Action` and similar. An API-style classifier (REST, JSON:API, HAL, OData, PostgREST, Firestore, DRF, Laravel, Spring, FastAPI and others) then drives extraction that understands each style's envelope: data, errors, links and pagination.
6. **Contract metadata.** Per operation:
   - auth scheme, and "auth required" CONFIRMED when the guest pass gets 401/403 and a session pass gets 200;
   - pagination style, with cursor decoding in memory (base64 JSON reveals keyset columns; Relay IDs reveal type names);
   - RateLimit-Policy, ETag and conditional requests, Idempotency-Key shape, version headers and Deprecation/Sunset;
   - an error envelope model (RFC 9457, GraphQL `errors[]`, custom envelopes).
7. **Artifacts.** OpenAPI 3.1 with `x-rs-confidence`, `x-rs-evidence` and `x-rs-observations`; AsyncAPI 3 for WebSocket and SSE; a Postman v2.1 collection (Bruno and Insomnia can import it); `.d.ts` types; and an "API atlas" report section. All examples are synthesized from types.
8. **Proof.** A Conduit-compatible fixture API with a ground-truth OpenAPI, measured by endpoint and field precision/recall, naming accuracy and grouping accuracy. A canary leak test greps every output file, including the `.gz` files, for seeded values. The prototype leaked 0 of 715 canaries.

## 2. What exists today

**Capture (raw values exist only here)**
- `src/engine/pass.js:341-353` (`handleEvent`) holds the raw URL (`rawUrl`) and the raw inline `postData` (≤64 KB, `maxPostDataSize`, pass.js:304). `rs.urlSignals` (pass.js:347-349) already shows the pattern: derive value-free facts from the raw URL and emit them as an `rs.*` event.
- **BUG, dangling else (pass.js:351-352).**
  `for (const hk of Object.keys(hdrs)) if (/^(authorization|...)$/i.test(hk)) {...} else if (params.request.hasPostData) fetchPostData(...)`.
  - `Network.getRequestPostData` runs once for every non-auth header: 3 calls for a request with 4 headers (verified, `exp1.js`).
  - It runs 0 times when the only header is an auth header.
  - It also runs when `postData` is already inline.
  - Each call produces a duplicate `rs.postData` event and a duplicate secret scan.
  - Fix: move the call out of the loop and run it only when `hasPostData && postData == null`.
- `pass.js:157-160` (`jsonKeys`, used for WebSocket and SSE frames) does not pass keys through `safeKey()`, unlike `topLevelKeys` (`src/shared/capture-helpers.js:51-57`). An email or ID used as a dynamic key reaches the journal; only the leak guard catches JWT-shaped keys.
- Body budget (`pass.js:271`, `src/engine/context.js:22-23`: 400 bodies / 40 MB; profiles 200/800) is first-come first-served and shared by scripts, styles and API calls. On script-heavy sites, XHR bodies that arrive late are skipped with `skippedCap`.
- `queueBody` skips 204, 304 and 3xx responses but keeps 4xx/5xx bodies. This is good: error envelopes are available.

**Redaction**
- `src/redact/ingest.js:120-127` reduces request bodies to `extractPostKeys` output: keys of the first array element, plus paths to depth 3 and at most 60 (`capture-helpers.js:14-49`). There are no types, no presence counts and no GraphQL document parsing. The `rs.postData` path (pass.js:400) loses `paths`.
- `ingest.js:24-45`: the list of header values that are kept lacks every API-contract header (`ratelimit*`, `x-ratelimit-*`, `retry-after`, `etag`, `x-total-count`, `api-version`, `deprecation`, `sunset`, `idempotency-key`, `grpc-status`, `allow`, `content-range`). All of them become `[REDACTED:len=N]` with no shape (ingest.js:85). Even a non-secret numeric limit is lost.
- `src/redact/mask.js:37-47,75`: `redactUrl` erases every non-numeric ID. Verified (`exp1.js`):

  | Path segment | Result |
  |---|---|
  | UUID | `[REDACTED:len=36]` |
  | ObjectId | `len=24` |
  | ULID | `len=26` |
  | `cus_...` | `len=22` |
  | slug `how-to-train-your-dragon-2` | `len=26` (redacted) |

  The segment's type, which is a shape and not a value, is thrown away.
- **BUG (privacy):** an email shorter than 20 characters in a path segment is kept verbatim (`/u/alice@example.com/profile`, verified). `looksTokenSegment` returns false on `s.length < 20` (mask.js:43) before it checks for an email.

**Worker and store**
- `tasks.js:120-173`: raw JSON is available in the worker, but the worker returns only `topKeys` (30 keys, tasks.js:137), PII counts and paywall text statistics.
  - JSON is parsed 2-3 times per body: `topLevelKeys`, `content.analyzeJson` (`src/analyzers/content/text.js:262`) and the PII regexes.
  - The blobstore never writes JSON (`blobstore.js:203-208`, correct). So **schema inference must happen in the worker at capture time, and the shape must be journaled in `rs.body`**. Otherwise offline replay (`network.js:146-161`) cannot rebuild it.
- Reusable pieces:
  - per-install HMAC salt (`src/analyzers/secrets/util.js:22-33`);
  - per-run in-memory key `ctx.contentKey` (`context.js:55`);
  - the `r.mem` channel for data that stays in main-process memory only (pass.js:296).

**Analysis and reporting**
- Four separate, shallow "templating" implementations exist:
  - `derive.apiEndpoints` (`src/analyzers/derive.js:139-159`) groups by method + host + redacted path with **no templating**: `/users/1` and `/users/2` are two endpoints.
  - `src/report/txt.js:398-414` re-implements the same grouping and leaves the imported `deriveApiEndpoints` (txt.js:21) unused.
  - `src/model/diff.js:14-20` `template()` (numeric, uuid, hex, `{redacted}`) is used by diff and crawl (`src/engine/crawl.js:16`).
  - `src/analyzers/static.js:42,55` maps `/\d+` to `{n}`.
- `src/analyzers/posture/checks.js:305-306` looks for UUIDv1 and ObjectId segments in **already-redacted** URLs. Those branches can never fire (dead code).
- Static endpoints (`src/analyzers/js/extractors.js:74-89`), gaps verified with `exp2.js`:
  1. A template literal that starts with an expression is dropped: `` `${API_URL}/articles/${slug}/comments` `` (endpointKind, extractors.js:32).
  2. The method is read only from the 40 characters before the literal (extractors.js:37-44), so `fetch("/graphql",{method:"POST"})` becomes `GET?`.
  3. `axios.create({baseURL:"/api/v2"})` is emitted as an endpoint with `call:true` and is never joined to `api.get("/users/...")`.
  4. Concatenation fragments become extra endpoints (`/orders`, `/members`).
  5. No query-parameter names (`params:{page, per_page}`) and no header names (`headers:{"x-api-version":...}`) are extracted.
  6. The tokenizer replaces `${userId}` with `{EXPR}` and drops the identifier (`tokenizer.js:74`). That name is valuable when the code is unminified or comes from a source map with `sourcesContent` (tasks.js:90-92 already runs extract over first-party sources).
- `static.js:55` checks "observed" against pathname only, with no host and no base path. `/users/{EXPR}` never matches observed `/api/v2/users/123`, so it is wrongly reported as static-only. A UUID-valued variable never matches either, because only `/\d+/` is normalized.
- `src/report/static-section.js:16` prints "none found" even when 0 sources were analyzed (violates constraint 2).
- What works: redaction at ingest, a worker for raw-value work, guest-vs-session passes with body hashes (`posture/checks.js:291-302`, the basis for auth inference), WebSocket and SSE channel accounting, and a HAR export without bodies (`src/report/formats.js:86-87`).

## 3. Capabilities to add (ranked by leverage)

### C1. Shape sketches at capture time (request and response JSON Schema) [L, ~600 lines]
**What it decodes.** The full data contract of every observed operation: request and response bodies per status code. That covers types, required versus optional, nullability, arrays of objects, maps, formats, enums, discriminated unions and recursive types. Seeing `Article{slug, author: Profile, tagList: string[], createdAt: date-time}` reconstructed from three page views, with nothing stored, is what makes it feel like magic.

**Data structure.** A mergeable "counting type" node: a commutative, associative monoid, so per-body sketches merge across bodies, passes and sessions (Baazizi et al. counting types; JSONoid monoids).
```
Node { n, t:{null,boolean,integer,number,string,object,array -> count},
  s?:{minLen,maxLen, fmt:{name->count}, lit: Map<literal,count> (MEMORY ONLY, cap 32 -> overflow flag)},
  num?:{nonneg,intOnly,maxDecimals},          // no min/max values at rest
  o?:{count, props: Map<key, Node+present>, keysets: Map<hash(sorted keys), count> (cap 16)},
  a?:{minItems,maxItems,item: Node}, capped?, truncated? }
```

**Algorithm.** In the worker `op:"body"`, plus a new `op:"shape"` for request bodies and frames:
1. Parse once and share the result with `topLevelKeys`, `analyzeJson` and the PII counter. Before parsing, strip anti-XSSI prefixes: `)]}'\n`, `while(1);`, `for(;;);`. Which prefix was present is itself recorded as a stack hint. Unwrap JSONP. Handle NDJSON line by line.
2. Walk the value with limits: depth ≤12, ≤200 properties per object, ≤2000 nodes per body. For arrays, sample the first 50 items and the last 10, and record the real length.
3. For each string, record the first format that matches, in this order:
   - `date-time` (RFC 3339), `date`, `uuid` (with version nibble), `email`, `uri`, `uri-reference`;
   - `x-rs-format`: `objectid`, `ulid`, `jwt`, `int-string`, `currency` (ISO 4217, 3 uppercase letters, against a vendored list), `country` (alpha-2), `locale` (BCP 47), `e164`, `hex-color`, `html` (contains tags), unix-seconds/ms for integers in the 2000–2100 range.
4. Merge rules:
   - `integer ∪ number = number`.
   - `string(int-string) ∪ integer` stays a union, flagged "stringly-typed number" (a PHP or Java serializer hint).
   - `null` sets nullable.
   - A property is **required** iff `present == parent.count` (counted genson-style intersection).
   - A property is **optional** with `x-rs-presence: "7/20"` otherwise.
5. **Map versus object.** Decide in the worker, before key names are kept, and again at merge time. Treat the object as a map if:
   - (a) there are ≥2 keys and all of them are numeric, UUID, hex, date or email (the mitmproxy2swagger rule, extended); or
   - (b) Spoth-style key churn: `count ≥3`, `keys ≥8` and mean presence `<0.2`; or
   - (c) quicktype's rule: ≥20 properties with compatible value shapes, or a name-probability score below a size-dependent limit (quicktype InferMaps: `mapSizeThreshold=20`, `stringMapSizeThreshold=50`).

   Output `additionalProperties` plus `x-rs-key-format`. **Map keys are never emitted**, because they are data.
6. **Enum literals (policy).** Emit an enum iff the lit set did not overflow, the key does not match the PII-name list, and one of these holds:
   - (i) every literal also appears as a string literal in the JS bundles (a code constant: CONFIRMED basis); or
   - (ii) quicktype's statistical rule: `n ≥ 10`, `distinct ≤ min(12, √n)`, every literal seen at least twice, every literal matches `^[A-Za-z][A-Za-z0-9_.:-]{0,31}$`, contains no run of 3+ digits and is not high-entropy.

   Otherwise emit only `x-rs-distinct: "≤32"` or `">32"`.
7. **Discriminated unions.** For candidate fields (`type`, `kind`, `__typename`, `object`, `event`, `op`, `action`, `status`), group the in-memory samples by value. The field is a discriminator if within-group key-set Jaccard is ≥0.8, between-group Jaccard is <0.6, and the discriminator's values pass the enum policy. Output `oneOf` with `discriminator.propertyName`. Without a discriminator, key sets that never overlap (L-equivalence) become `oneOf`. Otherwise use K-equivalence, which merges everything into one record.
8. **Recursion and components.** Hash each object node by its sorted keys and their types. Equal hashes across operations become one `components/schemas` entry, named from context: the singular of the parent key (`author`→`Author`, `comments[]`→`Comment`) or the operation resource. A descendant that matches an ancestor (Jaccard ≥0.9) becomes a `$ref` to it (comment trees, category trees). This is entity discovery for the data-model angle.
9. Return `{ shape, memFp }`. `shape` is value-free and journaled in `rs.body`. `memFp` holds the fingerprints for C4 and stays in memory only.

**Where shapes come from.**
- Response bodies: `tasks.js`.
- Request bodies: `pass.js:347` for inline post data and `fetchPostData`. Run `op:"shape"` in the worker, or inline (≤64 KB is under 1 ms).
- Form-urlencoded and multipart: per-field shape `{numeric-like, bool-like, empty, file(ct)}`.
- WebSocket/SSE: the first 200 text frames per channel and direction, plus the message discriminator (C5).

**Output.** Per operation and status: request and response schemas. Confidence:
- **CONFIRMED**: field seen in ≥2 bodies.
- **INFERRED**: seen in a single body. "Required" is only claimed when n ≥3; otherwise `x-rs-required: "unknown (n=1)"`.
- **CONTRADICTED**: a field typed differently across sessions (for example `price: number` for guest and `string` for a session).

**Measured (prototype `eval-shape.js`, this container).**
- 0 of 715 canaries leaked.
- `status` correctly gets `enum[archived, draft, published]` on the code-literal basis.
- `createdAt` gets `format: date-time`.
- `bio` is required and nullable; `image` is a nullable uri.
- A UUID-keyed object is correctly detected as a map.
- A 0.52 MB body: parse 1.8 ms, sampled sketch 5.2 ms. A full walk of 1100 items takes 39.7 ms, mostly HMAC.
- On a 2015 dual-core MacBook Air, expect roughly 3–5× slower (unverified estimate). That is still under 200 ms per MB, on the worker thread.

**Risks.**
- Key names can be data: apply `safeKey` and map detection before emitting.
- Over-fitting optionality on small n.
- Truncated bodies (`maxBodyBytes`) do not parse: mark `truncated`, never guess.

**Privacy.** Shapes, counts, lengths, formats and policy-approved enum literals only. No min/max values, no examples, no map keys.

**References.**
- genson: https://github.com/wolverdude/GenSON
- quicktype InferMaps / ExpandStrings: https://github.com/glideapps/quicktype
- JSONoid: https://github.com/michaelmior/jsonoid-discovery
- Baazizi et al., VLDB J 28(4) 2019: https://link.springer.com/article/10.1007/s00778-018-0532-7
- Spoth et al., "Reducing Ambiguity in JSON Schema Discovery", SIGMOD 2021: https://dl.acm.org/doi/abs/10.1145/3448016.3452801

### C2. Typed URL shapes and path-template inference [M, ~450 lines]
**What it decodes.** The real resource tree, for example `/api/articles/{slug}/comments/{id}` with each parameter's type. Collapsing 4000 profile URLs into one operation is what makes the atlas usable.

**New capture.** An `rs.urlShape` event emitted from `handleEvent` next to `rs.urlSignals`, computed from the raw URL:
```
{requestId, segs:[{i, cls, len, fp}], query:[{name, cls, len, fp, arr?}], frag?: cls}
```
- `cls` is one of: `lit` (only for segments `redactUrl` would keep), `int`, `digit`, `uuid(vN)`, `objectid`, `ulid`, `hex`, `prefixed:<prefix>` (for example `cus_`, `sub_`; the prefix is a type tag), `date`, `datetime`, `unix-ts`, `email`, `token`, `b64json`, `slug`, `word`.
- `fp` = `HMAC-SHA256(perScanKey, value)[:12]`. Kept in memory only; dropped from the journaled copy (see the user decisions).

`redactUrl` output stays unchanged, so the change is non-breaking. Fix the `mask.js:43` email bug in the same change.

**Algorithm.** Prototype in `proto/template.js`:
1. Build a trie per host group, with a token per segment. A segment whose class prior is ≥0.9 (uuid, objectid, ulid, hex, prefixed, date, int ≥2 digits, email, token) becomes the placeholder `{cls}` immediately.
2. Align a static-template trie (C3: JS `{EXPR}` templates, base-resolved) with the observed trie. If code has `{EXPR}` at a position, every non-literal sibling there merges (CONFIRMED when observed). Literals that are present in code (`/users/me`) are never merged.
3. Variance merge for the remaining literal siblings that are not in the vocabulary (`api`, `v\d+`, `me`, `new`, `edit`, `search`, `feed`, ...). Merge if all of these hold:
   - `k ≥ 3`;
   - `fanout = k / Σ max(1, terminalObs(child)) ≥ 0.3`;
   - `singletonShare(through ≤ 2) ≥ 0.5`;
   - **no sub-resource veto.** Mean pairwise Jaccard of the children's literal-kid sets below 0.3 means these are collections (`/users/login`, `/articles/feed`), not values.

   Two or more siblings that all match the slug regex merge as `{slug}`. Literal siblings of a typed placeholder that are slug-shaped or single digits merge into it.
4. Parameter naming, in priority order:
   1. C4 provenance key: `$.articles[].slug` gives `slug`.
   2. Code identifier: `${userId}` gives `userId`, from an unminified source or source map, if longer than 2 characters.
   3. Neighbour segment: `singular(prev) + "Id"`, `"Slug"` or `""` (irregular-plural table).
   4. The class name.

   Duplicate names get a suffix: `{id}`, `{id2}`.
5. Parameter schema from the class union: all int gives `integer`; all uuid gives `string, format: uuid`; mixed gives `string`.

**Measured** (`proto/eval.js`, ground truth = the 19 RealWorld/Conduit operations; P/R computed name-agnostically):

| Scenario | Inferred | P | R(all GT) | R(exercised) |
|---|---|---|---|---|
| A: 1 profile, 3 articles, no priors | 17 | 0.82 | 0.74 | 0.82 |
| C: 4 profiles, no priors | 17 | 1.00 | 0.89 | 1.00 |
| D: 1 profile, 1 article, **static priors** | 17 | 1.00 | 0.89 | 1.00 |
| F: 44,000 observations, no priors | 17 | 1.00 | 0.89 | 1.00 (155 ms) |

Missing recall (0.89) is POST /api/users (sign-up), which was never exercised. It must be reported as UNKNOWN, not as absent.

An early version without the veto merged `/api/{users,articles,profiles}`, which shows why the veto is needed. Another version without a fan-out measure based on terminal observations produced 26k templates at scale.

**Confidence.**
- **CONFIRMED**: code template and observation agree, or a typed class with ≥2 distinct fingerprints.
- **INFERRED**: a typed class with a single value, or a variance merge (record `k` and fan-out in `x-rs-evidence`).
- **UNKNOWN**: lists of single literals at a position that could be a parameter ("possible template, need more traffic").

**Replaces.** `derive.apiEndpoints`, the `txt.js` copy, `diff.template`, the `static.js` normalizer and the dead UUIDv1/ObjectId branches in `posture/checks.js:305`. One function in `src/analyzers/api/templates.js` serves all of them.

**Risk: over-merging hurts more than under-merging.** Keep every merge reversible: record the `x-rs-evidence` reason and list member counts.

**References.**
- speculator path params (number, UUID, "mixed: ≥8 chars and >2 digits"): https://github.com/openclarity/speculator
- har-to-openapi `parameterizeUrl` (uuid, date, ≥3-digit id, bool; off by default): https://github.com/jonluca/har-to-openapi
- mitmproxy2swagger (`--param-regex` default `[0-9]+`; suggestions under `x-path-templates` prefixed `ignore:`): https://github.com/alufers/mitmproxy2swagger
- Cloudflare API Discovery (`{varN}`, host variables): https://developers.cloudflare.com/api-shield/security/api-discovery/

### C3. Merging static and network endpoints (base URL, method, parameters, headers from code) [M, ~350 lines]
**What it decodes.**
- Endpoints **seen in code but never called**, each with method, path template, query-parameter names and header names.
- Endpoints **called but absent from code**. These indicate third-party SDKs, server-side rendering, or service-worker calls.

A list such as "32 operations in code, 19 exercised, 13 dormant (3 admin-tagged)" is high-value inventory.

**Algorithm (extend `extractors.js`).**
1. Accept a leading `{EXPR}`: `{EXPR}/path`, where `{EXPR}` becomes `{BASE}`. Join `ident + "/x"` concatenations in both directions. Drop fragments that are a strict suffix of an emitted join from the same literal run.
2. **Method after the literal.** Scan up to 200 characters after the literal, stopping at bracket balance, for `method:\s*["'](VERB)` inside the same call's options object.
3. **Parameters and headers.** In the same window, extract `params:\s*\{...\}` keys, `headers:\s*\{...\}` string keys and `body: JSON.stringify({...})` keys. These are names, not values.
4. **Base resolution.** Collect `baseURL:`, `prefixUrl:`, `new URL(x, BASE)` and literal-assigned constants such as `API_URL = "https://api.x.com/v2"`, along with environment keys from `config.values` (already extracted, URL-redacted). For each static template, candidate absolute templates are `base + template` over the observed hosts and bases. Pick the candidate that maximizes the number of matched observed operations. The match is a suffix match on the C2 template with `{EXPR}` treated as a wildcard. Confidence is CONFIRMED when unique, INFERRED when it is the most likely of several.
5. Keep `${ident}` names in the tokenizer (`tpl.parts` plus an `exprs[]` holding the last identifier of each substitution, ≤40 characters, `[A-Za-z_$][\w$]*`).
6. Static GraphQL documents (already extracted) are joined to observed `operationName` values (C5).

**Output.** `x-rs-seen-in: ["code","network"]`, plus `x-rs-dormant: true` for operations seen only in code. Dormant operations are never requested (constraint 1).

**Risk.** String literals that are not endpoints: keep `kind` and the `call` flag, and require a call context for "operation" status. Everything else is listed as "path-like strings".

### C4. HMAC value provenance: parameter names, dependency graph, foreign keys [M, ~300 lines]
**What it decodes.**
- *Where the client got each ID*: `DELETE /api/articles/{slug}/comments/{id}`, where `id` comes from `$.comments[].id` of `GET .../comments`.
- *Which entity references which*: the fingerprint of `order.customer_id` equals the fingerprint of `customer.id`, so Order.customer_id is a foreign key to Customer.id.
- *Cross-session identity*: the same `user.id` is seen in `/me` and in `/teams/{id}/members[]`.

This reconstructs the call graph that Integuru builds with an LLM over raw HAR values. Here it is done deterministically and without keeping values.

**Algorithm.**
1. In the worker sketch, for each scalar that is ID-like (integer ≥ 2 digits; string 2–80 characters with no whitespace and an ID-like or slug class), push `(HMAC12(perScanKey, canonical(v)), endpointKey + jsonPath)` into `memFp`. Canonicalization: `String(number)`, so `"1002"` and `1002` are equal (verified in the prototype).
2. Main process: keep `Map<fp, Set<source>>` per scan, capped at 50k entries with LRU (about 4 MB). Observed request values (path segments and query values from `rs.urlShape`, request-body leaves from C1) are looked up.
3. Edge `A.response.$.p → B.param q` with support count. Name parameter q from the leaf key of p.
4. FK edges: two JSON paths in different schemas sharing ≥2 fingerprints, or 1 fingerprint plus a name match (`*_id`/`*Id` versus `id`).
5. Confidence: CONFIRMED when ≥2 distinct values link, INFERRED for a single link, and never claimed for values with small domains (booleans, integers <10, enum literals).

**Prototype** (`proto/eval-prov.js`): names `{username}`, `{slug}` and `{id}` exactly matched the RealWorld spec (3 of 3). Neighbour naming produced `profile`, `articleSlug` and `commentId` (0 of 3 exact).

**Privacy.** The fingerprints use a per-scan random key, held in memory only, so there is no cross-scan linkability. Only edges (paths and counts) reach disk. This holds unless the user opts into stable fingerprints for drift (see the user decisions).

### C5. Operation identity and API-style classifier [M, ~400 lines]
**What it decodes.** The real operation behind tunnelled RPC: `POST /graphql` becomes `query GetFeed`, and `/api/trpc/post.byId,user.me` becomes two procedures. It also names the protocol and framework.

**Rules.** Each rule adds score. The style is the top score; ties are reported as such. Operation key per style:

| Style | Evidence (any) | Operation key |
|---|---|---|
| GraphQL | JSON body `{query\|operationName\|variables\|extensions.persistedQuery.sha256Hash}`; GET `?query=`/`?extensions=`; response `{data,errors}`; `application/graphql-response+json`; `x-apollo-operation-name`; Relay `doc_id` | `operationName`, else hash of the document's operation name, else the persisted hash prefix |
| JSON-RPC 2.0 | `{"jsonrpc":"2.0","method","id"}`, batch arrays | `method` |
| tRPC | `/trpc/<a.b>[,<c.d>]`, `batch=1`, `input=` (JSON, superjson `{"0":{"json":..}}`); response `[{result:{data}}]`, 207 for mixed batches | procedure name |
| gRPC-web / Connect | `application/grpc-web(+proto\|-text)`, `grpc-status` trailer; `connect-protocol-version: 1`, `application/connect+json` | `/pkg.Service/Method` |
| JSON:API | `application/vnd.api+json`; `{data:{type,id,attributes,relationships},included}` | REST template; `type` gives the entity, `relationships` gives the edges |
| HAL / Spring Data REST | `application/hal+json`, `_links`, `_embedded`, `page{size,totalElements,totalPages,number}` | REST |
| OData | `$filter/$select/$expand/$top/$skip/$orderby`, `@odata.context`, `odata-version` | entity set |
| PostgREST / Supabase | `/rest/v1/<table>`, `col=eq.v`, `select=`, `order=c.desc`, `Prefer: count=exact`, `Content-Range`, errors `{code:"PGRST…",details,hint,message}` | table (= database table name) |
| Firebase | `firestore.googleapis.com/.../Listen/channel`, RTDB `*.json`, `{fields:{x:{stringValue}}}` | collection path template |
| Framework envelopes | DRF `{count,next,previous,results}`, `{"detail"}`; Laravel `{data,links,meta{current_page,last_page}}`, 422 `{message,errors}`; FastAPI 422 `{detail:[{loc,msg,type}]}`; NestJS `{statusCode,message,error}`; Spring Boot `{timestamp,status,error,path}`; ASP.NET ProblemDetails with `traceId`; Strapi `{data:[{id,attributes}],meta.pagination}` | REST; adds a stack hint |
| SSR data | Next `/_next/data/<build>/<route>.json`, `Next-Action` header + `text/x-component`, `?_rsc=`; Remix `?_data=` / `.data`; SvelteKit `__data.json`; Nuxt `_payload.json`; Inertia `X-Inertia` `{component,props}` | route / action ID |
| Realtime | Socket.IO `42["event",..]`; Phoenix `[join_ref,ref,topic,event,payload]`; ActionCable `{command,identifier}`; graphql-ws `connection_init/subscribe/next`; SignalR `\x1e` | event / message type, giving AsyncAPI messages |

Per-style extractors then unwrap the envelope. Data schemas go under the entity, pagination metadata goes to C6, and errors go to the error model. A JSON:API `relationships` object or an OData `$expand` gives entity relations with CONFIRMED confidence.

**Confidence.** A media type or protocol header gives CONFIRMED. Body keys or path conventions alone give INFERRED.

**Risk.** Rule rot. Keep the rules in a data table with fixture tests, one per style.

**References.**
- GraphQL over HTTP: https://graphql.github.io/graphql-over-http/draft/
- tRPC RPC spec: https://trpc.io/docs/rpc
- Connect protocol: https://connectrpc.com/docs/protocol/
- JSON:API: https://jsonapi.org/format/

### C6. Contract metadata: auth, pagination and cursor decoding, limits, caching, idempotency, versioning, errors [M, ~450 lines]
- **Auth per operation.**
  - Schemes: `authorization` scheme (kept), the shape of the redacted value (jwt, opaque, hex32; needs a valueShape tag on redacted headers), `x-api-key`/`apikey` header, cookie names sent (`cookiesSent`, network.js:201), CSRF header plus an `XSRF-TOKEN` cookie (double submit), and query `key`/`api_key`.
  - "Auth required" is CONFIRMED when the same template returns 401/403 or a login redirect on the guest pass and 2xx on a session pass. It is INFERRED when the operation was seen only in a session and always carried a credential.
  - Output: OpenAPI `securitySchemes` plus per-operation `security`. JWT claim names come from `secrets/jwt.js`; scope values follow the enum policy.
- **Pagination.**
  - Classify the request parameters: offset (`offset|skip|start` + `limit|size|per_page|take|$top`), page (`page|p|pageNumber` + `pageSize`), cursor (`cursor|after|before|page_token|starting_after|continuation`), and Link-header style ([RFC 8288](https://www.rfc-editor.org/rfc/rfc8288): `rel=next/prev/last`, already URL-redacted and kept).
  - Classify the response: `next_cursor|nextPageToken|pageInfo{hasNextPage,endCursor}|has_more|links.next|meta.total`.
  - **Cursor decoding in memory**: try base64/base64url, then JSON or `k:v` text, and record only the shape. For example `cursor = b64(JSON{id:int, createdAt:date-time})` means keyset pagination ordered by (createdAt, id). Relay IDs `b64("User:123")` reveal the GraphQL type name `User` (a code constant) and an integer primary key (the key is not stored). An offset in disguise (`b64("20")`) and opaque or encrypted cursors (entropy >4.5 bits per byte) are labelled as such.
  - Sorting and filtering grammar: `sort=-created_at` (JSON:API), `order=col.desc` (PostgREST), `$orderby` (OData), `sort=name,asc` (Spring), `ordering=-x` (DRF), `filter[x]=`, `filters[x][$eq]` (Strapi). Field names appearing in these grammars are emitted only if they equal property names in the response schema, which makes them code identifiers.
- **Limits and caching.**
  - Add to the kept-header list, with structured parsing: `RateLimit-Policy` and `RateLimit` ([draft-ietf-httpapi-ratelimit-headers-11, May 2026](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/), structured fields with `q=` quota and `w=` window), `X-RateLimit-Limit/Remaining/Reset`, `Retry-After`. Keep the policy (quota, window); keep only presence for `remaining`.
  - ETag: weak or strong, value shape and per-scan fingerprint stability. `Last-Modified` and 304 revalidation are kept.
  - `Cache-Control` per operation is already kept.
- **Idempotency.** `Idempotency-Key` request header (shape `uuid`, presence per operation; [draft-ietf-httpapi-idempotency-key-header-07](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/)). Stripe-style `idempotency-key` gives `x-rs-idempotent: client-keyed`.
- **Versioning.** Path `v\d+`, `api-version`/`x-api-version` headers (date or semver shape: keep the value if it is date- or semver-shaped), media-type version parameters, `Deprecation`/`Sunset` (RFC 8594) kept.
- **Error envelope model.** Cluster all ≥400 responses by key set across operations:
  - [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem+json `{type,title,status,detail,instance}`. Default ASP.NET `type` URIs are a stack hint.
  - GraphQL `errors[].{message,path,extensions.code}`.
  - JSON-RPC `error{code,message}`.
  - Google `{error:{code,status,message}}`, and custom envelopes.

  Output one `components/schemas/Error*` per cluster, `responses.{4xx,5xx}` per operation, and error-code enums under the enum policy. `message`/`detail` text is **never** kept, because it can echo input.

### C7. Artifacts and the API atlas [M-L, ~700 lines]
- **`api/openapi.json`, OpenAPI 3.1.** 3.2.0 was released on 2025-09-23 and is backward compatible; emit 3.1 for tool compatibility and offer 3.2 later.
  - `servers` come from host groups.
  - Each operation carries:
    - `x-rs-confidence`;
    - `x-rs-evidence`: `[{t:"req",pass,id}…≤5, {t:"static",from}]`;
    - `x-rs-observations`: `{calls, sessions:[guest,…], statuses:{200:4,401:1}, firstSeen}`;
    - `x-rs-seen-in`.
  - Each parameter and field carries `x-rs-presence`, `x-rs-format`, `x-rs-name-source` and `x-rs-enum-basis`.
  - Operations seen only in code get `x-rs-dormant`.
  - **Examples are synthesized from type and format, never copied from traffic.** For example: uuid `00000000-0000-4000-8000-000000000000`, date-time `2000-01-01T00:00:00Z`, email `user@example.invalid`, integer `0`, string `"string"`, enum = the first literal.
- **`api/asyncapi.json`, AsyncAPI 3.0.** WebSocket and SSE channels, with messages from C5 discriminators.
- **`api/collection.postman.json`, Postman Collection v2.1.** Variables come from parameters (`{{slug}}`), and auth uses placeholders. Bruno, Insomnia and Hoppscotch import both OpenAPI and Postman, so a native Bruno format is not needed.
- **`api/types.d.ts`.** One interface per component; optional `?` from presence; unions; `Record<string, T>` for maps.
- **"API atlas" section** in txt, html and md:
  - host, then resource tree, then operations, with confidence badges;
  - auth, pagination, errors, rate limits;
  - "seen in code only" and "possible templates (UNKNOWN)";
  - the dependency graph (C4) as an indented list, and as Mermaid in md and html;
  - coverage: "N operations observed out of M known from code; bodies captured for K; schemas truncated for J".
- Diff (`src/model/diff.js`) switches to operation templates plus a schema-level diff (C1 shapes). Classify changes as breaking or non-breaking, oasdiff-style, but confidence-aware: "field absent in a 1-sample body" is not "removed".
- All artifacts pass through `guardValue` before writing; the leak guard must report 0 hits.

### C8. Quality harness [M, ~400 test lines]: see section 7.

## 4. Moonshots

1. **GraphQL schema reconstruction without introspection.**
   - Inputs: operation documents found in bundles (the extractor already finds `query|mutation|subscription|fragment`), variable definitions (`$id: ID!, $first: Int` are argument types from the schema), response shapes (C1) and `__typename` sets.
   - Output: SDL with object types, fields, arguments, nullability (from observed `null` counts plus the declared `!`), and interfaces or unions (one field path returning several `__typename` values).
   - Persisted-query hashes are mapped to documents found in the bundle when a hash appears next to a document.
   - Verdict: **feasible, high value**, and observe-only (never send an introspection query). MVP: types and fields from documents plus `__typename`; about 400 lines.
2. **Protobuf wire-format recovery for gRPC-web, Connect proto and Firestore WebChannel.**
   - Decode the binary frames in the worker into value-free trees of `field# → wireType, repeated?, nested?`. Length-delimited fields that parse as a valid message are treated as nested.
   - Recover names from code-generated descriptors in the JS bundle (protobuf-es / google-protobuf emit field names next to field numbers). The result is a reconstructed `.proto` with confidence per field.
   - Verdict: wire shapes are feasible (protoc's `--decode_raw` logic is about 200 lines); names are medium difficulty. MVP: wire shapes only, shown in the atlas.
3. **Entity-relationship model of the backend database.**
   - Combine C1 components (entities), C4 foreign-key edges, JSON:API `relationships`, the PostgREST table names, arrays (1:N) and ID-generator forensics:
     - UUIDv4 means random IDs; UUIDv7, ULID and KSUID are time-ordered and app-generated;
     - a 24-hex ObjectId means MongoDB;
     - 64-bit Snowflake-like integers mean an ID service;
     - prefixes like `cus_`/`sub_`/`pi_` match Stripe's object types;
     - dense sequential integers mean auto-increment primary keys.
   - Output a Mermaid ERD with cardinalities and confidence.
   - Verdict: feasible as INFERRED. Store only the ID kinds; embedded timestamps are never stored. MVP: entities plus FK edges; about 300 lines. Overlaps the data-model angle, so share `components`.
4. **Drift-aware "API changelog" across scans.**
   - With an opt-in stable fingerprint key, scans can be compared. Report: operations added, removed or dormant→active; fields that became required or nullable; new enum literals (under the policy); auth tightened (guest 200→401); a new API version header.
   - Statistical honesty: "removed" needs absence with n ≥ 5 bodies after presence of ≥0.8 before.
   - Verdict: feasible once C1 and C2 exist. MVP: operation and field set diff; about 250 lines.
5. **Optional LLM assist with values excluded (user decision).**
   - Borrow ideas from RESTSpecIT, LRASGen/OOPS and Integuru (prompting for naming, summaries and dependency explanation) without adding a dependency.
   - Export `api/llm-pack.md`: the redacted OpenAPI plus the dependency graph, containing no values, which the user can paste into any model.
   - Never let a model generate requests (RESTSpecIT mutates requests against live APIs, which is out of scope).
   - Verdict: trivial MVP (an export); the "on-device model" idea is not worth it on 8 GB.

## 5. Prior art

| Tool / paper | License | Borrow / how ours is better | URL |
|---|---|---|---|
| mitmproxy2swagger | MIT (per PyPI and README; LICENSE file path not found, unverified) | Two-pass workflow and `x-path-templates` suggestions; map rule (all-numeric or UUID keys). Its schemas keep only the first body and first array item, and examples and headers can leak values. Ours merges all bodies and never stores values. | https://github.com/alufers/mitmproxy2swagger |
| mitm2openapi (Rust port) | unverified | Extended parameter classes (hex, base58, UPPER_CASE) and "cross-request variability detection" (search summary, unverified) | https://crates.io/crates/mitm2openapi |
| har-to-openapi 3.0.1 | MIT | `requiredness:"observed"` (present in every sample), `x-har-observations`, `minLengthForNumericPath=3`, auth-header guessing. Ours adds variance merging, code priors and provenance, and no example values. | https://github.com/jonluca/har-to-openapi |
| APIClarity / speculator | Apache-2.0 | Segment heuristics (number, UUID, "mixed ≥8 characters and >2 digits"); names `param1..n`. Ours names parameters from provenance. | https://github.com/openclarity/speculator |
| Optic | MIT | "Undocumented operation" diff against an existing spec; patch-don't-regenerate workflow, useful for C7 drift | https://github.com/opticdev/optic |
| Akita / Postman Insights | akita-libs Apache-2.0; Insights proprietary | Path trie (`path_trie.go`); Insights' "path hints" (manual overrides), which we should support via config | https://learning.postman.com/docs/insights/customize |
| Cloudflare API Discovery | proprietary | `{varN}` and `{hostVar1}` host merging; a classifier for "is this API traffic"; ≥500 requests in 10 days before discovery. We work from tiny samples, so code priors are essential. | https://developers.cloudflare.com/api-shield/security/api-discovery/ |
| genson | MIT | Required = intersection of key sets; schema merging | https://github.com/wolverdude/GenSON |
| quicktype | Apache-2.0 | Enum rule `n≥10 ∧ distinct<√n`; InferMaps (thresholds 20/50 plus a Markov name model); recursion via type-graph unification | https://github.com/glideapps/quicktype |
| json-schema-inferrer | Apache-2.0 | Pluggable FormatInferrers, EnumExtractors, RequiredPolicies (`nonNullCommonFields`) | https://github.com/saasquatch/json-schema-inferrer |
| JSONoid (Mior 2023) | MIT (per write-up; LICENSE not found, unverified) | Monoid design; Disjoint/Dynamic object transformers; Enum transformer. Its Bloom/HyperLogLog/Examples monoids store value information, so we skip those. | https://github.com/michaelmior/jsonoid-discovery |
| Baazizi et al., VLDB J 2019 | paper | Counting types; K (kind) versus L (label) equivalence; parallel, associative fusion | https://link.springer.com/article/10.1007/s00778-018-0532-7 |
| Spoth et al., SIGMOD 2021 | paper | Detecting dynamic-key collections | https://dl.acm.org/doi/abs/10.1145/3448016.3452801 |
| Spark JSON inference | Apache-2.0 | Type widening (long+double→double; conflict→string); all fields nullable; `dropFieldIfAllNull` | https://spark.apache.org/docs/latest/sql-data-sources-json.html |
| APISENSOR (arXiv 2603.23852) | paper | Denoising, normalization and graph-based two-stage clustering; metrics PGA/RGA/FGA (≈95%) — adopt grouping accuracy | https://arxiv.org/abs/2603.23852 |
| MRG (arXiv 2604.19471) / HRAL (arXiv 2607.02442) | papers | Streaming, unsupervised route learning from traffic (details unverified) | https://arxiv.org/abs/2604.19471 |
| APICARV (ICSE'23) | paper | Infers parameterized endpoints from UI-driven traffic, then probes (we do not probe) | https://people.ece.ubc.ca/amesbah/resources/papers/apicarv-icse23.pdf |
| RESTSpecIT (arXiv 2402.05102) | paper | LLM inference of routes and parameters; it **mutates requests against live APIs** (not allowed here); about 88.6% route discovery | https://arxiv.org/abs/2402.05102 |
| Integuru | **AGPL-3.0, do not vendor** | Idea only: a dependency graph from final request to sources. Ours is deterministic via HMAC provenance, with no LLM and no values. | https://github.com/Integuru-AI/Integuru |
| Unbrowse (arXiv 2604.00694) | paper | Routes learned passively from browsing as a "route graph"; it replays them, which we never do | https://arxiv.org/abs/2604.00694 |
| LRASGen (2504.16833), OOPS (2601.12735) | papers | Specs inferred by an LLM from source code: inspiration for C3 on source-mapped bundles | https://arxiv.org/abs/2601.12735 |

## 6. Must NOT do

- Never "fill in" the spec by requesting things:
  - no requests to dormant operations from code;
  - no OPTIONS or HEAD probing to discover `Allow`;
  - no fetching of `/openapi.json`, `/swagger.json`, `/docs`, `/graphql` introspection or `/.well-known/*` beyond the existing metadata opt-in;
  - no replay with modified parameters to test whether a field is required;
  - no paging forward through a cursor;
  - no "try the next ID".
- Do not store example values, min/max values, Bloom filters or HyperLogLog sketches of values, map keys, `message`/`detail` error text, cursor contents, timestamps embedded in IDs, or embedded primary keys. Do not write a stable-key fingerprint of an ID to disk without the opt-in.
- Do not emit enum literals that fail the policy in C1, and never emit them for PII-named fields (`name`, `email`, `title`, `body`, `address`, ...). The "seen in client code" basis is the safe default.
- Do not vendor AGPL or GPL code (Integuru is AGPL-3.0). quicktype and speculator are Apache-2.0: borrow the ideas and thresholds, and re-implement (about 30 lines each) rather than vendoring.
- Do not label an under-observed operation "not present": unexercised operations are UNKNOWN. Do not claim "required" from n=1. Do not claim "auth required" without a guest-versus-session contrast.
- Do not persist raw decoded cursor, JWT or base64 payloads; persist only the shape class.
- Do not turn the collection export into a ready-to-fire attack kit. Use placeholder credentials and synthetic values, and state clearly that it was generated from passive observation.

## 7. Tests & fixtures

- **`test/fixtures/sites/api.js`.** A Conduit-compatible JSON API plus SPA (about 200 lines, Node `http`, seeded and deterministic):
  - all 19 RealWorld operations, plus a JSON:API endpoint, a GraphQL endpoint (2 operations, `__typename`), a tRPC batch, a PostgREST-style `/rest/v1/items?select=*&order=id.desc` with `Content-Range`, and a problem+json 422 and 404;
  - cursor pagination with `b64(JSON{id,createdAt})`, a Link header, `RateLimit-Policy: "burst";q=100;w=60`, `ETag` with 304, `Idempotency-Key`, and a UUID-keyed map response;
  - a WebSocket with `{type:"…"}` messages.

  The SPA bundle uses `axios.create({baseURL:"/api"})`, template literals starting with `${API}`, and `fetch(url,{method:"POST"})`, exercising C3. Values are **canaries** (unique random tokens embedded in emails, names, slugs and IDs).
- **Ground truth.** `test/fixtures/api/conduit.openapi.json`, derived from RealWorld's OpenAPI (MIT, `gothinkster/realworld`; exact file path in the repo not verified), plus the fixture's extra operations. Optional offline comparisons: VAmPI `openapi_specs/openapi3.yml` (MIT, verified to exist) and crAPI `openapi-spec/crapi-openapi-spec.json` (verified to exist; license not checked). These are only usable as JSON-replay fixtures (synthetic journals); never scan live third-party hosts in tests.
- **Metrics** (the unit test `test/unit/v3-api-spec.test.js` asserts thresholds):
  - Endpoint P/R, name-agnostic `{}`: P ≥ 0.95 and R(exercised) ≥ 0.95 on the fixture. Also report R(all ground truth) and the count of UNKNOWN "possible templates".
  - Grouping accuracy (APISENSOR-style): the share of requests assigned to the correct ground-truth operation, ≥ 0.98.
  - Parameter naming exact-match rate (provenance on ≥ 0.8; off, report only). Parameter type accuracy ≥ 0.95.
  - Field P/R over flattened `jsonPointer:type` pairs for exercised operation and status pairs (≥ 0.9 / ≥ 0.85); required-ness accuracy over fields with n ≥ 3; format accuracy; enum exactness (status enums present, no PII enums).
  - Style classifier: a confusion matrix over the fixture endpoints, 100%.
  - **Canary leak test.** Scan the fixture, then grep every file under the scan directory (decompress `.gz`: journal, bundle, reports, `api/*`) for each canary and for the HMAC keys. Expect 0 hits. The leak guard must also report 0 hits.
- **Unit tests for pure functions:**
  - `classifySegment` table (uuid v1/v4/v7, ObjectId, ULID, prefixed, date, token, email, slug, words);
  - templater scenarios A–F from `proto/eval.js`, including the sub-resource-veto regression (`/api/{users,articles}` must not merge) and a 44k-observation performance bound (<1 s);
  - shape merge is associative and commutative (property test with random JSON);
  - the map detector; the enum policy (accepts code literals, rejects emails, IDs and high-entropy strings, and anything that fails √n);
  - the cursor decoder classes; the RateLimit structured-field parser; the RFC 9457 detector.
- **Regression tests for the bugs found:**
  - dangling else: one `getRequestPostData` per request, and only when `postData` is absent;
  - `mask.js:43`: an email in a path segment is redacted;
  - `jsonKeys` uses `safeKey`;
  - `static.js`: base-path-aware observed matching;
  - `static-section.js`: "none found" is not printed when 0 sources were analyzed.
- **e2e.** One Electron run against `api.js` with a guest pass and a session pass, asserting auth-required CONFIRMED for `/api/user` and that `openapi.json` validates against the OpenAPI 3.1 meta-schema. The meta-schema is pinned as vendored data; a validator needs either about 300 lines of minimal draft 2020-12 structural checks or skipping. This is a user decision.

## 8. User decisions

1. **Fingerprint key for provenance and URL shapes.** Recommendation: a per-scan random key held in memory only. Edges are persisted; fingerprints are not. The alternative is the stable install salt, written to disk, which enables cross-scan drift (Moonshot 4) and cross-scan ID linking. That linkability is the privacy cost.
2. **Enum literal policy.** Recommendation: allow literals found in client code, plus statistical literals that pass the C1 rules, never for PII-named fields. Stricter option: code-found literals only. Looser options leak user data.
3. **Body budget split.** Recommendation: reserve 60% of `maxBodiesPerPass` and of bytes for xhr/fetch/eventsource/JSON, and 40% for code. Today it is first-come first-served (`pass.js:271`), so late API bodies are lost on script-heavy sites.
4. **New kept headers.** Recommendation: keep values for `ratelimit*`, `x-ratelimit-limit/reset`, `retry-after`, `api-version`, `x-api-version`, `deprecation`, `sunset`, `allow`, `x-total-count`, `content-range`, `grpc-status`. Keep shapes for `etag`, `idempotency-key`, `x-request-id` and all other redacted headers: change `redactedTag` to `[REDACTED:<shape>:len=N]`, which touches `TAG_RE`/`isTag` in `mask.js:17` and the tests.
5. **Vendoring.** Recommendation: no code vendoring. Re-implement in about 1.5k lines total. Optional vendored data: an ISO 4217/3166 code list (about 4 KB, public domain facts) and the OpenAPI 3.1 meta-schema JSON (Apache-2.0, about 40 KB) for tests only.
6. **Artifact set.** Recommendation: OpenAPI 3.1, Postman 2.1, `.d.ts`, the atlas, and AsyncAPI only when WebSocket or SSE is seen. Skip native Bruno and Insomnia (both import OpenAPI and Postman). OpenAPI 3.2 output can follow later.
7. **LLM export pack (Moonshot 5).** Recommendation: an off-by-default export, no runtime model.

## 9. Verification log

**Verified (this session):**
- Read: `src/collectors/network.js`, `src/redact/{ingest,mask,guard}.js`, `src/workers/{tasks,body-worker}.js`, `src/store/blobstore.js`, `src/shared/capture-helpers.js`, `src/analyzers/js/{extractors,tokenizer}.js`, `src/analyzers/{static,derive,index}.js`, `src/model/{diff,schema}.js`, `src/report/{txt(§7),static-section,formats(HAR)}.js`, `src/engine/{pass(body/handleEvent),context}.js`, `src/analyzers/posture/checks.js:286-310`.
- Dangling-else behaviour (pass.js:351-352): reproduced in `exp1.js` (3 calls for 4 headers, 0 calls with only an auth header).
- `redactUrl` on ID segments and the email-in-path leak: `exp1.js`, using the repo's own `mask.js`.
- Static extractor gaps: `exp2.js`, using the repo's tokenizer and extractors (leading `${API_URL}` literal dropped; `GET?` for a POST fetch; baseURL unjoined; fragment duplicates).
- Templater P/R and timing: `proto/eval.js`. Shape sketch canaries, enum, format, map and timing: `proto/eval-shape.js`. Provenance naming: `proto/eval-prov.js`. All run on this container's Node, not the 2015 MacBook Air.
- Prior-art source code read: mitmproxy2swagger `value_to_schema` and templates (raw GitHub); speculator `path_params.go`; har-to-openapi `parameterizeUrl` and the requiredness logic; quicktype `InferMaps.ts` (thresholds 20/50 plus the Markov formula) and `ExpandStrings.ts` (`MIN_LENGTH_FOR_ENUM=10`, `cases<√n`); genson `object.py` (required via intersection); the JSONoid README (monoids, transformers); the Akita `path_trie.go`. License files: Apache-2.0 for quicktype, speculator and akita-libs; MIT for genson, Optic, VAmPI and RealWorld; **AGPL-3.0 for Integuru**.
- From web search only (abstract-level): APISENSOR metrics; MRG/HRAL; Unbrowse; RESTSpecIT at 88.6%; OpenAPI 3.2.0 released 2025-09-23; RateLimit draft -11 (May 2026, its expiry date of Nov 2026 may have passed); Idempotency-Key draft -07 (Oct 2025, no RFC found); Cloudflare's 500-request / 10-day discovery threshold; tRPC wire format.

**Unverified:**
- mitm2openapi heuristics and its license; mitmproxy2swagger's LICENSE file (404 on master).
- JSONoid license file (README write-up says MIT).
- The exact path of the RealWorld OpenAPI file (`api/openapi.yml` returned 404); crAPI's license.
- Performance on 2015 hardware (estimated 3–5× slower).
- Exact tRPC v11 and Connect wire details beyond the docs summaries.
- Whether duplicate secret hits from the dangling else are deduplicated downstream.
- Whether Chromium 120 emits CORS preflights as separate CDP requests.
- docs.rs, arxiv.org, ar5iv, the USPTO site and blog.cloudflare.com were not reachable from this session (network allowlist), so the paper details above are taken from search snippets.
