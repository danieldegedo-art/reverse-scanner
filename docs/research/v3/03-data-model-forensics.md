# v3 research 03: Data model reconstruction and identifier forensics

Angle: rebuild the backend's database (entities, keys, relations, cardinality, ID generators,
volumes, DB/ORM) from the JSON the page receives. Every output is a value-free derived fact.
Scratch prototypes (run with Node 22): `/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/datamodel/`
(`ids.js` + `selftest.js` decoders, `estimators.js` volume estimators, `er.js` ER inference).

## 1. TL;DR

1. **Worker-side "shape digest" (SD)**: one bounded walk of every JSON/hydration/WS body in `src/workers/tasks.js`. It emits key sets, path templates, format classes and keyed HMAC-64 ID fingerprints. Raw JSON never leaves the worker. It is the substrate for everything below, and other v3 angles (API schema) can reuse it.
2. **Entity typer + merger**: entity types come from explicit discriminators first (`__typename`, JSON:API `type`, `@type`, `_type`, Stripe `object`, Relay/Shopify/GitHub ID-embedded type), then shared identity, then key-set Jaccard, then the endpoint/parent key. Paging envelopes are unwrapped (DRF/Laravel/Spring/Hydra/Relay) and alias endpoints (`/me`) are renamed by foreign-key votes.
3. **Foreign-key inference by fingerprint inclusion**: inc(A.f -> B.pk) = |V(f) ∩ V(pk)| / |V(f)|, computed over per-run HMAC fingerprints and combined with name, format and coverage features. Cardinality (1:1, 1:N, N:1, N:M) comes from how many distinct parents each child fingerprint has. The prototype recovered all 6 planted relations with zero raw-value leaks.
4. **Identifier forensics catalog** (pure decoders, all verified on public vectors): UUID v1/v6/v7 plus SQL Server NEWSEQUENTIALID, ULID, TypeID, KSUID, ObjectId, Snowflake families, Firebase push IDs, cuid1, Relay, GitHub legacy and next-gen node IDs, Shopify GIDs, Spanner bit-reversed sequences and Elasticsearch scroll IDs. The output is generator, creation-time aggregates, worker/process/shard counts and engine hints.
5. **Epoch/shift solver**: given 15 or more (snowflake id, `created_at`) pairs, it solves for shift, unit and custom epoch. Synthetic tests recover Twitter, Instagram, Mastodon, Sonyflake, TikTok-like and an uncatalogued custom epoch to about 10 ms. It names the generator, or reveals the company's chosen epoch.
6. **Honest volume estimation**: German-tank MVUE with an exact CI [m, m·α^(-1/k)] (simulated 95% CI coverage 0.960). A Kolmogorov-Smirnov uniformity gate refuses the estimate for recency-biased or own-record samples and falls back to a high-water mark. GCD detects the auto-increment step (ClearDB 10, multi-primary). Regressing id on `created_at` gives inserts per day (R² reported). ObjectId counters give per-process ID throughput.
7. **DB/ORM fingerprinting from serialization**: fractional-digit and offset grammar of timestamps (verified on real Node/Python/Go/Java/PHP/Ruby runtimes), big integers and decimals sent as strings, envelopes, version keys (`__v`, `lock_version`, `_rev`), timestamp column names (`inserted_at` = Ecto), cursor grammars and DB error grammars (constraint names = confirmed FKs).
8. **Privacy policy for IDs**: no raw ID, value, map key or per-record timestamp at rest. Per-run fingerprint key by default. Decoded times kept only as month or quarter aggregates with a k≥3 bucket floor. Enum values only from an allowlist and only when seen in ≥2 records.

## 2. What exists today

What analyzers can see (the bodies question):
- **JSON bodies are never stored** (`src/store/blobstore.js:7-9,16-21`; only JS, CSS and source maps). The only JSON-derived fields that reach the bundle are `topKeys`: the first 30 top-level keys of the object, or of `o[0]` for arrays (`src/shared/capture-helpers.js:51-57`, `src/workers/tasks.js:137`, journaled in `src/engine/pass.js:305`). These are top-level only. Nested shapes, types and IDs are lost. So **all data-model work must happen inside the body worker** (`runTask` op `body`, `src/workers/tasks.js:120-174`), which has the raw text and raw URL (`t.url`, `src/engine/pass.js:293`).
- `content.analyzeJson` / `walkJson` (`src/analyzers/content/text.js:81-108,258-266`) walk JSON, but only for paywall entitlement key paths, and only when `contentKey` is set (`src/engine/pass.js:292`, paywall mode). The hydration-blob parser (`text.js:132-139`: `__NEXT_DATA__`, `__NUXT_DATA__`, `__APOLLO_STATE__`, `__INITIAL_STATE__`) is a ready entry point for normalized caches, but it too runs only in paywall content mode.
- Request bodies: key names to depth 3 only (`capture-helpers.js:14-49`). WebSocket/SSE: top-level keys only (`rs.wsKeys`, `pass.js:357-366`). GraphQL subscription payloads (`{"type":"next","payload":{"data":...}}`) therefore lose all entity data.
- Storage values are read raw but **truncated to 4096 chars** (`pass.js:83`). Persisted client caches (`persist:root`, `apollo-cache-persist`, `REACT_QUERY_OFFLINE_CACHE`) are usually larger, so they arrive as unparseable JSON. IndexedDB: database names only (`pass.js:786-798`).
- The main-world globals probe only records the presence of `__APOLLO_STATE__`, `__APOLLO_CLIENT__` and Redux (`src/collectors/inpage/globals-probe.js:21-33`).
- Fingerprints: `fingerprint()` = HMAC-SHA256 truncated to 80 bits under a salt that is **stable per install** when it can be stored encrypted (`src/analyzers/secrets/util.js:27-33`, `src/sessions/store.js:103-112`). That makes it linkable across scans. It is fine for secrets, but for record IDs it is a durable pseudonym (see section 8). Shingles use a per-run key (`text.js:13-16`), which is the better precedent.

Bugs and shallowness found (verified with `node -e` against `src/redact/mask.js`):
- **B1, IDOR shape detection is dead for UUIDs and ObjectIds.** `redactUrl` masks any path segment ≥20 chars mixing letters and digits (`mask.js:37-47`). So `/users/550e8400-e29b-11d4-...` arrives as `/users/[REDACTED:len=36]` and `/items/507f1f77bcf86cd799439011` as `[REDACTED:len=24]`. The UUIDv1 and ObjectId regexes in `src/analyzers/posture/checks.js:310-311` run on redacted URLs and can never match. Only `\d{3,12}` works.
- **B2, the same dead branches in the diff templater**: `src/model/diff.js:17` (`{uuid}`, `{hex}`) is unreachable; everything becomes `{redacted}`. The length tag survives (36 = UUID, 24 = ObjectId, 26 = ULID/TypeID suffix, 27 = KSUID), so the ID kind could still be recovered, but it is not.
- **B3, raw identifiers persist.** Numeric segments are kept on purpose (`mask.js:42`), but this includes 17-20-digit snowflakes, which embed creation time and worker IDs. Short prefixed IDs under 20 chars also survive verbatim (`/o/cus_NffrFeUfNV2Hib`), as do short base64 cursors (`?after=Y3Vyc29yOjE=`, which decodes to `cursor:1`) and `user_id=42` (`SENSITIVE_PARAM`, `mask.js:13`, has `uid`/`user` but not `user_id`). These values reach the journal, reports and HAR. This is a privacy gap in exactly my area. Fix: classify ID segments at ingest (raw URL available, `pass.js:344`) and replace them with `{kind}` plus a per-run fingerprint.
- **B4, precision loss risk.** Node `JSON.parse` silently corrupts integer IDs above 2^53 (verified: `1541815603606036481` parses to `...500`). Any future ID decoding on parsed JSON must use the reviver `context.source` (works in V8 12.4 / Node 22, verified here; Electron 28 ships V8 12.0, so (unverified) but expected to work, since the feature shipped in V8 11.4).
- `topLevelKeys` on an array samples only element 0, so heterogeneous arrays (polymorphic feeds) are mis-shaped.
- `valueShape()` (`mask.js:96-108`) knows only `uuid`, `hex` and `base64-like`. It has no ID-format catalog.

## 3. Capabilities to add (ranked by leverage)

### C1. Shape digest (SD) in the body worker — substrate (effort M, ~350 lines)
- **Decodes**: the structural schema of every JSON payload (REST, GraphQL, hydration blobs, WS/SSE frames, persisted caches): object key sets, nesting, arrays, value format classes, identity fields. Everything else in this report consumes it.
- **Algorithm**: in `runTask` op `body`, for JSON or HTML hydration, parse with a reviver that captures `context.source` for unsafe integers (B4). Iterative DFS, caps: 50k nodes, depth 32, ≤200 elements per array (always first 100 + last 100, so ID ranges and max are kept), ≤2k distinct path templates per body. For each object node emit `{pathTpl, keySetHash, keys[] (safeKey), fieldFmt{k: class}, idField, idFmt, idFp, refs[{field, fmt, fps[]}], parent{nodeIdx, key, inArray}, typeHint}`.
  - Path template: array index becomes `[]`. **Map-objects** (objects used as dictionaries keyed by IDs) become `{*}`, in the spirit of JXPLAIN's collection-vs-entity test. Rule: ≥8 keys and ≥80% of keys match one ID format class, or ≥20 keys whose values share one key set (Jaccard ≥0.8). Map keys are values: fingerprint them, never emit them.
  - Format classes (ordered regex/decoder catalog, C3): `int`, `int-str` (> 2^53 or quoted), `uuidN`, `ulid`, `ksuid`, `objectid`, `snowflake?`, `prefixed:<pfx>`, `typeid:<pfx>`, `relay`, `gid:<Type>`, `iso-dt:<grammar>`, `date`, `epoch-s/ms`, `decimal-str:<scale>`, `money-minor`, `email`, `phone-e164`, `url:<hostclass>`, `cc-iso4217`, `country-iso`, `bcp47`, `tz-iana`, `geo-pair`, `hex-hash:<bits>`, `enum?`, `text:<len log2 bucket>`, `bool`, `null`.
  - Fingerprint: `fp = HMAC-SHA256(K_run, "rs.id/1|" + normalize(v))[0..64 bits]`. normalize: number and numeric string compare equal, UUID lowercased, Relay/GID decoded to the inner ID plus type. K_run is random per scan and lives only in memory (like the content shingle key).
  - Envelope unwrap before typing: DRF `{count,next,previous,results}`, Laravel `{data,links,meta}` / `{current_page,data,...}`, JSON:API `{data,included}`, Spring `{content,pageable,totalElements}`, Hydra `hydra:member`, Google `{items,kind,nextPageToken}`, Relay `edges[].node` + `pageInfo`. The envelope kind is itself a stack hint for C5.
- **New capture**: (a) run SD on JSON bodies regardless of paywall mode. (b) Run it on hydration blobs (`text.js:132-139` entry points). (c) Send WS/SSE text frames to the worker, sampled: first 200 frames per channel, ≤64 KB each. (d) Read known persisted-cache storage keys in full, capped at 2 MB (`persist:*`, `apollo-cache-persist`, `REACT_QUERY_OFFLINE_CACHE`, `firebase:*`); all of these are local reads. (e) GraphQL request documents (postData is already captured raw at `pass.js:347`): operation name and selection set only, variables dropped.
- **Output**: journal event `rs.shape` per body: `{requestId, nodes[], truncated, caps}`. Size: about 1-3 KB per typical API body; capped at 64 KB per event, with overflow counted.
- **Confidence**: SD itself makes no claims. It records `truncated` and `capsHit`, so downstream rules can print NOT DETERMINED instead of "none".
- **Privacy**: only names (through `safeKey`), classes, counts and per-run fingerprints are emitted. A unit test runs the leak guard plus a planted-value search over every `rs.shape` (the prototype's check reported "raw-value leaks: none").
- **Risk**: CPU on large feeds. Mitigation: worker thread (already pooled), node cap, body cap `caps.maxBodyBytes`. Estimate: about 25 ms per 1 MB JSON on a 2015 dual-core (unverified; measure).

### C2. Entity typing, merging, foreign keys and cardinality → inferred ER model (effort L, ~600 lines)
- **Decodes**: the backend's tables/collections, primary keys, foreign keys, relationship cardinality, embedded vs referenced design, join tables, polymorphic and single-table-inheritance columns. This is the "magic" part: a DB diagram of a site you never had schema access to.
- **Entity = SD object with an identity field** (`id`, `_id`, `uuid`, `pk`, `@id`, `nodeId`, `sys.id` for Contentful, `_id` + `_type` for Sanity, or the `{*}` map key). Objects without identity are value objects (embedded columns or jsonb).
- **Type-name evidence, scored** (highest wins, ties broken by count):
  - `__typename` 10 (Apollo adds it to every selection set by default, `addTypename: true`)
  - JSON:API `type` 10; OData `@odata.type` / `@odata.context` 10; JSON-LD `@type` 9; Sanity `_type` 9; Contentful `sys.contentType.sys.id` 9; Stripe-style `object` 9; Google `kind` 9; FHIR `resourceType` 9; Django serializer `{"model":"app.model","pk":...}` 9
  - ID-embedded type (Relay `Type:id`, `gid://x/Type/n`, GitHub legacy `04:User…`, TypeID prefix, prefix catalog `cus_` → Customer) 8
  - Apollo cache key `Type:id` 8
  - endpoint segment before the `{id}` slot, singularized 3
  - FK role names pointing at it (`user_id`) 2 each
  - parent key (`author`) 1
  - Alias endpoints (`/me`, `/self`, `/viewer`, `/account`) get weight 0 and are resolved by FK votes. In the prototype, `/api/me` resolved to `User` with votes `{"User":4,"Author":1}`.
- **Merging**, in order:
  - (i) Same explicit type name.
  - (ii) Shared identity: ≥1 common fingerprint, but only for globally unique formats (UUID, ULID, ObjectId, snowflake, prefixed). Small integers collide across tables, so they never merge by identity.
  - (iii) Jaccard(key sets) ≥0.7, same PK format and compatible field formats. Use MinHash with 64 permutations and LSH (16 bands × 4) only beyond 500 clusters; below that, exact pairwise.
  - Roles: `post.author` and `comment.user` both merge into User, and the role names are kept as relationship labels.
- **Foreign-key candidates**:
  - scalar `X_id` / `XId` / `X_uuid`; list `X_ids`
  - a reference stub `{id}`, `{__ref:"User:1"}`, Sanity `{_ref,_type:"reference"}`, JSON:API `relationships.k.data{type,id}`, HAL `_links.k.href`, Contentful `{sys:{type:"Link",linkType,id}}`
  - a field whose format equals another entity's PK format and whose name is a known role
- **FK scoring** for candidate field f → entity B:
  - `inc = |V(f) ∩ PK(B)| / |V(f)|`
  - `score = 0.45·inc + 0.30·name(f,B) + 0.10·fmtEq + 0.10·min(1, |V(f)|/5) + 0.05·coverage − 0.30·smallIntPenalty`, with `smallIntPenalty = 1` when both sides are ints with max < 1000 and inc comes only from values < 50.
  - Thresholds: score ≥0.75 and |V(f)| ≥3 → INFERRED-strong; ≥0.5 → INFERRED; name-only with no observed target → UNKNOWN dangling edge to `UNOBSERVED_<Role>`; name match with inc <0.5 over ≥10 values → CONTRADICTED.
  - These are classic inclusion-dependency features (Rostin et al. 2009; HoPF, Jiang & Naumann 2020), computed on keyed fingerprints instead of values.
- **Cardinality**, from the fingerprint multimap child → {distinct parents}:
  - nested array: 1:N, or N:M if any child appears under ≥2 parents
  - nested object or scalar FK: N:1 if any target is referenced by ≥2 sources, else "N:1 or 1:1 (unresolved)"
  - id list (`tag_ids`): N:M
  - Join entity: exactly 2 FKs plus ≤3 other fields (role, created_at), giving an N:M through `Membership`.
  - Optionality: presence and non-null ratio over n ≥10 observations gives "mandatory (observed)" or "optional".
- **Deduplication**: a nested `post.comments[]` plus `comment.post_id → Post` are one relationship. Merge them and upgrade it: two independent signals give INFERRED-strong. DBML maps nested to-many to the child side (`Ref: comment.post_id > post.id`, column name flagged as "inferred" if never observed). The prototype printed `post.comments < comment.id`, which is a mistake to avoid.
- **Polymorphic and STI**: a `<name>_type` + `<name>_id` pair (Rails `commentable_type`) is a polymorphic FK. Its PascalCase values are class names (schema, allowed by the enum policy) and give one edge per type. A `type` column with PascalCase values under one PK space is STI.
- **Embedded vs referenced**: an expanded child (≥3 keys beyond id) means eager-load/join (ORM `include`), or a document DB if it carries ObjectIds or `__v`. A stub means a reference. Mongoose subdocument arrays carry their own `_id` ObjectIds (a Mongoose default (unverified)), which is a strong Mongo/Mongoose hint.
- **Ground-truth channels**, CONFIRMED when present:
  - Apollo `__APOLLO_STATE__` (normalized `Type:id` keys + `__ref`)
  - Relay store records (`__id`, `__typename`)
  - normalizr / RTK `createEntityAdapter` `{ids, entities}`
  - TanStack `dehydratedState.queries[].queryKey`
  - JSON:API `included[]`
  - Firestore document paths `projects/p/databases/(default)/documents/users/{id}/orders/{id}` (collection/doc alternation gives parent-child subcollections)
  - PostgREST `select=*,author:users(*)` that returned 200 with embedded data (PostgREST embedding requires a detected FK; error `PGRST200` otherwise)
  - DB error grammars: Postgres `violates foreign key constraint "orders_user_id_fkey"` (default `<table>_<col>_fkey`, `_key`, `_pkey`), MySQL `CONSTRAINT ... FOREIGN KEY (...) REFERENCES ...`, Prisma `P2003`/`P2002`. Error texts must go through a parser that keeps quoted identifiers and drops `Key (col)=(value)` values (exact message texts (unverified); default suffixes per pgsql-docs thread).
- **Output**: `facts.dataModel = {entities[{name, nameEvidence[], conf, pk{field, fmt, generator}, fields[{name, fmt, nullable, presence, semantic}], instances, distinctIds, endpoints[]}], relations[{from, via, to, card, kind, inclusion, distinct, evidence[refs], conf, why}]}`, plus `datamodel.mmd` (Mermaid `erDiagram`: `||--o{` etc.; `..` dashed only for UNKNOWN; the confidence goes in the quoted label because Mermaid's `--`/`..` means identifying/non-identifying, not certainty) and `datamodel.dbml` (`>` many-to-one, `<` one-to-many, `-` one-to-one, `<>` many-to-many, with notes carrying confidence). The HTML report shows the text plus a tiny built-in SVG (≤30 entities, layered layout); Mermaid itself is not vendored.
- **Confidence**:
  - CONFIRMED = ground-truth channel, or two independent signals both measured (nesting + FK inclusion ≥0.9 with ≥5 distinct values).
  - INFERRED = single signal.
  - UNKNOWN = name only.
  - CONTRADICTED = as above.
  - The per-edge `why` lists features. Calibration: reliability diagram over the fixture corpus (section 7).
- **Prototype result** (`er.js`, synthetic 7-endpoint app): 7 entities. All 6 planted FKs recovered: Post-Tag N:M, Comment-Post, Comment-User, Order-User, LineItem-Product, Post-author-User via shared UUID. `coupon_id` was correctly left UNKNOWN (target never observed) and the DRF envelope was unwrapped. Output contained no planted raw value. Lessons fixed in the design: global node indices across documents (an off-by-document bug in v0), envelope unwrap, alias renaming, and nested/FK dedup.
- **Risk**: over-merging similar shapes (Address vs BillingAddress). Mitigation: require a PK for entities and same-format PKs for Jaccard merges. Also never claim the absence of a relation.

### C3. Identifier forensics catalog (effort M, ~450 lines + data file)
- **Decodes**: the ID generator and what it leaks: creation-time distribution, number of workers/processes/shards/nodes, DB engine and ORM hints, upstream systems of record.
- **Pure decoder table** (`src/analyzers/ids/catalog.js`; every row tested against a public vector, results in section 9):
  - **UUID**: version and variant. v1/v6 give a 60-bit 100 ns Gregorian timestamp (offset 0x01B21DD213814000), clock_seq and node (multicast bit → random node, else a MAC: count distinct only, never store it). v7 gives a 48-bit Unix ms. v3/v5 indicate name-derived IDs (detect only). v4 has no info.
  - **SQL Server NEWSEQUENTIALID()** is a byte-swapped v1. Its text form shows the version nibble as `xx1x` in group 3 (e.g. `-EC11-`), so undo the swap and decode as v1 (Microsoft says it wraps UuidCreateSequential with byte shuffling; exact positions (unverified), but the swap-back yields a valid v1 with the right time in the prototype). This is a strong SQL Server hint.
  - **COMB / EF Core sequential GUIDs**: a v4 nibble plus a monotonic common prefix in bytes 10-15 across records sorted by `created_at`. Detect only; this is a .NET + SQL Server hint.
  - **Time-ordered strings**:
    - ULID: Crockford base32; first 10 chars = 48-bit ms.
    - TypeID: `prefix_` + 26-char base32 UUIDv7; the type name is in the prefix.
    - KSUID: base62, 27 chars, 32-bit seconds since 1400000000.
    - MongoDB ObjectId: 4-byte seconds; a 5-byte per-process random value (older spec: 3-byte machine + 2-byte pid); a 3-byte counter with a random start.
    - Firebase RTDB push ID: 8 chars = 48-bit ms in the alphabet `-0-9A-Z_a-z`, plus 12 random chars incremented within one ms; the client clock is corrected only after connecting.
    - cuid v1: `c` + 8 base36 ms chars + counter, fingerprint and random parts (deprecated for leaking time; Prisma `cuid()` hint (unverified)). cuid2, nanoid (21 chars `[A-Za-z0-9_-]`) and Firestore auto-IDs (20 alphanumeric chars) are detect-only, with no time.
  - **Snowflake layouts**:
    - Twitter: shift 22, epoch 1288834974657; datacenter 5, worker 5, sequence 12 bits.
    - Discord: shift 22, epoch 1420070400000; worker 5, process 5, increment 12.
    - Instagram: shift 23; 13-bit shard, 10-bit sequence; epoch 1314220021721 (secondary sources only (unverified)).
    - Sonyflake: 39 bits of 10 ms, 8-bit sequence, 16-bit machine, start 2014-09-01 (from knowledge (unverified); the solver reproduces it on synthetic data).
    - Mastodon: 48-bit Unix ms + 16 bits of hashed sequence, so the low bits give no throughput.
    - TikTok-like: Unix s << 32 (per Unfurl's write-up).
    - LinkedIn-like: Unix ms << 22 (unverified).
    - CockroachDB `unique_rowid()`: timestamp + node ID, usually > 2^53 (docs). Exact bits (unverified), so it is left to the solver.
  - **Bit-reversed sequences** (Spanner `bit_reversed_positive`): IDs look uniform over 2^63, but reversing 63 bits yields small consecutive integers. Test: ≥5 IDs whose 63-bit reversals are all < 2^32 and dense. This reveals Spanner plus the row ordinal.
  - **Opaque but typed**:
    - Relay `base64("Type:id")` reveals GraphQL type names.
    - GitHub legacy `base64("04:User3407303")` and next-gen `U_` + base64url(msgpack `[0, 3407303]`) both decode to the same database ID (verified). GitHub says to treat them as opaque, which is fine for observation.
    - Shopify `gid://shopify/Product/123`.
    - Prefix catalog (vendored JSON data with source URLs): Stripe `cus_/pi_/ch_/pm_/sub_/in_/price_/prod_/evt_/acct_/txn_/cs_/seti_`, Clerk `user_/org_/sess_`, WorkOS `user_01…` (ULID), Paddle `ctm_/sub_/txn_/pri_/pro_`, Twilio `AC/SM/PN` + 32 hex, Slack `U/C/T/W`, OpenAI `chatcmpl-/asst_/thread_`, Auth0 `auth0|`/`google-oauth2|` (IdP connection), Okta `00u/00g/0oa`, AWS ARN, Azure resource paths, Spotify `spotify:track:`. Prefix rows are (unverified) until each one is checked against vendor docs. A match says "the backend stores a Stripe customer reference" (an FK to an external system of record), feeding C2 as an external entity.
  - **Hashids/Sqids-like**: per-field constant length 4-12, `[A-Za-z0-9]`, no separators, high entropy, sitting in the slot where siblings use ints. Detect only. Decoding with a salt found in client JS is a user decision (section 8, Q5).
- **Aggregations per (entity, idFmt)** (raw time lists live in worker/analyzer memory only):
  - creation-time histogram by month, buckets <3 suppressed
  - span (first/last month)
  - distinct worker/process/shard/node counts as lower bounds ("≥7 snowflake workers observed")
  - ObjectId per-process counter slope: IDs per second per app process (verified on synthetic data: 30/s and 4/s recovered exactly)
  - UUIDv1 distinct-node count = generating hosts
- **Output**: `facts.idForensics[{entity, field, format, generator, conf, timeSpan:{from:"2023-04", to:"2026-11"}, histogram, workers, processes, throughput, hints[]}]`. Plus fix B1-B3: ingest classifies URL ID segments into `{uuid7}`, `{objectid}`, `{snowflake:discord}`, `{int}`, with the per-run fingerprint kept separately.
- **Confidence**:
  - CONFIRMED format when the structure is unambiguous (version and variant bits valid; ObjectId inside Mongo extended JSON `$oid`; a typed prefix).
  - Generator INFERRED from layout plausibility: decoded times inside [2006-01-01, now+1 day] for ≥95% of values and monotone with any sibling `created_at`.
  - Generator CONFIRMED when the C4 solver matches the catalog epoch within 1 s.

### C4. Timestamps-in-IDs vs `created_at`: epoch/shift solver, skew and server timezone (effort S, ~150 lines)
- **Algorithm**: for pairs (id, t_created) with id ≥2^40, for every shift s ∈ {12..26, 32} and unit u ∈ {1, 10, 1000} ms, take ε_i = t_i − (id_i >> s)·u. The model with the smallest MAD(ε) wins, epoch = median(ε). Accept if MAD < 1 s and n ≥ 8. Report the catalog name if |epoch − catalog| < 1 s, else "custom epoch YYYY-MM-DD" (an organization-chosen date; month precision only). Prototype on synthetic data: Twitter, Instagram, Mastodon, Sonyflake, TikTok-like and a custom 2019-03-14 epoch all recovered with MAD 7-12 ms (330 ms for seconds-unit).
- **Extras from the same residuals**:
  - Δ = t_created − t_id: a median of a few ms means the ID was generated in the app just before insert. Large positive spread means `created_at` is assigned later or is backfilled/imported data.
  - A constant Δ of ±k hours on naive timestamps (no `Z`/offset) gives the server or DB local timezone offset (UTC+1, …). A step change between records across a DST date reveals the zone rule (Europe vs US).
  - The same comparison works for UUIDv7, ULID, KSUID and ObjectId (whole-second units).
- **Confidence**: INFERRED. CONFIRMED only for catalog epoch matches with n ≥ 15.

### C5. DB / ORM / framework fingerprinting from serialization (effort M, ~300 lines + data)
- **Timestamp grammar classifier** (per field, over all observations: fractional digit counts, separator `T`/space, suffix `Z`/`+00:00`/none). Verified on local runtimes in this session:
  - Node `toISOString` → exactly 3 digits + `Z`
  - Python `isoformat` → 6 digits (or none) + `+00:00`
  - Go `encoding/json` → 0-9 digits with trailing zeros trimmed (`.12Z`), local offsets kept
  - Java `Instant.toString` → 3/6/9-digit groups (`.120Z`, `.123400Z`); `LocalDateTime.toString` drops `:00` seconds (`2026-11-29T12:00`)
  - PHP `json_encode(DateTime)` → `{"date":"... .123456","timezone_type":3,"timezone":"UTC"}`
  - Carbon/Laravel ≥7 → 6 digits + `Z` (format string verified; Laravel docs say toJSON)
  - Ruby plain `to_json` → `2026-11-29 12:00:00 UTC`; Rails/ActiveSupport → 3 digits + `Z` (unverified)
  - Postgres `row_to_json(timestamptz)` → `2026-11-29T12:00:00.123456+00:00` (unverified: local cluster start was blocked by sandbox permissions)
  - .NET System.Text.Json → up to 7 digits (unverified)
  - MySQL `DATETIME` → `YYYY-MM-DD HH:MM:SS` with space and no fraction (unverified)
  - Mongo extended JSON `{"$date":...}`; DynamoDB `{"S":..}`/`{"N":".."}`; Firestore REST `{"timestampValue":...}` typed values
- **Other signals**:
  - Bigint-as-string beside numbers (snowflakes; Twitter `id_str`).
  - Decimal-as-string with constant scale (DRF `COERCE_DECIMAL_TO_STRING`, Rails BigDecimal, Prisma Decimal, node-pg numeric (unverified)) → `numeric(p,scale)`.
  - Money in minor units + ISO 4217 currency → Stripe-style.
  - Naming convention: snake_case (Rails/Django/Laravel/Hasura/PostgREST), camelCase (Prisma/Mongoose/Sequelize), PascalCase (.NET).
  - Timestamp column pairs: `created_at/updated_at` (Rails/Laravel); `createdAt/updatedAt` (Sequelize/Mongoose); `inserted_at` (Ecto/Phoenix); `date_created/date_updated` (Directus); `_createdAt/_rev` (Sanity); `sys.createdAt` (Contentful); `publishedAt` + `documentId` (Strapi v5) (all (unverified) individually).
  - Concurrency keys: `__v` (Mongoose), `lock_version` (Rails optimistic locking), `_rev` (CouchDB/PouchDB), `@odata.etag`.
  - Soft delete: `deleted_at` (Laravel SoftDeletes / paranoia), `discarded_at`.
  - Denormalized counters: `*_count` (Rails counter_cache), cross-checked against observed array lengths.
  - Hasura `affected_rows/returning/_aggregate`; PostgREST error `{code:"PGRST…",details,hint,message}` + `Content-Range: 0-24/*`.
  - Auto-increment step via GCD (C6). Spanner bit reversal (C3). Elasticsearch scroll IDs, whose structure decodes to search type, shard-context count and distinct node count (verified on the docs example).
- **Scoring**: naive-Bayes-style log-odds over independent signals, each with a hand-set likelihood ratio stored in the catalog, output as stack candidates with INFERRED and listed evidence. Never CONFIRMED from serialization alone. CONFIRMED only from an explicit artifact (an error string naming the engine, a `PG::`/`SQLSTATE` code already caught by `pii.js:30-36`, a `PGRST` code).
- **Cursor decoder** (pagination tokens from URLs, bodies and `Link` headers; raw values available at ingest/worker):
  - Relay `arrayconnection:<n>` (graphql-relay offset cursors, so offset-backed; prefix verified by encoding, library source (unverified)).
  - base64 JSON cursors: key names give sort keys, which hint at composite index columns.
  - DRF `o=/r=/p=` querystring in base64 (unverified).
  - Laravel `{"…","_pointsToNextItems":true}` (third-party confirmation).
  - PostGraphile `["natural",n]` / `["primary_key_asc",[…]]` (unverified).
  - DynamoDB `LastEvaluatedKey` typed `{"PK":{"S":"USER#…"}}`: single-table design; entity prefixes `USER#`, `ORDER#` give entity types and key schema; segments are kept as literal uppercase tokens and the rest as format classes.
  - ES `search_after` arrays.
  - Persist only: cursor kind, key names, value classes, offset magnitude (log2 bucket).

### C6. Passive cardinality and volume estimation (effort S, ~200 lines)
- **Sequential ints per entity**: k distinct, max m, min m₁, step g = gcd of consecutive differences.
  - g > 1 → `auto_increment_increment = g` (ClearDB uses 10 for its multi-primary setup; Galera n-node) → rows ≈ m/g.
  - MVUE N̂ = m′ + m′/k − 1 with m′ = m/g. One-sided exact CI [m′, m′·α^(−1/k)].
  - Simulated (N = 48213, k = 20, 2000 runs): mean N̂ = 48205, 95% CI coverage 0.960.
- **Validity gate (mandatory)**: a KS test of {id/m} against U(0,1).
  - p < 0.01 means the tank estimate is INVALID. The cause is recency feeds (a latest-20 feed gives p ≈ 6e-19) or own-record clusters (p ≈ 2e-11).
  - Fallback 1: high-water mark, "≥ m rows ever allocated (sequence value)", when the sample is concentrated at the top (m₁/m > 0.9).
  - Fallback 2: plain lower bound "≥ k" otherwise.
  - Additional invalidators, which yield NOT DETERMINED: non-integer formats, multiple shards (`{int}` with shard prefix bits), tenant-scoped counters (the same small IDs under different parents), IDs from ≤2 endpoints of one user, k < 5.
- **Growth**: an OLS of id against `created_at` gives inserts per day with R² (synthetic truth 1240/day → 1240.04, R² 0.99999). Across scans: compare N̂ or high-water marks from history (derived numbers only).
- **Snowflake-family throughput**: sequence > 0 at the same ms on the same worker is a lower bound of concurrent IDs per ms. Distinct workers count. ObjectId counter slope per process (C3).
- **Reporting**: always "INFERRED estimate", rounded to 2 significant figures, with CI, k, test p-value and invalidators. Scope note: about the authorized target only.

### C7. Semantic field typing and lifecycle/state inference (effort M, ~300 lines)
- **Semantic classes** from name + format (both required for PII classes):
  - money (`amount|price|total|*_cents|unit_amount` + currency sibling, ISO 4217 list vendored as data)
  - locale (BCP 47), country (ISO 3166), timezone (`Intl.supportedValuesOf('timeZone')`)
  - geo (lat/lng ranges or GeoJSON `{type:"Point",coordinates}`, a PostGIS / Mongo 2dsphere hint)
  - phone (E.164), email, URL (host class: first-party, CDN, S3/GCS bucket → infrastructure), hash (hex 160/256), etag, semver, slug, color
  - boolean flags `is_*/has_*`, counters `*_count`
- **Enum detection**: ≥20 observations, ≤12 distinct values, every value matching `^[A-Za-z][A-Za-z0-9_.:-]{0,31}$`, field not semantically personal.
- **Lifecycle**: for enum fields named `status|state|stage|phase|lifecycle`, record per-entity-instance (fingerprint) value sequences across observations within a scan (Record Flow) and optionally across scans (opt-in stable key, section 8). Edges a→b with counts give a Mermaid `stateDiagram-v2`.
- **State-dependent field invariants**: `published_at` null ⇔ `status=draft`; `cancelled_at` set ⇒ `status=cancelled`. Each invariant is reported as "held in n/n observations", INFERRED.

### C8. Privacy policy for data-model facts (effort S, ~120 lines: policy module + leak tests)
| Datum | At rest? | Form |
|---|---|---|
| Field and key names, type names, table, constraint and collection names | yes | through `safeKey`; names in ID-position slots become `{id}` |
| Raw field values, raw IDs, map keys, cursor values, MAC/node, ObjectId process bytes | **never** | at most HMAC-64 under the per-run key K_run, or a count |
| ID fingerprints | journal only, K_run | per-run and unlinkable across scans. Cross-scan linking needs an explicit opt-in (domain-separated `HMAC(K_install, "rs.id/1|"+v)`), never the secrets salt itself |
| Decoded per-record creation times | **never** | month histogram with buckets <3 suppressed, plus first/last month. The logged-in user's own `me` entity gets quarter precision only |
| Enum values | allowlisted | matches the token regex, seen in ≥2 distinct instances, field not semantically personal (name/email/phone/address/geo/dob/country/city), and either ≤12 distinct values or class-name-like (`*_type`, `__typename`) |
| Prefixes, ID-embedded type names, generator names, epochs | yes | an epoch is a public constant, or a custom one at month precision |
| Volume estimates | yes | rounded to 2 significant figures, with CI. Raw max ID never stored (in-memory only) |
| Error-message identifiers | yes | quoted identifiers only. `Key (col)=(value)` values and Mongo `dup key: {…}` values are dropped |
The leak guard (`src/redact/guard.js`) cannot catch IDs (they are not secret-shaped), so enforcement is structural: SD emits no string fields except names, plus a planted-ID canary test.

## 4. Moonshots

1. **Dating schema migrations from ID-embedded time ("schema archaeology").**
   - For each field of an entity with a time-bearing PK (UUIDv7, ULID, snowflake, ObjectId, sequential int with C6 regression), find the creation-time cutoff t* that best separates records where the field is absent or null from records where it is present. Score with a logistic or step fit; report only if the AUC is ≥0.95 and n ≥ 20.
   - Output: "column `tax_id` introduced ≈ 2025-Q2 (records created earlier never carry it)". Renames show up as one field disappearing at the same t* as another appears.
   - Feasibility: good on feed-heavy sites; only month or quarter aggregates are persisted.
   - MVP: the step-fit on the presence bit, inside the C2 analyzer (~120 lines).
2. **Business-rule invariants à la Daikon over JSON (worker-side, values dropped).**
   - Inside the worker, test a fixed grammar of invariants over numeric fields of one object and its child arrays:
     - `a = Σ child.b`, `a = Σ child.b·child.c`, `a = b + c − d`, `a ≤ b`, `a = round(b·k, 2)` with k constant across records (a tax or fee rate)
     - `count = len(array)`
     - implications between enum value and nullability
   - Keep an invariant only if it holds in ≥95% and ≥8 objects; persist the formula over field names plus its support. Example: "order.total = Σ line_items.amount + shipping − discount (14/14)", "vat = 0.19·net (constant k)".
   - Feasibility: medium. It needs a combinatorial cap (≤40 numeric fields per object, ≤3 terms) and a false-positive control (Bonferroni over tested formulas).
   - Prior art: Daikon (Ernst et al.), with the technique re-implemented, not vendored.
3. **Endpoint → table lineage ("un-ORM the API").** Treat each endpoint response as a view: which entities it projects, which joins (nesting) it materializes, filter keys (query params whose values equal FK fingerprints, e.g. `?user_id=` matches `me.id`), sort key (from monotone fields or cursors) and page size. Output a pseudo-SQL per endpoint: `SELECT posts.*, users(id,name) FROM posts JOIN users ON posts.author_id = users.id WHERE posts.user_id = :me ORDER BY created_at DESC LIMIT 20` with per-clause confidence. Feasibility: medium-high given C1 and C2, since all inputs exist. This is the most "magic" deliverable, and it feeds the authz angle (which endpoints filter by the current user).
4. **Fleet-size archaeology over scan history.** Distinct snowflake workers and ObjectId process values per month of ID creation time, from history across scans (counts only), give "ID-generating app processes went from ~4 (2024) to ~11 (2026)" and deploy/restart cadence (new ObjectId process values appear after deploys). Feasibility: low-medium. The lower-bound semantics must be stated honestly.
5. **Index inference from keyset cursors and sort stability.** Keyset cursor key sets (`{created_at, id}`) plus observed ORDER BY suggest composite B-tree indexes. Offset cursors (`arrayconnection:n`, DRF `o=`) on large N̂ suggest a deep-offset scan cost. This is report-only and INFERRED; it is a natural bridge to performance posture. MVP: a cursor decoder plus a monotonicity check (~80 lines).

## 5. Prior art

| Tool / paper | License | Borrow / how ours is better | URL |
|---|---|---|---|
| Unfurl (Obsidian Forensics) | Apache-2.0 (unverified) | Catalog of URL ID/timestamp decoders (TikTok, LinkedIn, Mastodon, Discord). Ours adds JSON-body coverage, the epoch solver, fleet/volume aggregates and a no-raw-values policy | https://github.com/obsidianforensics/unfurl |
| CyberChef | Apache-2.0 | Decoder recipes (base64/msgpack/UUID). Ours is automatic, typed, aggregated | https://github.com/gchq/CyberChef |
| epochconverter snowflake page | n/a (web) | Snowflake layout cross-check | https://www.epochconverter.com/snowflake |
| JXPLAIN (Spoth, Kennedy, Lu, Hammerschmidt, Liu, SIGMOD 2021) | paper | Per-instance collection-vs-entity disambiguation, which drives our map-object `{*}` rule | https://odin.cse.buffalo.edu/papers/2021/SIGMOD-JsonSchemas.pdf |
| Baazizi et al., parametric JSON schema inference (VLDB J. 2019) | paper | Type fusion/merge semantics for field unions (unverified citation detail) | (search: "parametric schema inference massive JSON datasets") |
| Rostin et al. 2009 FK discovery (ML); HoPF (Jiang & Naumann 2020); SPIDER/BINDER IND discovery | papers | FK feature set (inclusion, name, coverage) and PK/FK holistic scoring. Ours runs on keyed fingerprints and partial samples (unverified citation details) | (search titles) |
| quicktype | Apache-2.0 | Map-vs-class heuristics, naming/singularization | https://github.com/glideapps/quicktype |
| mitmproxy2swagger, Optic, Akita | MIT / MIT / Apache (unverified) | Traffic-to-OpenAPI path templating. Theirs stop at endpoints; ours goes to an ER model plus ID forensics | https://github.com/alufers/mitmproxy2swagger |
| dbdiagram DBML, Mermaid erDiagram | Apache-2.0 / MIT | Output formats only (text emitted, nothing vendored) | https://dbml.dbdiagram.io/docs/ , https://mermaid.js.org/syntax/entityRelationshipDiagram |
| Daikon | MIT-ish (unverified) | Invariant grammar idea for moonshot 2 | https://plse.cs.washington.edu/daikon/ |
| Clairvoyance, InQL, graphql-cop | Apache/various | **Active** schema recovery (field-suggestion probing, introspection). Explicitly NOT borrowed (see section 6) | https://github.com/nikitastupin/clairvoyance |

## 6. Must NOT do

- Send any request to enumerate or verify IDs: no ID+1/−1 probing, no fetching `/users/{n}` to test the tank estimate, no IDOR checks, no cursor tampering (editing a decoded offset), no replaying `next` links the page did not follow.
- Send GraphQL introspection or field-suggestion probes (Clairvoyance-style), or PostgREST `select=` embeds the page did not issue. Only page-originated traffic counts, and confirmation of an FK through PostgREST/DB errors is valid only when the page's own request produced it.
- Persist raw IDs, MACs, ObjectId process bytes, decoded per-record timestamps, cursor payload values, Hashids-decoded integers, or map keys. Do not reuse the stable install salt for ID fingerprints by default (durable pseudonyms of records and people).
- Decode Hashids with a salt lifted from client JS unless the user opts in (section 8, Q5). Never brute-force Hashids/Sqids alphabets or salts.
- Present the German-tank number as fact, or run it on samples that fail the uniformity gate. Never print "no relation" or "no foreign keys": absence is NOT DETERMINED.
- Call page functions in the main world (`__APOLLO_CLIENT__.cache.extract()`, Redux `getState()`) by default. They run page code (tamper/fingerprinting risk). Read only serialized blobs and storage. In-memory cache snapshots are an opt-in at most (Q3).
- Vendor GPL/AGPL code, or Mermaid/DBML renderers, without a user decision.

## 7. Tests & fixtures

- **Unit (pure, Node)**:
  - `test/unit/ids-catalog.test.js`: every decoder against the public vectors in section 9, which double as golden values. RFC 9562 v1/v6/v7 → 2022-02-22T19:22:22Z; Discord docs ID → 2016-04-30T11:18:25.796Z, worker 1, process 0, increment 7; ObjectId docs example → 2012-10-15T21:26:17Z; KSUID README → 2017-10-10T04:00:47Z; ULID examples; GitHub legacy and next-gen IDs → same DB id 3407303; ES scroll docs example → queryAndFetch, 1 shard, 1 node; Spanner reversal round-trip.
  - Negative cases: random 64-bit ints must not decode as a "plausible snowflake" for ≥99% of samples (plausibility window test). v4 UUIDs must never yield a time.
  - Solver tests: synthetic pairs per layout plus a custom epoch, MAD < 50 ms; ≥95% recovery at n = 8 with 0-40 ms jitter. Invalid when the pairs are shuffled (no stable epoch, so NOT DETERMINED).
  - Estimators: CI coverage within 0.93-0.97 over 2000 simulated draws. KS gate rejects latest-N and clustered samples. GCD step detection with steps 2, 3, 10.
  - SD: big-int preservation (`context.source`), map-object detection, caps and the `truncated` flag, envelope unwrap. A leak test plants 50 unique canary values (emails, UUIDs, ints, cursors) and asserts none appears in `rs.shape`, the bundle, reports or the HAR (extends the existing guard-zero tests).
  - B1-B3 regressions: `redactUrl` output for UUID/ObjectId/snowflake/`cus_`/short-cursor URLs becomes typed `{kind}` placeholders.
- **Fixture site `test/fixtures/sites/datamodel.js`** (new; same zero-dependency server style as `shop.js`):
  - An in-memory relational model generated from a seeded schema: User, Org, Membership (join), Post, Comment, Tag (N:M), Order, LineItem, Product, polymorphic Attachment (`attachable_type/id`), STI `type`.
  - Served through several API styles on different hosts: REST snake_case with DRF envelopes and decimal strings; JSON:API with `included[]`; GraphQL-shaped responses with `__typename` plus an SSR `__APOLLO_STATE__`; Mongo-ish `_id` ObjectIds with `__v`; snowflake string IDs with a custom epoch; a WS channel pushing graphql-ws `next` frames; a persisted `persist:root` in localStorage.
  - Ground truth = the seeded schema. Metrics: entity recall, FK edge precision and recall, cardinality accuracy, and the calibration curve (fraction correct per confidence label, which must be monotone: CONFIRMED ≥0.95, INFERRED-strong ≥0.85).
  - Volume ground truth: the sequence high-water mark and the seeded insert rate.
- **e2e**: scan the fixture (guest + session) and assert `datamodel.mmd` and `datamodel.dbml` exist; the FK set ⊇ ground-truth FKs that were observable; zero raw canaries on disk (grep the scan dir); the fixture server log proves no extra requests (observe-only, existing mechanism in `test/fixtures/server.js`).
- **Performance**: a 5 MB JSON feed and 2,000 WS frames in a worker on a throttled CPU (`--cpu-prof`). Budget ≤150 ms per MB SD time and ≤40 MB RSS growth; caps disclosed in `rs.shape.caps`.

## 8. User decisions

1. **Cross-scan record linking** (lifecycle across scans, growth per entity). Recommendation: **off by default**. If on, use a separate domain-separated key derived from the install salt (`HMAC(K_install, "rs.id/1|"+v)`), shown in the report as "pseudonymous record tracking ON".
2. **Time granularity for decoded creation times.** Recommendation: month histograms (k≥3) and quarter precision for the logged-in user's own account entity. Day granularity as an opt-in for public-content entities only.
3. **Main-world normalized-cache snapshot** (`__APOLLO_CLIENT__.cache.extract()`, Relay store) and IndexedDB object-store reads (`IndexedDB.requestData`, a local read with no network). Recommendation: IndexedDB/localStorage full reads of known cache keys **on** (local, passive); main-world function calls **off** (an opt-in labelled page-reported).
4. **Fix B3 at ingest** (typed placeholders for numeric and prefixed IDs in URLs). This changes the URL text in reports and HAR and breaks diff baselines once. Recommendation: **yes**, with a migration note in `diff.js` that maps the old `{n}` to the new `{int}`.
5. **Hashids decoding with a salt found in first-party JS.** Recommendation: **no** (detect-only), because it turns obfuscated IDs back into raw sequential IDs.
6. **Vendor data files**: the ID-prefix catalog (own JSON, about 15 KB, every row with a source URL) and the ISO 4217/3166 lists (public-domain facts, about 8 KB). Recommendation: yes, pinned and checksummed. The IEEE OUI registry for UUIDv1 MAC vendors (about 4 MB): **no** (privacy, size).
7. **Mermaid rendering in the HTML report.** Recommendation: emit text plus the tiny built-in SVG. Do not vendor mermaid.js (MIT, multi-MB).

## 9. Verification log

Verified by computation in this session (scratch code in `/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/datamodel/`; outputs in `selftest.out`, `estimators.out`, `er.out`):

**Identifier decoders** (`ids.js`, `selftest.js`):
- RFC 9562 vectors (recalled from memory; three independent encodings agree): v1 `C232AB00-9414-11EC-…`, v6 `1EC9414C-232A-6B00-…` and v7 `017F22E2-79B0-7CC3-…` all decode to 2022-02-22T19:22:22Z, matching the RFC's "2:22:22 PM GMT-05:00". The v1 node has the multicast bit set (random node), as the RFC vector states.
- Discord docs ID 175928847299117063 → 2016-04-30T11:18:25.796Z, worker 1, process 0, increment 7 (formula from Discord docs via search; matches a third-party decoder).
- Twitter 1541815603606036480 → 2022-06-28T16:07:40.105Z (date consistent with the search summary).
- MongoDB docs `507c7f79bcf86cd7994f6c0e` → 2012-10-15T21:26:17Z (matches the docs).
- ULID: `01ARYZ6S41…` → 1469918176385 (matches Elixir lib docs). The spec README example `01ARZ3NDEK…` → 2016-07-30T23:54:10.259Z.
- KSUID README example → 2017-10-10T04:00:47Z (epoch 1400000000 from memory; the result matches the README timestamp I recall, so (unverified-primary)).
- Firebase blog push ID `-JhLeOlGIEjaIOFHR0xd` → 2015-02-04 (the blog was published Feb 2015).
- cuid crate example → 2020-10-02.
- GitHub docs pair `MDQ6VXNlcjM0MDczMDM=` (→ "04:User3407303") and `U_kgDOADP9xw` (→ msgpack [0, 3407303]): same DB ID, so the format interpretation is verified.
- ES docs scroll ID: header "\x0dqueryAndFetch", 1 shard context, 1 node; prefixes `DnF1…` = queryThenFetch, `FGlu…` = include_context_uuid.
- Spanner 63-bit reversal round-trips.
- TypeID round-trip of the v7 vector.
- A NEWSEQUENTIALID-shaped string (synthesized by the documented Data1/2/3 swap) decodes to the right v1 time, while a naive read gives "version 14", which is the detection signal.

**Solver and estimators** (`estimators.js`, synthetic data):
- Epoch/shift solver recovers Twitter, Instagram, Mastodon, Sonyflake, TikTok-like and a custom epoch from 15-25 pairs.
- German tank: 95% CI coverage 0.960, mean MVUE 48205 vs N = 48213.
- KS gate p-values: latest-feed 6e-19, own-cluster 2e-11.
- GCD step 10 detected; insert-rate OLS 1240.04/day vs a truth of 1240.
- ObjectId per-process throughput recovered exactly (30/s, 4/s).

**ER prototype** (`er.js`, synthetic): 6/6 planted FKs, 1 correct UNKNOWN, 0 raw-value leaks. The v0 bugs it exposed (off-by-document index, envelopes, aliases) are reflected in C2.

**Serializer grammars**, run on real runtimes here:
- Node 22: `toISOString` 3 digits + Z; `JSON.parse` loses >2^53 ints; the reviver `context.source` works.
- Python 3.13: `isoformat` gives 6 digits / +00:00.
- Go: `encoding/json` trims to `.12Z`.
- Java: `Instant` uses 3/6/9 groups; `LocalDateTime` omits `:00`.
- PHP: `json_encode(DateTime)` gives the `{date,timezone_type,timezone}` object.
- Ruby: plain `to_json` gives "… UTC".

**Repo bugs B1-B3**: confirmed by running `redactUrl` on sample URLs.

**From web search (secondary summaries, not primary pages)**:
- Discord bit layout. Twitter epoch and 5/5/12 split. Instagram 41/13/10 (epoch 1314220021721 from a secondary source only).
- Mastodon 48/16 with a hashed sequence. Firebase push ID structure. GitHub ID migration example.
- ClearDB increment 10. Spanner bit-reversed sequences. CockroachDB `unique_rowid` = time + node, > 53 bits.
- TypeID structure. cuid1 deprecation. Laravel `_pointsToNextItems`. Laravel 7 toJSON. Postgres default constraint suffixes. PostgREST PGRST200.
- Mermaid cardinality and key syntax; DBML `> < - <>`. JXPLAIN authors.

**Unverified (marked inline)**:
- Field layouts: Sonyflake (beyond the solver), exact CockroachDB bits, LinkedIn shift, exact NEWSEQUENTIALID byte positions, the PostGraphile cursor format.
- Paging and serializer details: the DRF cursor token names, Rails/.NET/MySQL/Postgres JSON timestamp formats (the local Postgres cluster could not start due to sandbox permissions), Jackson defaults.
- Framework fingerprints: Mongoose subdoc `_id`, the framework column-name fingerprints, the vendor prefix rows, the licenses of Unfurl/Optic/Akita/Daikon, the Electron 28 V8 support for `context.source`, performance numbers.
- Network: primary sources (rfc-editor, ietf, datatracker) were unreachable from this sandbox (DNS blocked), so RFC facts rest on memory plus the self-consistent computation.
