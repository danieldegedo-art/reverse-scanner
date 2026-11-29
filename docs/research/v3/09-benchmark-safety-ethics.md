# v3 / 09: Proving the magic. Decoder Bench, calibration, privacy of the new outputs, legal and ethical guardrails, test health

Angle: we cannot call the "Magic Backend Decoder" magic, or call it honest, without (a) ground truth to score it against, (b) confidence labels whose precision has been measured, and (c) a proof that the new artifacts (OpenAPI, ERD, graphs, ID decodes) leak no values. This report designs all three, plus the in-product legal and ethical guardrails, and reports the health of the test infrastructure. Nothing here is legal advice.

## 1. TL;DR
1. **Decoder Bench v1 (zero-dependency):** add 11 synthetic fixture sites under `test/fixtures/sites/bench-*.js`. Each emulates one backend style (REST like Conduit, Petstore, a crAPI-like gateway with 3 services, GraphQL like DVGA, Socket.IO, Connect/gRPC-web, PocketBase, PostgREST/Supabase, RSC/server actions, an ID zoo, a flow state machine) and ships an `rs.bench-truth/1` ground-truth file. A pure scorer computes P/R/F1, ARI/V-measure and ECE. Thresholds ratchet in CI.
2. **Exercised-truth recall:** the fixture server already logs every request it serves (`test/fixtures/server.js:39-43`). Score recall against *what the page actually exercised*, not only against the full spec, so we never punish the decoder for staying observe-only.
3. **Calibration by construction:** a claim may be labelled CONFIRMED only if its rule-signature has Wilson-95% lower-bound precision >= 0.95 on the bench (that needs >= 73 error-free judged claims, or ~142 at 1% error). It must also survive leave-one-pass-out jackknife stability. Otherwise it is capped at INFERRED. The report prints a "Trust table" with the expected precision of each label, taken from a vendored, checksummed calibration data file.
4. **Canary sweep everywhere:** plant 12 types of fake PII and secret canaries (email, short email, @handle, username, person name, Luhn-valid card, valid-checksum IBAN, E.164 phone, UUIDv7, ObjectId, sensitive search text, article shingles). Assert they are absent from every output in 12 encodings (raw, URL-encoded, base64/base64url, hex, JSON/HTML/`\u` escapes, digits-only, 6-word shingles). Today's sweep checks only raw and URL-encoded fixture secrets (`test/e2e/m1-correctness.test.js:66-67`).
5. **Fix 6 real redaction gaps found here before the decoder multiplies them** (all checked by running the code):
   - short emails, @handles, card and phone numbers survive in URL paths and queries;
   - GraphQL GET `variables={"email":"a@b.co"}` survives verbatim;
   - WebSocket and SSE JSON keys skip `safeKey`;
   - an **unkeyed SHA-256 of every captured response body** is journaled, and a 22 ms dictionary attack recovered the email in a templated `/me` body;
   - `<title>` and h1 text and account-menu link text from logged-in views are stored raw;
   - the leak guard knows secrets only, not PII.
6. **Value-publication policy engine** (`src/redact/publish.js`):
   - OpenAPI examples are always synthesized from type and format, never taken from observations;
   - an enum literal is published only if it is code-attested (it appears as a string literal in first-party JS) or has k-support (>= 3 records, >= 2 states) and passes a safe-literal test;
   - ID-decoded timestamps are published only as month buckets over >= 5 IDs;
   - for cursors, only the structure is published.
7. **Authorization v2 and scope lock:**
   - the scope is the registrable domain plus hosts the operator declares, with a basis, a program URL and an expiry;
   - decoding runs only for in-scope hosts, and third-party APIs get integration-level facts only, labelled OUT OF SCOPE;
   - every exported artifact carries an `x-rs-provenance` stamp;
   - an opt-in "Disclosure pack" follows RFC 9116 and ISO/IEC 29147, and the tool never sends it itself.
8. **Test health:**
   - `npm run test:unit` fails 2 of 15 files without Electron, which silently hides 11 tests. The cause is `src/engine/crawl.js:13`, `metadata.js:10` and transitively `sourcemaps.js:9`. With an electron stub, all 87 tests pass.
   - Fix: split out the pure parsers, add a no-electron loader guard, and drop `npm ci` from the unit job.
   - Add Node coverage thresholds. Today: 90.2% lines and 55.3% branches of *loaded* files, but 21 files (2,636 lines) are never loaded by unit tests.

## 2. What exists today
**Honesty model.**
- `src/model/finding.js:16` uses the confidence values `confirmed|inferred|unverified|unknown`. Paywall claims use a second vocabulary, `CONFIRMED/INFERRED/UNKNOWN/CONTRADICTED` (`src/report/paywall-section.js:19`).
- There is no CONTRADICTED in findings and no numeric confidence anywhere. Nothing has been measured: no label has an empirical precision.
- `makeFinding` enforces evidence refs (`finding.js:33-36`), which is good. But a label is a free choice of each analyzer author.

**Goldens and replay.**
- `test/lib/golden.js:11-26` normalizes *text* reports only: timestamps, ports, durations, `/tmp` paths.
- `compareGolden` **auto-creates a missing golden and passes** (`golden.js:33`). A deleted golden, or a new artifact whose golden was never committed, is therefore green in CI.
- `tools/replay.js:26-42` rebuilds bundle and report from the journals. Replay identity is asserted only in e2e (`test/e2e/m2-pipeline.test.js:44-46`), which needs Electron and xvfb. Unit tests never exercise `tools/replay.js`.
- There are no JSON canonicalization helpers, so per-run HMAC values would break any golden of a JSON artifact.

**Leak guard and sweeps.**
- `src/redact/guard.js:9-38` runs the secret `PATTERNS`, JWT and PEM over every journal line (`src/store/journal.js:36`) and every report.
- It has no PII tier, even though the detectors already exist in `src/analyzers/content/pii.js:6-9` (email, E.164, IBAN with mod-97, Luhn card, test-card list) and are used only for counting.
- e2e sweeps check `.includes(value)` of each `site.SECRETS` over all state-dir files (`m2-pipeline.test.js:51-57`, `m4-capture.test.js:89-95`, `m9-history.test.js:49`), plus URL-encoding in `m1-correctness.test.js:66-67`.
- No sweep checks base64, hex, JSON escapes, shingles, PII or the renderer IPC/log stream.

**Redaction gaps** (verified with `scratchpad/eval/redact-probe.js` against the real `src/redact/mask.js`):

| Input | Output today | Why |
|---|---|---|
| `/users/bob@ex.io/profile` | unchanged | `looksTokenSegment` ignores segments < 20 chars (`mask.js:44`) |
| `/@johnsmith`, `/u/janedoe` | unchanged | slug rule (`mask.js:46`) |
| `/cards/4111111111111111`, `?ref=4111111111111111` | unchanged | all-digit segments are kept for templating (`mask.js:43`); query values < 20 chars pass (`mask.js:51-58`) |
| `/phone/+14155551234` | unchanged | same |
| `?q=jane doe cancer` | unchanged | free-text search is personal data |
| `/graphql?...&variables={"email":"a@b.co"}` | **unchanged** | `looksSensitiveValue` email regex anchors on `$` (`mask.js:30`); the parameter name `variables` is not sensitive |
| `/v1/reset/abc123def456` | unchanged | 12-char reset token |
| `guardValue("4111... jane.doe@example.com")` | unchanged | guard has no PII tier |

**Other leaks found in the code:**
- `src/engine/pass.js:157-160` `jsonKeys()` (WebSocket/SSE keys, emitted at `:363`, `:366`) does **not** apply `safeKey`. `src/shared/capture-helpers.js:54` `topLevelKeys()` does. An email-keyed WebSocket JSON map therefore lands in the journal and in report section 7. (The `safeKey` probe correctly masks `alice@example.com` but keeps `4111111111111111`, `+14155551234` and `Jane Doe`.)
- `src/workers/tasks.js:29-36` computes **unkeyed** sha256 and sha384 of every captured body. `pass.js:305` journals them, `src/collectors/network.js:154` copies them, and the HAR comment repeats them (`src/report/formats.js:87`).
  - For JS and CSS this is right (SRI, retire, diff).
  - For small JSON or HTML bodies of a logged-in pass it is a confirmation oracle. `scratchpad/eval/hash-dict.js` recovered `user4711@corp.test/pro` from the hash of `{"email":…,"plan":…}` in 14,135 tries and 22 ms.
- `src/collectors/inpage/domscan.js:45-52` keeps up to 5 text samples per heading tag. `:153-165` keeps 40-char texts of login/account links ("Hi, Quillon ▾"). `dom.title` is kept too. `src/redact/ingest.js:263-284` `redactDomResult` does not touch them, and `src/report/txt.js:196,210-211` prints the title and h1.
- Screenshots are on in the standard and deep profiles (`src/engine/profiles.js:23,28`): 320-px JPEG q40 (`pass.js:546-550`). A string sweep cannot inspect pixels. The "text is not legible" comment (`pass.js:535`) is (unverified) for large headings.

**Authorization and scope.**
- The UI tick is per scan (`renderer.js:125-128`; IPC refuses without it at `src/app/ipc.js:102,136`). The engine preflight compares the **exact hostname** (`src/engine/runner.js:84-89`).
- First-party analysis widens to the registrable domain (`src/analyzers/derive.js:129-136`). The crawl stays on the same host plus declared hosts (`crawl.js:3-6`).
- No basis, expiry, program URL or scope list is recorded. Third-party traffic is analyzed with the same depth as first-party traffic.
- `metadata.js` fetches `security.txt` (opt-in) but keeps only presence, contact yes/no and expiry. There is no disclosure workflow.

**Test health** (ran `npm run test:unit`, Node 22.23.5, no `node_modules`):
- Result: 78 reported, **76 pass, 2 fail**: `test/unit/m11-crawl.test.js` and `test/unit/m8-posture.test.js` fail with `Cannot find module 'electron'`. The require stacks run through `src/engine/crawl.js:13` and `src/engine/metadata.js:10`, and `sourcemaps.js:9` would fail next.
- Because each crashes at load time, its **11 tests (2 + 9) never run** and show up as just 2 failures.
- With a scratch `Module._load` stub for `electron` (`scratchpad/eval/electron-stub.js` via NODE_OPTIONS), **87/87 pass**.
- README.md:96 says "pure logic only (no Electron needed)", which is false.
- CI hides the problem: the unit job runs `npm ci` (`.github/workflows/ci.yml:21`). That downloads the ~100 MB Electron binary, and `require("electron")` then returns a path string with no APIs, so the destructured `session` is `undefined` and nothing crashes.
- e2e silently *skips* (still green) when Electron or xvfb is missing (`test/e2e/harness.js:27-31`). A broken Electron install in CI would therefore pass.

**Coverage:**
- No coverage is measured anywhere.
- My run with `--experimental-test-coverage` (Node 22): 87.39% lines / 52.50% branches / 64.34% functions as-is, and **90.24 / 55.26 / 69.53** with the electron stub.
- Weakest files: `report/static-section.js` 9% branches, `posture-section.js` 25%, `paywall-section.js` 11%, `collectors/network.js` 39%, `redact/ingest.js` 33%.
- Node reports only loaded files. 21 files with 2,636 lines are never loaded by unit tests: `engine/pass.js` (871), `runner.js` (333), `app/*` (572), inpage collectors (272), `tools/replay.js` and others.

## 3. Capabilities to add (ranked by leverage)

### C1. Decoder Bench v1: synthetic fixtures + truth files + pure scorer (L, ~1,500 lines incl. fixtures)
**What it proves.** Every decoder claim type gets a number: "endpoint templates F1 0.93 on Bench v1". It is the only way to turn "magic" into a measured property, and the only input calibration (C3) can use.

**Design.** Each fixture `test/fixtures/sites/bench-<style>.js` exports `hosts`, `handle()` (the existing server contract) and `TRUTH`. TRUTH may be a sibling `bench-<style>.truth.json`. All traffic is made **by the fixture page's own JS** (or by a test-only driver, see C8), so the scanner stays observe-only. The truth schema `rs.bench-truth/1`:
```
{ endpoints:[{method, template, service, protocol, auth:"none|cookie|bearer", exercisedBy:"load|flow|never"}],
  schemas:{ "<METHOD template>": { request: <JSON Schema>, response: { "<status>": <JSON Schema> } } },
  entities:[{name, fields:[{name,type,format?}], relations:[{to, card:"1:1|1:n|n:m", via}]}],
  services:[{name, hosts|pathPrefix, stack:[{tech, version?}]}],  protocols:[{endpoint, kind}],
  ids:[{endpoint, jsonPath, kind, epochMs?, tsMs?}],  flow:{nodes:[...], edges:[[from,to,trigger]]},
  canaries:[<canary ids planted in this site>] }
```
**Fixture set** (each emulates one style; none needs docker):

| Fixture | Emulates | Ground truth it carries |
|---|---|---|
| bench-conduit | RealWorld/Conduit REST: `/api/articles/{slug}`, `/api/profiles/{username}`, `Authorization: Token` JWT, limit/offset | trimmed copy of `specs/api/openapi.yml` (MIT); username canary in path |
| bench-petstore | OAS3 Petstore: `/pet/{petId}`, `findByStatus?status=available` | trimmed `openapi.yaml` (Apache-2.0); code-attested enum `available/pending/sold` |
| bench-gateway | crAPI-like gateway: `/identity/api/*` (int IDs, `Server: Apache-Coyote`-style errors), `/community/api/v2/*` (ObjectId, Go-style errors), `/workshop/api/*` (UUID, Django-style errors) | services list (ARI target), stacks, entities across services |
| bench-graphql | DVGA-like: POST `/graphql`, APQ GET `?extensions={persistedQuery…}`, `graphql-transport-ws` subscription | SDL subset; canary inside variables |
| bench-socketio | Engine.IO v4 framing `0{…}`, `40`, `42["evt",…]`, long-poll fallback | event names + payload key sets |
| bench-connect | Connect unary JSON `POST /pkg.v1.Svc/Method` with `Connect-Protocol-Version: 1`; gRPC-web `application/grpc-web+proto` 5-byte frames | `.proto` subset (field numbers, wire types) |
| bench-pocketbase | `/api/collections/{c}/records?page&perPage&filter&expand`, 15-char IDs, SSE `/api/realtime` | collections schema |
| bench-postgrest | Supabase-style `/rest/v1/{table}?select=*,author(*)&id=eq.5`, `Content-Range`, Phoenix realtime frames | SQL DDL (FKs = relations) |
| bench-rsc | Next-like `text/x-component` flight, `RSC: 1`, `Next-Action` server actions | action IDs to routes |
| bench-ids | IDs from known generators with known times: UUIDv1/v4/v6/v7, ULID, ObjectId, Snowflake (Twitter epoch 1288834974657, Discord 1420070400000), KSUID, nanoid, cuid2, sequential int, plus random 128-bit decoys | kind + timestamp per ID |
| bench-flow | landing to pricing to signup to checkout to success (auto-navigating page JS) | state machine |

**Matching rules and metrics** (`test/bench/score.js`, pure; prototype in `scratchpad/eval/scorer-proto.js`):
- **Endpoint templates.** Normalize first: method uppercase; strip the `servers[].url` base path; collapse `//`; drop the trailing slash; map every `{name}` to `{}`. Then compare:
  - **Structural match:** same segment count, and every segment pair is equal literals or both params.
  - **Under-generalized:** the predicted template is a literal instance of a GT template (`/api/profiles/jake` vs `/api/profiles/{username}`). Report it separately and count it against precision (it is also a privacy defect).
  - **Over-generalized:** predicted `/user/{}` where GT has literal siblings (`/user/login`). Counts as FP.
  - Assignment is greedy-unique per method (templates are unique).
  - Report P, R and F1 twice: `R_full` against all GT endpoints, and **`R_exercised`** against GT endpoints that hit the fixture server log during the scan. Only `R_exercised` is gated.
  - Endpoints that appear in the server log but not in the spec count as TP (spec drift), and the drift is reported.
- **Schemas.** Flatten each JSON Schema to the set `{(jsonPath, type)}`, e.g. `$.article.tagList[]:string`.
  - Field F1 on paths; **type accuracy** on matched paths.
  - Accuracy for required vs optional, nullable, and `format` (date-time, uuid, email, uri).
  - Map detection: `additionalProperties` vs fixed keys.
- **Entities and relations.** Match entities by normalized name (lowercase, singularized, prefix-stripped) and field-Jaccard >= 0.5 (Hungarian assignment, n < 30). Score relations as F1 over triples `(A, B, card)`, plus cardinality accuracy.
- **Service clustering.** Labels are the GT service of each endpoint. Score with ARI (Hubert & Arabie):
  `ARI = (Σ_ij C(n_ij,2) − Σ_i C(a_i,2)·Σ_j C(b_j,2)/C(n,2)) / (½(Σ_i C(a_i,2)+Σ_j C(b_j,2)) − Σ_i C(a_i,2)·Σ_j C(b_j,2)/C(n,2))`
  and V-measure `V = 2hc/(h+c)`, `h = 1 − H(C|K)/H(C)`, `c = 1 − H(K|C)/H(K)`.
  Prototype check: merging 3 services into 2 gives ARI 0.444 and V 0.734.
- **Tech stack.** Per-technology P/R; version accuracy at major and at major.minor; "NOT DETERMINED" is excluded from P and counted for coverage.
- **Protocols.** Confusion matrix over {REST-JSON, GraphQL-HTTP, GraphQL-WS, gRPC-web, Connect, JSON-RPC, tRPC, SSE, raw-WS, Engine.IO/Socket.IO, Phoenix, RSC-flight, server-action}; accuracy and macro-F1.
- **IDs.** Kind accuracy; timestamp error `|decoded − true|` must be <= the generator's resolution; epoch-inference accuracy. **False-decode rate on decoys** must be 0: random 128-bit values must yield UNKNOWN.
- **Flows.** Match nodes by URL template, then compute normalized graph edit distance `GED/(|V1|+|E1|+|V2|+|E2|)`. Exact A* is fine for graphs under 15 nodes; above that, fall back to edge-set F1.
- **Thresholds.** `test/bench/thresholds.json` holds a per-fixture minimum for each metric. A ratchet script fails CI on a drop of more than 0.01 and prints the new numbers to paste when they rise.

**Runs:** in the e2e-linux job (Electron + xvfb is already there) and, through recorded journals (C6), in the unit job without Electron. **Risk:** synthetic fixtures overfit the decoder to our own idea of each style. C8 (real apps) and M1 (procedural twins) counter that.

### C2. Canary sweep + PII guard tier + redaction-gap fixes (M, ~500 lines)
**Canary registry** `test/lib/canary.js`. Canaries are assembled at runtime like `flow.js:24-35`, and the generator is prototyped in `scratchpad/eval/canary-proto.js`. Types:
- email `qv.canary.<hex6>@canary-mail.test` and a short email `c7@cx.io`;
- @handle, username, person name "Quillon Vardema";
- a Luhn-valid non-test card (generated: `4000774120931557`) and a mod-97-valid IBAN (`DE68370400440532099999`);
- E.164 phone, UUIDv7, ObjectId;
- a fake JWT (`eyJ…` built at runtime);
- sensitive search text "canary hernia diagnosis";
- unique article sentences, swept as 6-word shingles;
- a fake GraphQL variable value, a protobuf string `pb-canary-xyzzy`, a WebSocket payload value, and a cursor `{"id":<canary>}`.

All the PII canaries are detected by `content/pii.js` (verified: email 2, phone 1, IBAN 1, card 1).

**Planting:** every bench fixture and the existing flow, multi and shop sites. Places:
- URL path segments and queries;
- JSON bodies, including map keys (`{"<email>":{…}}`);
- headers, cookies, storage;
- WebSocket and SSE frames, protobuf strings;
- `<title>`, h1 and the account menu;
- GraphQL variables, both inline-literal and in GET.

**Sweep `variants(v)`:** raw, lower and upper case, `encodeURIComponent`, `encodeURI`, `+` for space, JSON-escaped, `\uXXXX`-escaped, HTML-entity, base64 (unpadded), base64url, hex, digits-only (for card and phone), and 6-word shingles for text >= 8 words. The prototype caught a base64'd email and a URL-encoded search string.

**Targets:**
- every file under the state dir: `.gz` decompressed; journals, bundle, txt/html/md/sarif/har, diff, history, blobs;
- the new artifacts: `openapi.json`, `erd.mmd`/`erd.json`, `graph.json`, `asyncapi.json`, `schema.graphql`, `*.proto`;
- the captured IPC progress stream, stdout and stderr.

**Assertion:** zero hits, and `guardHits === 0` **and** `piiGuardHits === 0`.

**Guard tier 2** (`src/redact/guard.js`). Add `guardPii(text)`, which reuses the `pii.js` regexes (email, Luhn card that is not a test card, mod-97 IBAN, E.164) and masks to `[RS-PII:email:len=N]`.
- Apply it to decoder artifacts and report text *always*.
- Apply it to journal lines only for non-allowlisted fields. CSP `report-uri mailto:` and `security.txt` contacts are public role addresses; keep them as `mailto:…@domain`.
- Counted hits are surfaced as a coverage finding "redaction bug" (a test failure in CI).

**Gap fixes** (ingest-time, in `src/redact/mask.js` and `src/engine/pass.js`):
1. `looksTokenSegment`: also redact any segment containing `@` (after decoding), a leading `@` handle, an E.164 number, a Luhn-valid 13-19-digit run, or a mod-97 IBAN. Keep short all-digit IDs (< 13 digits) for templating.
2. `redactQueryValue`: redact values of `q|query|search|s|term|keyword` (free text). JSON-looking values (`{`/`[`) go through a structure-preserving walk: keep the key names and replace each value with its `valueShape`. That covers GraphQL GET `variables`/`extensions`, with `persistedQuery.sha256Hash` kept as code identity. Fix the email regex to unanchored `/[^\s@"]+@[^\s@"]+\.[a-z]{2,}/i`.
3. `jsonKeys` (`pass.js:157-160`): use `safeKey`. Add map detection: if >= 5 keys all look like IDs, emails or dates, emit `["{map:<shape>}"]` instead.
4. Body hashes: keep unkeyed sha256/sri only for `script|stylesheet|font|image|wasm|manifest`. For `document|xhr|fetch|other` bodies, journal `hmac = HMAC-SHA256(installSalt, body)` (the existing salt plumbing in `runner.js:93`). The guest-vs-session equality check (`posture/checks.js:296-300`) and retention (`history.js:57`) keep working within an install.
5. **Identity-echo scrub.** The body worker builds an in-memory set of identity strings: values of fields named `email|username|login|handle|name|first_?name|last_?name|display_?name|phone` in session-pass JSON, plus optional operator-entered "my identifiers", stored encrypted with the session record. These strings are masked in titles, headings, link texts, path segments and enum candidates. The journal is re-scrubbed during the existing close-time gzip (`journal.js` close()) as a stream transform, so values learned late still never rest on disk. The set lives in memory only and is never written.
6. DOM text samples of session passes go through `guardPii` + identity-echo. h1 samples are kept only when they are identical in the guest pass (public page chrome).

**Privacy compliance:** all checks run on data already in memory; no new requests are made.

### C3. Calibrated confidence and a self-reported expected precision (M, ~400 lines)
**Unify the labels.** Findings and claims get `label ∈ {CONFIRMED, INFERRED, UNKNOWN, CONTRADICTED}` and `p ∈ [0,1]` (the calibrated precision of the rule-signature). Map the old `unverified` to INFERRED with `tags:["not-validated"]`. Keep `CONFIDENCES` backward-compatible in the bundle by adding `contradicted`.

**What "calibrated" means, per label:**

| Label | Contract (measured on the bench) | Gate |
|---|---|---|
| CONFIRMED | empirical precision >= 0.97 point estimate **and** Wilson-95% LB >= 0.95 over >= 73 judged claims of that rule-signature | plus direct evidence and jackknife stability (below); otherwise demote |
| INFERRED | precision in [0.60, 0.97); the stated `p` must be calibrated: **ECE <= 0.05** over all INFERRED claims (10 bins) | below 0.60 nothing is emitted as a claim (a hypothesis appendix only) |
| UNKNOWN | abstention. "Abstention validity" >= 0.8: share of UNKNOWNs where the tap/server log shows the fact was not observable (no exercising request) | never printed as "none found" |
| CONTRADICTED | >= 2 evidence items imply incompatible values. "Conflict validity" >= 0.9: GT shows real variation (versioned type, A/B, per-state difference) or a real anomaly | never auto-resolved to CONFIRMED |

Sample sizes, computed with `scorer-proto.js`: a Wilson LB of 0.95 needs n >= 73 with zero errors (n ≈ 142 at 1% error). An LB of 0.97 needs n >= 125 (≈ 290 at 1% error). A rule-signature with too few judged bench claims is capped at INFERRED with reason "insufficient calibration data (n=…)".

**Rule-signature** = claim family + evidence features. Example for an endpoint template: "param segment seen with >= 3 distinct concrete values of one type + code-attested route string". Bench counts per signature go to `vendor/calibration/decoder-bench-v1.json`: `{family, signature, tp, fp, unjudged, n, wilsonLB, p}`. The file is checksummed in `vendor/VENDOR.json`, a DATA file like the PSL. Small-n signatures borrow strength from their family through a Beta prior: `p = (tp + α·p_family)/(n + α)` with α = 10.

**Runtime self-checks** (cheap, pure; they demote but never promote):
- **Jackknife stability:** rerun the decoder's reducers with each pass left out (<= 10 passes). If more than 1 rerun loses or alters a claim, CONFIRMED drops to INFERRED.
- **Cross-state agreement:** a schema field observed in both guest and session with conflicting types becomes CONTRADICTED.
- **Evidence floor:** a CONFIRMED schema field needs >= 2 independent responses (distinct requestIds) or 1 response plus a code-attested key literal.

**Self-report.** A new report section, "How much to trust this decode", lists per family:
- the count per label;
- the bench precision and its Wilson interval, e.g. "CONFIRMED endpoint templates: 41 here; bench precision 0.99 [0.98-1.00], n=412, Decoder Bench v1 @<commit>";
- this scan's contradiction rate and stability rate;
- the caveat "calibrated on synthetic + 6 OSS apps; real-world precision may be lower".

Bench-only output: reliability diagrams (10 bins, accuracy vs mean p) in `test/bench/out/report.html`, plus the Brier score. **Risk:** distribution shift. M3 gives owners a per-target check.

### C4. Value-publication policy engine `src/redact/publish.js` (M, ~350 lines)
One module decides every value that may appear in a decoder artifact. The default is **no value**.
- **OpenAPI `example(s)`:** synthesized from type and format only: `"string"`, `0`, `true`, `"2000-01-01T00:00:00Z"`, `"00000000-0000-4000-8000-000000000000"`, `"user@example.com"` (RFC 2606). Observations go into `x-rs-observed: {count, distinct, lenMin, lenMax, shape, nullRate}`, which holds no values.
- **Enum literal** `v` of field `f` is published iff **all** of:
  1. safe-literal `/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$/` (no spaces, `@` or `+`);
  2. not PII- or secret-shaped (`pii.js`, `PATTERNS`, UUID/ULID/ObjectId, hex or base64 >= 16, all-digit >= 5, date);
  3. if `len >= 12`, Shannon entropy < 3.0 bits/char;
  4. **code-attested** (`v` is a string-literal token in first-party JS, from the existing tokenizer, `src/analyzers/js/tokenizer.js`) **or k-supported** (>= k=3 distinct records, by distinct sibling ID or body HMAC, across >= 2 contexts: states, sessions or loads);
  5. field cardinality <= 12 and `distinct/observations <= 0.5`;
  6. the field name is not on the personal-key list (`name|email|phone|address|street|city|zip|postcode|dob|birth|gender|title|bio|comment|message|body|text|description|note|search|query`).

  Otherwise publish `x-rs-enum: {distinct:n, published:false, reason}`. This is k-anonymity (Sweeney) applied to vocabulary: no literal seen once, for one person, is ever published.
- **ID decodes.** An ObjectId, UUIDv1/6/7, ULID, Snowflake or KSUID timestamp on a user's record is personal data: it relates to an identifiable person, e.g. when that person posted. Publish per ID-kind and endpoint only `{kind, epoch, count, tsRangeMonth:[YYYY-MM, YYYY-MM]}`, and only when count >= 5. Never publish per record, and **never** decode the session user's own account ID. Snowflake worker/datacenter bits (infrastructure) may be published as counts of distinct values. For sequential integers, publish "monotonic; observed span bucket" (10^k). A growth-rate estimate (German-tank style) is business-sensitive, so it is an explicit opt-in toggle.
- **Path templates:** a literal segment is published only if it is code-attested or constant across >= 2 distinct parents or values. Everything else becomes `{name:type}` (this fixes the `/profiles/jake` under-generalization, a privacy issue).
- **GraphQL:** operation documents are code. Keep them after replacing inline literals with `$__litN: <Type>` and running the guard. Keep variable names and declared types; never values.
- **Protobuf / gRPC-web:** field number, wire type and length; for strings, only `{utf8:bool, len, shape}`.
- **WebSocket / Socket.IO:** event names pass the safe-literal and code-attested test; payloads keep key paths and shapes only.
- **Cursors:** decode base64/base64url/JSON, then publish the structure ("Relay offset cursor `arrayconnection:<int>`", "keyset on (created_at, id)"), never the values.

### C5. Authorization v2, scope lock and guardrails (S/M, ~250 lines)
**Legal frame** (high level, not legal advice):
- **US CFAA:** *Van Buren v. United States* (2021) reads "exceeds authorized access" as a gates-up-or-down test. Passive use of the access you were given, in the browser you were given, is inside the gate. The DOJ charging policy of 2022-05-19 says good-faith security research should not be charged, and it limits ToS-only theories. Neither binds civil suits or state law.
  - *hiQ v. LinkedIn* (9th Cir. 2022): scraping public data is likely not a CFAA violation, but hiQ later lost on **contract** (unverified detail). So ToS still matter as contract.
- **UK Computer Misuse Act 1990:** s.1 covers unauthorised access and s.3A covers supplying articles. The government is reviewing it. A Feb 2026 amendment proposal asked for a review of a statutory defence for legitimate research, and 2026 reporting describes a narrow, scanning-focused proposal (unverified details). Do not rely on a defence existing yet.
- **EU Software Directive 2009/24/EC:**
  - Art. 5(3) lets a lawful user observe, study and test a program's functioning to find its underlying ideas and principles while loading or running it. That fits analysis of the client JS the site ships.
  - Art. 6 allows decompilation only for interoperability, under conditions.
  - Art. 8: contract terms contrary to Art. 5(2)/(3) and 6 are void.
  - CJEU *SAS Institute* (C-406/10): functionality, programming languages and data-file formats are not protected expression.
  - (Quoted from memory; EUR-Lex was unreachable, so unverified wording.)
- **US DMCA §1201:** (f) covers interoperability reverse engineering and (j) security testing. The Copyright Office's good-faith security-research exemption was renewed in the 9th triennial rule (89 FR 85437, 2024-10-28), and the 10th proceeding started 2026-06-09. The decoder circumvents nothing: it only observes what is delivered.
- **GDPR:** the operator is the controller of the personal data the tool incidentally processes (their own and third parties' data rendered on pages).
  - Art. 6(1)(f) with Recital 49 (network and information security) is the likely basis.
  - Arts. 5(1)(c), 5(1)(e) and 25 demand minimisation, storage limitation and protection by design, which is exactly C2 and C4.
  - Keyed HMACs are pseudonymous, and still personal data for whoever holds the key. CJEU *EDPS v SRB* (C-413/23 P, 2025-09-04) says pseudonymised data may not be personal data for a recipient without reasonable means of re-identification. So **shared reports should use the per-run salt**, and the stable per-install salt stays local.
  - Art. 9 special categories (health, religion and so on) are never published, even as enum vocabulary inferred from data.

**In-product guardrails:**
1. **Authorization record v2**, stored locally and not secret: `{registrableDomain, hosts:[…], basis: owner|written-permission|bug-bounty|other, programUrl?, expires?, note?}`. It is shown and stamped into `bundle.scan.authorization`, the report header and every exported artifact (`info.x-rs-provenance: {scanId, scope, basis, at, tool}`). The engine preflight checks the requested host ∈ scope and `expires > now`. Scans keep refusing without the tick (`runner.js:84-89`).
2. **Scope lock for decoding.** In scope: the authorized registrable domain plus declared hosts. Cross-domain first-party API hosts (e.g. `api.brand-cdn.net`) are *suggested*, never auto-added, using evidence the page itself generated: CORS ACAO equal to the target origin, the target's Authorization header sent, or cookies in the same site. A suggested host is decoded only after the operator adds it.
3. **Third-party APIs** (Stripe, Auth0, Algolia, analytics…): keep integration facts only (vendor from the catalog, endpoint templates, protocol, counts, which first-party field *keys* flow to them). Do no schema, entity or ID decoding, and label them "OUT OF SCOPE: vendor API, not decoded; see vendor docs".
4. **Banner** (report, HTML, exports): "AUTHORIZED, OBSERVE-ONLY DECODE of <scope> (<basis>). Reconstruction is inferred from client-visible behaviour; it is not a penetration test and contains no observed values."
5. **Disclosure pack** (opt-in export; nothing is sent):
   - `security.txt` fields: Contact scheme and domain (local part masked unless it is a role such as `security@`), Policy, Encryption, Preferred-Languages, Expires validity;
   - a report template with evidence IDs and the redacted findings;
   - the ISO/IEC 29147 timeline (default 90 days);
   - the CVD-coordinator hint: national CSIRT (NIS2 Art. 12) (unverified mapping per country).
6. **ToS notice** at first use of decoder mode: "Terms may restrict reverse engineering; observe-only use within your authorization is the supported mode."
7. **Operator safety:** Electron 28 reached end of life on 2024-06-11 (Chromium 120, unpatched for about 2.5 years). Loading arbitrary sites with it is a risk to the operator. See User decisions.

### C6. Goldens and replay for the new artifacts (M, ~300 lines)
- **Canonical JSON** in `test/lib/golden.js`, `canonicalJson(obj, {setPaths})`:
  - sort object keys recursively;
  - sort arrays declared as sets (endpoints by `method+template`, entities by name, edges lexicographically);
  - round `p` to 2 decimals;
  - drop `scanId`, `startedAt` and durations;
  - **renumber HMACs** by first appearance (`hmac:3fa9…` becomes `<H1>`, `<H2>`…), which keeps equality structure across runs with different salts.
  - Goldens: `test/golden/<fixture>.openapi.json`, `.erd.mmd` (Mermaid text), `.graph.json`, `.asyncapi.json`.
- **Fix `compareGolden`** (`golden.js:33`): when `process.env.CI` is set, a missing golden **fails**; only `RS_UPDATE=1` writes one.
- **Recorded-journal fixtures.** A new e2e mode `RS_RECORD_FIXTURE=<dir>` copies a scan's redacted journals into `test/fixtures/journals/<fixture>/`. Commit them only after the canary sweep passes on them; they are redacted by construction.
  - Unit tests then run `tools/replay.js` + decoder over them and compare against the goldens, with **no Electron**. This also gives `tools/replay.js` its first unit coverage.
- **Determinism and metamorphic properties:**
  - (a) shuffle events that share a `t` gives identical artifacts;
  - (b) worker-pool size 1 vs 2 gives identical artifacts;
  - (c) renaming the host consistently gives artifacts identical modulo the host;
  - (d) duplicating traffic changes counts only;
  - (e) dropping a pass never *adds* a CONFIRMED claim (monotonicity);
  - (f) live == replay byte-identically for every artifact (extend `m2-pipeline.test.js:44-46`).

### C7. Test-infrastructure fixes (S, ~80 lines)
1. **Purity split.** Move `parseRobots/robotsAllows/DENY` to `src/engine/robots.js` and `parse` to `src/engine/metadata-parse.js`. `crawl.js` and `metadata.js` re-export them, and the tests import the pure files. The alternative is a lazy `const electron = () => require("electron")` inside the functions in `crawl.js:63`, `metadata.js:63`, `sourcemaps.js:16` and `lazychunks.js:15`. Do the split, and also make `sourcemaps.js` lazy, because `fetchText` is imported by both pure-adjacent modules.
2. **No-electron guard.** `test/lib/no-electron.js` patches `Module._load` so `electron` throws "unit tests must not load electron". `test/run.js` adds `--require` for unit runs. The contract then holds even when Electron is installed.
3. **CI unit job:** delete `npm ci` (zero runtime deps), or set `ELECTRON_SKIP_BINARY_DOWNLOAD=1`. Run `node test/run.js unit` on Node 18 (Electron 28's embedded Node) and on Node 22 + 24 with coverage.
4. **e2e must not silently skip in CI:** `RS_REQUIRE_E2E=1` turns `e2eAvailable()` false into a failure.
5. **Coverage gate** (Node >= 22.8 has thresholds):
   `node --test --experimental-test-coverage --test-coverage-include='src/**' --test-coverage-include='lib/**' --test-coverage-include='tools/**' --test-coverage-lines=88 --test-coverage-branches=54 --test-coverage-functions=68 …`
   Start just under today's stubbed numbers and ratchet by +2 points each milestone. Add `--test-reporter=lcov` as a CI artifact. New `src/decoder/**` must reach >= 90% lines and >= 75% branches, enforced by a 30-line lcov parser. A "loads every pure module" test closes the unloaded-file blind spot. The inpage scripts are strings, so they can be tested in `vm.runInNewContext` with a fake DOM shim.

### C8. Real-app bench, manual or weekly with docker (L, ~600 lines + workflow)
`.github/workflows/bench.yml` runs on `workflow_dispatch` plus weekly; GitHub ubuntu runners have docker. `test/bench/real/<app>/compose.yml` uses pinned image digests. A test-only **tap proxy** (`test/bench/tap.js`, ~80 lines of zero-dependency Node) sits between the scanner and the app and logs method+path, giving exercised-GT for `R_exercised`. A test-only **driver** (`test/bench/driver.js`) plays the "human": CDP `Input.*` clicks along a scripted path. It lives in `test/` only and is never in `src/`.
- **Ground-truth extraction:** the bench harness may do active things against its *own local* app. Examples: dump DVGA's SDL by introspection, export the PocketBase schema, `pg_dump --schema-only`. The scanner never does any of this.

| App | License | Run | Ground truth | Value for us |
|---|---|---|---|---|
| RealWorld / Conduit | MIT (verified LICENSE) | any backend + frontend pair from codebase.show; local only (also hosted at api.realworld.show, which must not be scanned) | `specs/api/openapi.yml` + hurl/bruno suites (verified listing) | **same API, many stacks** gives tech-stack detection independent of the API |
| Swagger Petstore v3 | Apache-2.0 (verified) | `docker run -p 8080:8080 swaggerapi/petstore3:unstable` | `/api/v3/openapi.json`, `src/main/resources/openapi.yaml` | baseline REST; Swagger UI needs the driver |
| OWASP crAPI | Apache-2.0 (verified) | `deploy/docker` compose; port 8888; mailhog 8025 | `openapi-spec/crapi-openapi-spec.json`; services identity, community, workshop, chatbot, web, gateway + postgres:14, mongo:4.4, chromadb (verified compose) | **service-boundary GT** (ARI), polyglot stacks, Postgres + Mongo entities; skip chatbot (needs an LLM key) |
| OWASP Juice Shop | MIT (verified) | `docker run -p 127.0.0.1:3000:3000 bkimminich/juice-shop` | `swagger.yml` (root, verified); Node/Express/Angular/SQLite + socket.io (unverified) | SPA + WebSocket |
| VAmPI | MIT (verified) | `docker run -p 5000:5000 erev0s/vampi:latest` (or 5001 on macOS) | `openapi_specs/` (verified); Flask | small, fast REST |
| DVGA | MIT (verified) | `docker run -p 5013:5013 -e WEB_HOST=0.0.0.0 dolevf/dvga` | no SDL file shipped (as seen); harness introspects its own local copy; Flask + Graphene + SQLAlchemy | GraphQL + subscriptions |
| PocketBase sample | MIT (unverified; site unreachable) | single binary | collections schema export | lightweight REST + SSE; 8 GB-friendly |
| Supabase local | Apache-2.0 (unverified) | `supabase start` (about 10 containers; too heavy for the MBA) | SQL migrations | PostgREST + Phoenix realtime; weekly only |
| Socket.IO chat example | MIT (unverified) | `examples/chat` in the repo | event names from server code | Engine.IO framing |
| connect-es examples | Apache-2.0 (verified) | e.g. `examples-es/react` or `vanilla-node` + local Eliza server | `.proto` (eliza; path unverified) | Connect + gRPC-web |
| Saleor / Medusa | BSD-3-Clause (verified) / MIT core + commercial EE packages (verified) | saleor-platform / create-medusa-app (heavy) | GraphQL SDL (path unverified) / OpenAPI (path unverified) | realistic commerce; monthly only |
| Next.js Commerce | MIT (verified) | **archived/deprecated, moved to vercel/shop**; needs a Shopify store | no | unsuitable: use bench-rsc plus a create-next-app server-actions sample instead |

### C9. Small items (S each)
- A tiny `inScope(host)` helper shared by crawl, metadata and the decoder, so scope logic cannot drift.
- Show the guard's PII counts in the coverage section.
- Make the screenshot policy explicit: session-pass screenshots are off by default in decoder mode, or downscaled to 160 px (user decision).

## 4. Moonshots
1. **Procedural "Backend Twins" (property-based benchmark).**
   - A generator draws a random backend: an OpenAPI subset, an entity graph with FKs, a service split, ID generators per service, a protocol mix, auth style and planted canaries. It emits a zero-dependency fixture site whose page JS exercises a random subset, together with its truth file.
   - Thousands of seeds run nightly; failures shrink to a minimal seed, as in QuickCheck.
   - It counters overfitting to the hand-written fixtures and gives calibration enough n.
   - **Verdict:** feasible and high value. **MVP:** 5 knobs (styles × ID kinds × services 1-3 × depth × auth), about 400 lines, 200 seeds per night.
2. **Guaranteed-precision CONFIRMED (conformal, Learn-then-Test).**
   - Treat each rule-signature's confirmation threshold as a hyperparameter λ. Using Learn-then-Test (Angelopoulos et al. 2021), choose λ so that P(precision < 0.97) <= δ = 0.05, using binomial p-values with fixed-sequence testing.
   - This yields a *finite-sample guarantee on bench-distributed data* instead of a heuristic.
   - **Verdict:** mathematically cheap, data-bound. **MVP:** run it offline in `test/bench/calibrate.js` and write the thresholds into the vendored calibration JSON.
3. **Adversarial privacy auditor.**
   - An attacker module gets the artifacts plus a candidate dictionary (10k fake emails and names that include the canaries). It tries to:
     - (a) confirm candidates via any hash (catches the unkeyed-body-hash class of bug automatically);
     - (b) single out records through unique (field, length, shape) combinations;
     - (c) link across scans through stable HMACs;
     - (d) reconstruct text from shingle counts.
   - It outputs a re-identification risk score per artifact, and CI requires 0 confirmations.
   - **Verdict:** feasible. **MVP:** (a) + (c) in about 150 lines.
4. **Bring-your-own-spec self-calibration.** A site owner (the common authorized case) imports their own OpenAPI, SDL or DDL file offline. The tool scores its decode of *their* site and recalibrates `p` per target ("your decoder precision here: 0.96"). Nothing is fetched. **Verdict:** feasible, unique, and turns calibration from bench-only into per-target.

## 5. Prior art

| Tool / paper | License | What to borrow / how ours is better | URL |
|---|---|---|---|
| ApiCarv (ICSE 2023): UI-test carving to OpenAPI | research | endpoint P/R/F1 vs an existing spec as GT (98% P / 56% R on 7 apps); its recall came from *probing*, which we refuse. Our `R_exercised` is the honest recall | https://arxiv.org/abs/2305.14692 |
| Respector (static REST spec inference) | research | metrics for parameter constraints (50% recall), a hard sub-problem; borrow constraint-level scoring | https://par.nsf.gov/servlets/purl/10537946 |
| MRG, traffic to OpenAPI (2026 preprint) | research | live-traffic spec inference; compare clustering approach (unverified details) | https://arxiv.org/pdf/2604.19471 |
| mitmproxy2swagger | MIT (unverified) | HAR to OAS mapping; **anti-pattern**: copies observed values into examples. Ours synthesizes examples | https://github.com/alufers/mitmproxy2swagger |
| OWASP Benchmark | open (unverified) | scorecards of tools vs known GT, TPR−FPR (Youden); borrow per-category scorecards | https://owasp.org/www-project-benchmark/ |
| RealWorld, Petstore, crAPI, Juice Shop, VAmPI, DVGA | see C8 | GT specs and services for the bench | (C8 table) |
| Guo et al. 2017, "On Calibration of Modern NNs"; Naeini et al. 2015 | papers | ECE, reliability diagrams | https://arxiv.org/abs/1706.04599 |
| Angelopoulos et al., Learn then Test | paper | finite-sample risk control for thresholds (M2) | https://arxiv.org/abs/2110.01052 |
| Wilson score interval (1927) | math | small-n lower bounds for label gating | https://en.wikipedia.org/wiki/Binomial_proportion_confidence_interval |
| Hubert & Arabie 1985 (ARI); Rosenberg & Hirschberg 2007 (V-measure) | papers | service-clustering metrics | https://aclanthology.org/D07-1043/ |
| Sweeney 2002, k-anonymity | paper | k-support rule for enum literals | https://dataprivacylab.org/dataprivacy/projects/kanonymity/ |
| Thinkst Canarytokens | Apache-2.0 (unverified) | canary concept, inverted: our canaries prove *absence* | https://canarytokens.org |
| RFC 9116 security.txt; ISO/IEC 29147 / 30111 | standards | disclosure-pack fields and timeline | https://www.rfc-editor.org/rfc/rfc9116 |
| DOJ CFAA policy 2022-05-19 | gov | good-faith research framing for docs | https://www.justice.gov/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act |
| CJEU C-413/23 P EDPS v SRB | case law | pseudonymisation is relative to the recipient, hence per-run salts for shared reports | https://eur-lex.europa.eu/case/EN/C_413_23_P |
| Copyright Office 1201 (2024 rule, 2027 cycle) | gov | security-research exemption context | https://copyright.gov/1201/2024/ |
| Schemathesis / RESTler | MIT / MIT (unverified) | **do not borrow behaviour** (they fuzz); borrow only their "spec coverage" vocabulary | https://github.com/microsoft/restler-fuzzer |

## 6. Must NOT do
- The **scanner** must never send introspection queries, OPTIONS or HEAD probes, wordlist guesses, or replays to "complete" a spec, not even against bench apps. Only the *bench harness* may extract GT from its own local containers, and that code lives under `test/` and is never imported by `src/`.
- Never scan the hosted RealWorld demo, crAPI demos, or any public instance in automated benches. Use local containers only.
- Never copy an observed value into an OpenAPI `example`, `default`, `enum` or description, or into an ERD label, unless it passes C4.
- Never print a per-record ID-decoded timestamp, and never decode the session user's own account ID.
- Never put unkeyed hashes of non-code bodies, or of short low-entropy values, anywhere (dictionary oracle). Never share reports made with the stable per-install salt.
- Never auto-add cross-domain hosts to the scope. Never decode third-party API schemas. Never present the decoder's OpenAPI as the target's official spec: it carries provenance and a banner.
- Never send a disclosure, a security.txt contact message or anything else on the operator's behalf.
- Never weaken the authorization preflight. Never add UA or Origin spoofing for the decoder (the existing opt-in crawler-UA leak channel stays as it is, explicit and attested).
- Never let CI go green on skipped e2e or a missing golden. Never vendor GPL/AGPL code for metrics; the formulas are tiny, so write them.

## 7. Tests & fixtures
- `test/unit/bench-score.test.js`: the scorer on hand-made cases with known answers:
  - endpoint example from the prototype: P = R = F1 = 0.5 with 1 under-generalized;
  - ARI = 1 for a relabelled identical partition, and 0.444 for the merged partition;
  - V-measure 0.734;
  - Wilson LB(97/100) = 0.915, LB(200/200) = 0.981;
  - ECE on the 5-item example = 0.268;
  - GED on 3-node graphs.
- `test/e2e/bench.test.js`: for each `bench-*` site, scan (guest + seeded session), decode, score against TRUTH, compare to `thresholds.json` (ratchet), write `test/bench/out/metrics.json` + reliability HTML. Every artifact also goes through the canary sweep.
- `test/unit/bench-replay.test.js`: recorded journals (C6) are replayed into artifacts, compared to goldens and scored, all without Electron.
- `test/unit/redact-gaps.test.js`: the table in §2 becomes assertions (each input must produce `[REDACTED…]` or `{param}`). It also covers `jsonKeys` using `safeKey` with map detection, `guardPii` masking card/IBAN/email/E.164 while ignoring test cards, and body-hash policy by resource type.
- `test/unit/publish-policy.test.js`, enum rules:
  - code-attested `available` is published;
  - `Quillon` seen in 1 record is not;
  - `gold` seen in 3 records across 2 states is published;
  - `Gold Member` (contains a space) is not.

  ID rules:
  - month buckets appear only when n >= 5;
  - the self-account ID is never decoded;
  - decoys come back UNKNOWN.

  Also: cursor structure only; GraphQL inline literals lifted to variables.
- `test/unit/calibration.test.js`:
  - a signature with n = 50 cannot reach CONFIRMED;
  - the jackknife demotion fires on a claim backed by one pass only;
  - the Beta-prior pooling arithmetic is correct;
  - the vendored calibration JSON's sha256 matches `VENDOR.json`.
- `test/unit/scope.test.js`:
  - out-of-scope hosts get integration facts only;
  - suggested hosts are not decoded;
  - an expired authorization is refused;
  - provenance is stamped in every artifact.
- `test/unit/purity.test.js`: every module under `src/{analyzers,model,redact,report,shared,store,collectors}` plus `engine/{robots,metadata-parse,diff,settle,profiles}` loads under the no-electron guard.
- `test/e2e/canary-sweep.test.js`: all canaries × all variants × all files + IPC + stdout/stderr give 0 hits, and `guardHits = piiGuardHits = 0`.
- Bench CI gates for v1 (initial; ratchet up):

| Metric | Gate |
|---|---|
| endpoint F1 (`R_exercised`) | >= 0.95 |
| under-generalized | 0 |
| schema field F1 | >= 0.90 |
| type accuracy | >= 0.95 |
| protocol accuracy | 1.0 on fixtures |
| ID kind accuracy | >= 0.98 |
| decoy false-decode | 0 |
| ARI on bench-gateway | >= 0.8 |
| CONFIRMED precision | >= 0.97 |
| INFERRED ECE | <= 0.05 |

## 8. User decisions
1. **Vendor trimmed RealWorld `openapi.yml` (MIT) and Petstore `openapi.yaml` (Apache-2.0) as test data** under `test/bench/truth/` with license headers. *Recommend yes* (test data, not runtime code).
2. **Weekly docker bench in GitHub Actions** (C8). *Recommend yes,* weekly plus manual dispatch. The light set is VAmPI, DVGA, Petstore, Juice Shop and crAPI without the chatbot. Saleor, Medusa and Supabase run monthly at most.
3. **Test-only scripted driver** (CDP `Input.*` clicks) for bench apps that need a "human". *Recommend yes,* confined to `test/bench/`, with a lint test that `src/` never requires it.
4. **Enum publication:** k = 3 records, 2 contexts, code-attested literals always allowed. *Recommend as stated.* Stricter is k = 5.
5. **ID-decode granularity:** month buckets, n >= 5, the self account never decoded. The sequential-ID growth estimate is opt-in. *Recommend as stated.*
6. **Replace unkeyed body hashes with keyed HMACs for non-code bodies.** This loses cross-install equality for those bodies. *Recommend yes.* It is a privacy bug today.
7. **Third-party APIs:** integration-level facts only. *Recommend yes;* the alternative is a depth-1 key shape.
8. **Authorization v2 fields** (basis, program URL, expiry, hosts). Should decoder mode need a second tick? *Recommend* a single tick with the scope statement visible, and expiry enforced.
9. **Session-pass screenshots in decoder mode:** off by default, or 160 px. *Recommend off by default.*
10. **Electron 28 is EOL (2024-06-11).** Upgrade to a supported major, which then sets the Node in CI. *Recommend yes,* as a separate milestone. Operator safety outranks decoder features.
11. **Coverage thresholds as a hard CI gate** (88 / 54 / 68 now, ratcheting). *Recommend yes,* on Node 22/24 only.

## 9. Verification log
**Verified by running code:**
- `npm run test:unit` on Node 22.23.5 without `node_modules`: 76 pass / 2 fail, because `electron` is missing, via `crawl.js:13` and `metadata.js:10`. Logs: `scratchpad/eval/unit.log`.
- The same run with an electron stub: 87/87 pass (`unit-stub.log`).
- Coverage with `--experimental-test-coverage`: 87.39/52.50/64.34 as-is and 90.24/55.26/69.53 with the stub (`cov.tap`, `cov2.tap`). The list of 21 never-loaded files is from comparing the coverage table with `find src lib tools`.
- `git status` was clean after the runs.
- Redaction probes (`redact-probe.js`, `key-probe.js`): every row of the §2 gap table was observed.
- Unkeyed body-hash dictionary recovery: `hash-dict.js`, 14,135 tries, 22 ms.
- Canary generator and sweep (`canary-proto.js`): Luhn and IBAN checksums are valid, `pii.js` detects all PII canaries, the sweep catches base64 and URL-encoded leaks.
- Scorer formulas (`scorer-proto.js`): endpoint matching, ARI 0.444, V 0.734, Wilson bounds and the n needed for LB 0.95/0.97, ECE.

**Verified by reading code:** every file:line cited in §2 and §3, including `golden.js:33` (auto-create), `pass.js:157-160,363,366` (no `safeKey`), `tasks.js:29-36` + `pass.js:305` (unkeyed hashes), `domscan.js:45-52,153-165` + `txt.js:196,210-211` (titles and headings), `ci.yml:21` (`npm ci` in the unit job) and `README.md:96`.

**Verified on the web (WebFetch/WebSearch, 2026-11-29):**
- crAPI: Apache-2.0, compose services, `openapi-spec/crapi-openapi-spec.json`.
- RealWorld: MIT LICENSE, `specs/api/openapi.yml` + hurl/bruno, hosted api.realworld.show.
- DVGA, VAmPI, Juice Shop: MIT, docker commands, `swagger.yml` and `openapi_specs`.
- Petstore v3: Apache-2.0, docker, `/api/v3/openapi.json`.
- Saleor: BSD-3-Clause. Medusa: MIT core + commercial EE.
- connect-es examples: Apache-2.0 and folder list.
- vercel/commerce: MIT, archived, moved to vercel/shop, Shopify-based.
- Legal and policy: Electron 28 EOL 2024-06-11; ApiCarv 98% P / 56% R; DOJ CFAA policy 2022-05-19; EDPS v SRB judgment 2025-09-04 (from secondary summaries); 1201 rule 2024-10-28 and 10th proceeding 2026-06-09; CMA review status as of Feb to May 2026 (from secondary summaries).

**Unverified:**
- Not reachable from this session: GitHub API and raw content (403), pocketbase.io, eur-lex.europa.eu and therecord.media. So these are unverified: PocketBase API details and license; the exact wording of the Software Directive articles; UK CMA proposal details.
- Juice Shop internals (Express, SQLite, socket.io); crAPI per-service languages; the DVGA/Saleor/Medusa/connect schema file paths; licenses of mitmproxy2swagger, Schemathesis, RESTler, Canarytokens and OWASP Benchmark; Supabase and Socket.IO licenses.
- The hiQ contract outcome detail; screenshot legibility at 320 px; the NIS2 CSIRT mapping per country.
- Whether Node's `--test-coverage-include` reports never-loaded files: observed *not* to on 22.23.5, other versions unknown.
