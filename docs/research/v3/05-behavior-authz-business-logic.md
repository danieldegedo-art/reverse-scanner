# v3 research 05 — Behavioral, authorization & business-logic inference

Angle: decode how the backend *thinks* — value flows between calls, user-flow state machines,
the authorization model across session tiers, and the business rules (plans, prices, meters,
experiments, validation, lifecycles) — from what the browser naturally observes. Observe-only.
Everything below consumes existing capture plus small, value-free additions at the raw-ingest tap
(`src/engine/pass.js:339-376`) and in the body worker (`src/workers/tasks.js`).

## 1. TL;DR

1. **Passive value-provenance graph (VPG).** Fingerprint identifier-like values in every response
   (body leaves, Set-Cookie, Location, storage writes, WS frames) and match them in later requests
   (path, query, headers, cookies, bodies, after URL/base64/JWT/JSON-in-string decoding). The output
   is causal chains like `GET /api/plans $.plans[].id -> POST /api/checkout/session body.planId ->
   $.sessionId -> GET checkout.stripe.com/c/pay/{id}`. A prototype found exactly the 3 planted edges
   among 480k noise values in 2.7 s on this box, with 74 MB of heap. Raw values never persist; only
   edges are journaled.
2. **Per-endpoint × per-state authorization matrix** over guest/free/subscriber/custom. Each cell
   gets an outcome class (allow / deny / soft-deny / login-redirect / challenge / N/R). The classifier
   names the gate type: public, personalized, authn-gated, tier-gated, **server-side field redaction**,
   or **client-side-only gate** (UI wall while the API returns the field). It also names the credential
   the gate keys on: the cookie or header that differs between the allow and deny cells, plus which
   response minted it (from the VPG).
3. **Tier lattice (FCA over states × capabilities).** This states whether access is a hierarchical
   plan ladder (RBAC chain), add-on entitlements (incomparable sets), flag-gated or metered. A cell is
   UNKNOWN wherever a state never requested the endpoint, and the report states the comparable-core
   coverage %.
4. **Experiments & flags decoder.** It reads LaunchDarkly `evalx`, Statsig `initialize` (hashed names
   mapped back offline with djb2 over names harvested from bundles), GrowthBook features, the
   Optimizely datafile and PostHog `/flags` payloads the page already fetched. Output: "N experiments
   running, split W/W, targeting attributes {plan, country}", diffed per state, which gives
   flag-gated entitlements.
5. **Plan/price/trial catalog with cross-validation.** It reads Stripe/Paddle/Chargebee/Recurly/Piano
   objects, schema.org Offer/UnitPriceSpecification, the DOM price text and first-party catalog APIs,
   normalised with ISO-4217 minor units. Each price is CONFIRMED when the API amount equals the
   displayed amount, and **CONTRADICTED** when the checkout amount differs from the displayed price.
6. **Flow miner over Record Flow + SPA navigations.** It builds a directly-follows graph, k-tails
   (k=2) state merging and Synoptic-style temporal invariants with support counts, emitted as a
   Mermaid `stateDiagram-v2`. Today Record Flow is a flat step list (`src/report/txt.js:353-356`).
7. **Passive quota/anti-abuse posture.** It parses IETF `RateLimit`/`RateLimit-Policy`
   (draft-11, May 2026), `X-RateLimit-*` and `Retry-After`, flags observed 429s, and builds a
   bot-management catalog (Cloudflare `cf-mitigated`, AWS WAF `x-amzn-waf-action`, DataDome,
   HUMAN, Akamai, Kasada, Imperva, CAPTCHA vendors). This includes "this pass was served a challenge,
   so its results are NOT the real page". It detects and reports only; it never evades.
8. **Deterministic "Explain the backend" narrative.** Templates over a typed fact graph turn facts
   into cited sentences ("Content is gated server-side for guests by GET /api/entitlements (403),
   which keys on cookie `sess`; subscribers get 200 with field `fullText` [E4,E9]"). An LLM layer
   stays off by default (user decision).

## 2. What exists today

| Area | Code | Depth | Gaps / bugs found |
|---|---|---|---|
| Login verdict per pass | `src/analyzers/session-verdict.js:14-31` | UI-control heuristic (logout/login/account counts, `src/model/evidence.js:131-139`) | **BUG:** `isSession = i === 0 && sessionApplied(b)` (l.17). Only the FIRST pass is checked. With a multi-session matrix (`session-1-free`, `session-2-sub`, `src/engine/runner.js:107`), a logged-out 2nd/3rd session is never flagged, yet its results feed tier comparisons as if authenticated. |
| Auth context | `src/analyzers/auth-context.js:9-21` | 4 booleans, primary pass only | No per-state comparison. Never decodes the Bearer JWT or JWT cookies. `addOwn()` fingerprints them (`pass.js:351`, `pass.js:810`) but `scanForSecrets` is not run on headers or cookie values, so `jwt.js` entitlement claims (`src/analyzers/secrets/jwt.js:9-43`) only appear for JWTs that happen to be in storage, bodies or scripts. No CSRF mechanism (double-submit vs synchronizer). |
| Paywall claims C1-C8 | `src/analyzers/paywall.js:238-519` | Deep for text leak and enforcement (keyed shingles, `src/engine/content-overlap.js`) | Compares guest vs ONE reference session (`content-overlap.js:19-28` picks the max-text logged-in session). Free vs subscriber are never compared with each other. The meter mechanic (l.351-365) says "metered from view k" but infers no rule: no limit L, no reset window, no counter-to-wall relation. `entitlementFlags` (l.169-186) lists flags per pass but never diffs them across states. |
| Access-control posture | `src/analyzers/posture/checks.js:291-330` | Same endpoint key + same body SHA-256, on `USER_PATH` endpoints only | Exact-hash equality only: timestamps or nonces defeat it, and it cannot separate public from personalized. No status-per-state matrix. **FP (verified by running it):** a date-path article document `GET /2024/11/29/story` is flagged "IDOR candidate: sequential-looking number". The ID regex (l.309-311) excludes only image/script/stylesheet, not `document`, and `/^\d{3,12}$/` matches years. The "entitlement differential" (`posture/index.js:150`) is just a copy of paywall C5. |
| Endpoint grouping | `src/analyzers/derive.js:139-159` (`hostPath`) vs `src/model/diff.js:14-20` (`template`) | Two different keys | `apiEndpoints` does not template IDs, while `diff.template` does. Analyzers can disagree on what "the same endpoint" is. GraphQL collapses to one `POST /graphql` key. |
| Payment flow map | `derive.js:81-124`, `src/report/txt.js:438-500` | Stage labels from path tokens; "Flow identifiers observed (names only)" (txt.js:482) | No linkage. It cannot say which response produced the ID that a request consumed. Order is capture order, not causality. |
| Record Flow (M10) | `src/engine/pass.js:680-737`, `src/collectors/index.js:42-44` | Steps on main-frame navigations plus Mark/Snapshot; charge guard (`src/engine/chargeguard.js:9-21`) | **Shallow:** printed as a list. No state machine or invariants. SPA route changes never cut a step (`isInPlace` excluded, pass.js:690); they are only logged (`src/collectors/extras.js:49`, cap 50). One state per recording (`runner.js:106-108`), so flows cannot be compared across tiers. |
| Static JS intel | `src/analyzers/js/extractors.js:108-185` | Flag NAMES via call sites (l.127-130), client routes, gating expressions | No flag *assignments*. No validation schemas (zod/yup/joi/ajv). No i18n or error catalogs. No enum literal sets. |
| Forms | `src/collectors/inpage/domscan.js:93-96` | name, type, autocomplete | No constraint attributes (required, pattern, minlength, maxlength, min, max, step, inputmode, accept). |
| Rate limit / bot mgmt | `src/redact/ingest.js:24-45` | Header names kept, values redacted | `ratelimit*`, `x-ratelimit-*`, `retry-after`, `cf-mitigated` and `x-amzn-waf-action` values become `[REDACTED:len=N]`. No 429 analysis. The bot-vendor list is 8 fingerprinting hosts (`checks.js:352`). No coverage warning when a pass got a challenge page. |
| Lexicons | `content/text.js:25`, `posture/index.js:132`, `jwt.js:9`, `extractors.js:21,166-176` | Four separate entitlement regexes | They drift apart, so one shared business lexicon is needed. |

Reusable foundations: the raw-value tap before redaction (`pass.js:339-376`), the per-run
`contentKey` and in-memory `mem` pattern (`content/text.js:13-16`, `pass.js:296-297`), the per-install
salt (`src/sessions/store.js:103-113`, keychain-encrypted), the body worker pool, evidence refs and the
E-index (`src/report/evidence-index.js`), and the CONFIRMED/INFERRED/UNKNOWN/CONTRADICTED vocabulary
(`paywall.js:7-13`).

## 3. Capabilities to add (ranked by leverage)

### 3.1 Passive Value-Provenance Graph (VPG) — L (~900 lines)
**Decodes:** request dependencies (RESTler's producer→consumer, inferred passively), the token
lifecycle (who mints the session, CSRF and checkout IDs), pagination model (cursor vs offset), CSRF
defense type, OAuth `state` round-trip, foreign keys between resources (shared substrate for the
data-model angle), and third-party handoffs (merchant → PSP). It feels magic because it answers
"where did this ID come from?" for every call.

**Capture (raw tap, in memory only):**
- Producers:
  - JSON/HTML body leaves (body worker, piggy-backing on `walkJson`);
  - hydration-blob leaves;
  - `Set-Cookie` values;
  - `Location`, `ETag` and echo headers (raw `responseReceived` / `responseReceivedExtraInfo` params);
  - DOMStorage `newValue` (`pass.js:367-369`);
  - WS/SSE received frames (`pass.js:357-366`);
  - `<meta name=csrf-token>` and hidden input values (domscan, fingerprinted before `redactDomResult`).
- Consumers:
  - raw URL path segments and query values;
  - request headers (every non-allowlisted one, the Authorization credential, each cookie pair);
  - post bodies (`postData`, `fetchPostData` at `pass.js:394-402`);
  - WS sent frames.

**Data structures:**
```
Tok   (memory only) { h: u64 keyed-hash(norm(v)), cls: uuid|prefixed|hex|b64|alnum|int|jwtclaim,
                      bits: est. entropy, len, pfx: vendor ID prefix if allowlisted (price_, prod_, cs_, pi_, sub_, cus_, in_) }
Site  { msg: requestId, pass, step, t, dir: resp|req, loc: "body$.plans[].id"|"query.planId"|"path[3]"|
        "hdr.x-xsrf-token"|"cookie.XSRF-TOKEN"|"set-cookie.sid"|"location"|"ls[cart]"|"ws.recv$.x"|"meta.csrf-token",
        via: ["url","b64","jwt","json"] (decode chain) }
Index Map<h, Site[<=4 producers]>  (+ consumer count per h)
Edge  (journaled as rs.provenance) { from: {ep, loc}, to: {ep, loc}, via, cls, bits, count, lagMsMedian,
        kind: id-flow|cookie-mint|csrf-double-submit|csrf-synchronizer|cursor|echo|storage-hop|redirect|cross-origin-handoff,
        conf: CONFIRMED|INFERRED, refs:[req refs] }
Ctx   { loc-set summary, producers, consumers }   // ubiquitous values (e.g. own user id) = scoping keys
```
`ep` = method + host + path template (one shared templater replacing `hostPath`/`template`) +
GraphQL operation name.

**Algorithm (per pass, at pass end, main process, like `computeTextOverlap`):**
1. Eligibility: identifier-like only. Strings 6–4096 chars, no whitespace runs, not plain words, not
   URLs (URLs are decomposed), not ISO dates or MIME types. Integers qualify at ≥4 digits, or with
   any value whose key-name tail matches `/(id|token|cursor|key|nonce|session|ref|code|after|before|next|etag|version)$/i`.
   Entropy estimate: `bits = len·log2(alphabet)`.
2. Producers inserted in time order (response `tEnd`). Consumers are checked against decode variants:
   raw, URL-decoded, base64/base64url → text|JSON leaves, JWT payload leaves, JSON-in-string. Depth ≤2,
   ≤8 variants, the same bounds as the secrets decoder (`IMPLEMENTATION_PLAN.md` M7).
3. Match: the most recent producer with `t_p < t_c` (proximate) plus the earliest producer (origin).
   Values with >8 producer endpoints or >20 consumers become a `Ctx` node, not edges, to avoid
   fan-out.
4. Values minted client-side (first seen in a request, never earlier in a response) are labelled
   `client-minted`. A later response leaf with the same value gives an `echo` edge.
5. Confidence:
   - CONFIRMED when `bits ≥ 64`, or when a vendor prefix plus `bits ≥ 40`: the coincidence
     probability is ≤ n²/2^bits;
   - INFERRED for low-entropy values, only with key-name affinity (Jaccard of camel/snake tokens of
     the producer path tail and the consumer name ≥ 0.5, e.g. `plans[].id` ~ `planId`);
   - otherwise dropped, with a count disclosed.
6. Aggregate edges to endpoint level, then extract chains: a DAG over ≤500 nodes and ≤2,000 edges,
   longest paths through payment/auth stage nodes (`payClassify`), DFS with memo, O(V+E).
7. Special patterns:
   - header value equals cookie value → `csrf-double-submit` (CONFIRMED);
   - meta/hidden token → header or body → `csrf-synchronizer`;
   - authorize `state` → callback `state` → OAuth state round-trip;
   - `next_cursor`/`after` → `?cursor=` → cursor pagination;
   - `Set-Cookie: X` on response A followed by `Cookie: X` → "cookie X minted by A".

**Cost:** O(P + C·D). Measured here (Node 22, 4 vCPU): HMAC-SHA256 costs 1.7 µs per value; a keyed
FNV-2×32 costs 0.2 µs. Use the fast keyed hash in memory, since nothing is persisted (collision risk
≈ n²/2^65 ≈ 1e-9 for 160k keys). Caps: 2,000 eligible leaves per body, 100k producers per pass
(≈15 MB), 64 KB per decoded string. All caps are disclosed. Estimated cost on a 2015 MacBook Air is
3–4× slower (unverified): about 1–2 s per standard pass, mostly in the existing body worker.

**Outputs:**
- txt/md section "Request dependencies & token lifecycle" (chains, CSRF mechanism, cookie mints,
  context keys);
- a Mermaid `flowchart LR`;
- OpenAPI 3.1 `links` (`$response.body#/plans/0/id`) for the api-spec angle's export.

**Privacy:** no value or hash on disk by default. Persisted edges hold endpoint template, location
path, value class, length bucket and counts. A Stripe-style prefix is persisted only from an
allowlist of type tags.

**Risks:** short IDs that collide (affinity rule), arrays of 400 IDs (caps), double-encoded blobs
(depth 2), and timestamps used as cursors (low bits → INFERRED).

**References:** RESTler (https://github.com/microsoft/restler-fuzzer), Morest RPG
(https://arxiv.org/abs/2204.12148), Deemon data-flow property graphs (https://arxiv.org/abs/1708.08786),
OpenAPI Links (https://spec.openapis.org/oas/v3.1.0#link-object), Schemathesis Location-link inference
(https://schemathesis.readthedocs.io/en/stable/explanations/stateful/).

### 3.2 Authorization matrix & gate classifier — L (~900 lines incl. shape digest)
**Decodes:** which endpoint is gated for whom, how (status vs soft-deny body vs field redaction), and
on what credential. It also detects client-side-only gates.

**New capture:** a per-JSON-response **shape digest** in the body worker: key paths (arrays as `[]`)
with type, capped at 2,000 paths. Per path, an in-memory value fingerprint multiset (dropped at scan
end; journal only the derived diffs). This may be shared with the api-spec/schema angle.

**Cell** `A[ep][state] = { n, statuses, outcome, shapeId, fields(mem), valFp(mem), sizeBucket, cred: {cookieNames, authzScheme, csrfHdr}, denyCode }`.
`outcome` is one of:
- `deny`: 401/403/402/451;
- `login-redirect`: 3xx or client redirect to a login-like route;
- `soft-deny`: 2xx with denial keys (`error|reason|code|status`) whose value is a code-like token in
  the DENY lexicon (`no_subscription, not_entitled, upgrade_required, subscription_required, login_required,
  forbidden, meter_exhausted, quota_exceeded, limit_reached, plan_limit`), or with
  `entitled|hasAccess|canRead = false`;
- `challenge`: `cf-mitigated: challenge`, `x-amzn-waf-action`, a DataDome block. It is **never**
  counted as authz;
- `error`: 5xx;
- `allow`: other 2xx;
- `N/R`: the state never requested the endpoint.

**Gate rules (tier prior: guest < free < subscriber; `custom` is unordered; session kind from
`src/sessions/store.js:23`):**

| Gate | Condition | Status |
|---|---|---|
| G0 public | `allow` in ≥2 states, equal `shapeId`, equal value multisets | CONFIRMED (n states) |
| G1 personalized | `allow` everywhere, equal shape, value fps differ on paths P | CONFIRMED |
| G2 authn-gated | guest deny / login-redirect, every logged-in session allow | CONFIRMED if both sides observed, else UNKNOWN |
| G3 tier-gated | the allow/deny split is monotone in the tier order; "min tier = k" | CONFIRMED (monotone, ≥1 deny and ≥1 allow) |
| G4 server field redaction | `allow` everywhere; fields F present (non-null) only in higher tiers, absent or null below | CONFIRMED |
| G5 client-side-only gate | lower tier `allow` and F present, while the UI wall is shown in that tier (`paywall.walls`); with text overlap of that API vs the reference ≥0.8 (`content-overlap.js:53-58`) | CONFIRMED with overlap, INFERRED by fields only |
| G6 inconsistent | deny in a higher tier, allow in a lower one | CONTRADICTED; cross-check the (fixed) per-pass login verdict first |

**Credential keying:** for G2/G3, compute the set difference of credential features between allow
cells and deny cells: cookie names sent (`cookiesSent`), Authorization scheme, custom auth header
names. Exactly one differing feature → "keys on cookie `sess`" (INFERRED-strong). Several → list the
candidates (INFERRED). With the VPG, add "`sess` was minted by POST /api/login (Set-Cookie)".
The tool never claims CONFIRMED keying, because that would need replay.

**Entitlement claims diff:**
- decode Bearer JWTs and JWT-shaped cookie values at the tap with the existing `analyzeJwt`. Keep
  names and types; values only from its allowlist (`jwt.js:10`), plus `entitlements[]` items when
  they are code-like tokens;
- diff per state together with the hydration and storage entitlement keys (`paywall.js:169-186`);
- output a table: claim → value per state.

**Honesty:** every N/R cell prints "not requested in this state — UNKNOWN". The report prints the
coverage of the comparable core K = endpoints requested by ≥2 states (|K|/|all|), and names what
would fill the gaps: another session, or a Record Flow of route R in session S (see §4.1).

**Fixes bundled with this work:**
- `session-verdict` for all passes;
- ID-candidate regex excludes `document`/`font`/`media`, and date-like segments (`/(19|20)\d\d/`
  followed by `/\d{1,2}/`);
- `access.identical-guest-session` is gated on G0 vs G1 (identical bytes on a public endpoint is not
  an issue).

**Refs:** Autorize concept (https://github.com/Quitten/Autorize), but done with NO replay; OWASP
WSTG-ATHZ-02/04.

### 3.3 Tier lattice / access-model inference (FCA) — S (~250 lines)
- Formal context: G = states (≤10), M = capabilities restricted to K (`ep:allow`, `ep.field:present`,
  `flag:on`).
- Concepts by brute force over state subsets (≤2^10 = 1,024 subsets × |M| ≤ 2,000 → ≤2M bit-ops,
  using bitsets of `Uint32Array`), or Ganter's NextClosure.
- Verdict:
  - **chain** (C(guest) ⊆ C(free) ⊆ C(sub)) → "hierarchical plan ladder (RBAC with role hierarchy)";
  - **incomparable** sets → "add-on / entitlement-list model". CONFIRMED-by-shape when a JWT or API
    exposes an `entitlements[]` array;
  - differences that coincide with differing flag assignments (§3.4) → "flag-gated";
  - meter keys driving the wall → "usage-metered".
- Output: a Mermaid Hasse diagram plus the capability delta per edge ("free → subscriber adds:
  GET /api/article/{id}.fullText, GET /api/downloads").
- With 2 states it degenerates to a diff, so print "lattice needs ≥3 states". Refs: Molloy et al.,
  "Mining roles with semantic meanings" (https://docs.lib.purdue.edu/ccpubs/189).

### 3.4 Experiments & feature-flag assignment decoder — M (~500 lines + small catalog)
The decoder runs in the body worker on payloads the page fetched. It extracts keys and assignments,
never user context.

| Vendor | Recognizer (host / path / shape) | Extract |
|---|---|---|
| LaunchDarkly | `/sdk/evalx/{envId}/contexts/{b64}` or REPORT `/sdk/evalx/{envId}/context`; map of `{value, variation, version, flagVersion, trackEvents, trackReason, reason}` (verified in js-core `types/index.ts`) | flag key, variation index, `reason.kind`, inExperiment; context **kinds and attribute NAMES** decoded from the b64 path at the tap (targeting attributes = the business's ABAC attributes); values discarded |
| Statsig | `/v1/initialize`; `feature_gates`/`dynamic_configs`/`layer_configs` with `rule_id, group, group_name, is_experiment_active, is_user_in_experiment, allocated_experiment_name`, `hash_used: djb2` (verified in node SDK test data) | active experiment count, groups; **map hashed names back** by djb2-hashing gate/experiment names harvested from bundles (`_DJB2` in client-core `Hashing.ts`); drop `user`/`evaluated_keys` (PII) |
| GrowthBook | `/api/features/{clientKey}`; `features{key:{defaultValue, rules[{condition, variations, weights, coverage, hashAttribute, key, namespace, seed}]}}` (verified in sdk-js types) | experiment keys, weights (traffic split), coverage, **condition attribute names**; `encryptedFeatures` → report "encrypted, NOT decoded" |
| Optimizely | `cdn.optimizely.com/datafiles/{key}.json`; `experiments[{key,status,trafficAllocation[{endOfRange}],audienceConditions}]` (verified URL template) | Running experiments, % split = Δ`endOfRange`/100, audience attribute names |
| PostHog | `/flags?v=2` (current; `/decide` legacy) → `flags`/`featureFlags` | flag keys, variant names |
| Others (unverified shapes) | Split `splitChanges`, Unleash `/api/frontend`, Flagsmith `/api/v1/flags`, ConfigCat `config_v6.json`, VWO/AB Tasty/Kameleoon in-JS configs | keys and variants |

- Output: "Experiments currently running: 7 (Optimizely 2 at 50/50 on audience attr `plan`;
  LaunchDarkly 5, variation per state)". The per-state diff feeds §3.3.
- Values policy: booleans, numbers, and code-like strings matching `^[A-Za-z0-9_.:-]{1,40}$`. JSON
  variation values are reduced to their shape.
- Confidence: CONFIRMED for an assignment observed in a payload; INFERRED for a name mapped back by
  hash (a collision is possible but rare in a 32-bit space over ≤1,000 names).

### 3.5 Plan / price / trial / discount catalog with cross-validation — L (~800 lines)
- **Sources:**
  - (a) vendor objects:
    - Stripe Price (`unit_amount`, `currency`, `recurring.interval[_count]`, `tiers`, `lookup_key`)
      and Product; Checkout `payment_pages/*/init`; the `<stripe-pricing-table>` component (its
      network shape is unverified);
    - Paddle `PricePreview` totals and `billingCycle`/`trialPeriod`;
    - Chargebee item prices; Recurly plans (`setup_fee`, `trial`);
    - Piano terms and offers; Lemon Squeezy variants; RevenueCat Web Billing offerings; Zuora rate
      plans;
  - (b) schema.org `Offer`/`UnitPriceSpecification` (`price`, `priceCurrency`, `billingDuration`,
    `billingIncrement`, `priceType`);
  - (c) DOM pricing cards: a currency-symbol/ISO-code regex with locale decimal rules, near plan
    headings and "/mo|/month|per year|billed annually" tokens;
  - (d) a generic first-party money-object recognizer: an object holding an integer or decimal plus
    an ISO-4217 code, and optionally interval/trial/discount keys.
- **Normalization:** a vendored, pinned ISO-4217 minor-unit table (data file, ~180 rows: JPY 0,
  KWD 3). `amountMinor`, `interval ∈ {day, week, month, year}×count`, `trialDays`,
  `discount{percent|amountMinor, duration, months}`, `taxBehavior{inclusive|exclusive|unknown}`.
- **Cross-check:**
  - API price == displayed price (after formatting) → CONFIRMED;
  - API-only → INFERRED;
  - display ≠ checkout-session amount for the same plan (linked through the VPG `planId`) →
    **CONTRADICTED**. This is the finding "displayed $9.99/mo; checkout session amount 12.99 USD
    (tax-inclusive? NOT DETERMINED)".
- A client-sent amount echoed by the server goes in §4.3 (as a candidate only).
- **Policy (user decision):** values are printed only when the object was seen in a guest pass or
  the amount is visible on the page (public business facts). Prices seen only in a session (the
  user's own invoice) are reduced to shape plus currency.
- Output: a plan table plus a "checkout lifecycle" built from VPG chains and `payClassify` stages.

### 3.6 Flow / state-machine inference — M-L (~600 lines)
- **Event log per pass**, events `(t, kind, label)`:
  - NAV: document navigation, route template;
  - SPA: `navigatedWithinDocument`, template;
  - MARK: operator label;
  - REQ: state-changing 1P/PSP request by template, or GraphQL mutation by operation name;
  - WALL: wall shown;
  - GUARD: charge-guard block;
  - AUTH: login-verdict flip or auth-cookie mint from the VPG.
- **Route templates:** concrete paths are matched first against the declared client routes
  (`extractors.js:108-111`, bundle manifests), which gives CONFIRMED templates, then fall back to the
  numeric/uuid templater.
- **Mining:**
  - (1) Directly-follows graph with counts; Heuristics-Miner dependency
    `a⇒b = (|a>b|−|b>a|)/(|a>b|+|b>a|+1)`, shown at ≥0.5;
  - (2) k-tails (k=2) over NAV/SPA states, with transitions labelled by the REQ/stage sets between
    them;
  - (3) Synoptic-style invariants over all traces of the target (history included): `a AlwaysFollowedBy b`,
    `a NeverFollowedBy b`, `a AlwaysPrecedes b`, each with a support count. O(T·L²), L ≤ 300.
  - Traces from different states (separate recordings) are aligned with Needleman–Wunsch on route
    templates (O(nm)) to compare outcomes per step: "at /checkout guest → login-redirect, free → 200".
- **Output:** Mermaid `stateDiagram-v2` (txt shows the edge list), an invariants table, and dead ends
  (4xx/5xx/guard block).
- **Confidence:** an observed transition is CONFIRMED; invariants are INFERRED ("held in 3/3 traces").
  The tool never claims "no other path exists".
- **Record Flow changes:** (a) cut a soft step on `Page.navigatedWithinDocument` (debounced 500 ms);
  (b) see user decision 5.
- Refs: flexfringe (https://arxiv.org/abs/2203.16331, GPL-3.0, concepts only), Synoptic
  (https://homes.cs.washington.edu/~mernst/pubs/synoptic-fse2011-abstract.html), PM4Py (AGPL-3.0,
  concepts only).

### 3.7 Rate-limit, quota & anti-abuse posture (detect, never evade) — S-M (~300 lines)
- **Header allowlist with a numeric/structured-field guard** (`ingest.js:24-45`):
  - `ratelimit`, `ratelimit-policy` (drop the `pk` partition-key parameter);
  - `x-ratelimit-limit/remaining/reset[-after]`, `x-rate-limit-*`, `retry-after`;
  - `cf-mitigated` and `x-amzn-waf-action` (enum values only).
- **Parse:**
  - draft-11 policy items `"name";q=;w=` (and the legacy triplet);
  - "/api/* allows 100 requests per 60 s";
  - a `remaining` sequence decreasing across different endpoints → shared bucket;
  - a separate bucket per state (guest vs session) → keyed per user, not per IP (INFERRED).
- **429/503 + Retry-After:** report them, and back off. The existing opt-in fetchers must also honour
  Retry-After (`lazychunks.js:71` aborts after three 429s but does not wait).
- **Bot-management catalog** (signal classes: cookie / script host / header / challenge response /
  global; CONFIRMED needs 2 classes, as with paywall vendors):

| Vendor | Signals |
|---|---|
| Cloudflare | `__cf_bm`, `cf_clearance`, `/cdn-cgi/challenge-platform/`, Turnstile `challenges.cloudflare.com/turnstile`, `cf-mitigated: challenge` |
| DataDome | `datadome` cookie, `x-datadome*`, `captcha-delivery.com` |
| HUMAN/PerimeterX | `_px*`, `px-cdn.net` |
| Akamai BMP | `_abck`, `bm_sz`, `ak_bmsc` |
| Kasada | `x-kpsdk-*` |
| Imperva | `incap_ses_*`, `visid_incap_*`, `reese84` |
| AWS WAF | `aws-waf-token`, `x-amzn-waf-action` (202/405) |
| CAPTCHA vendors | reCAPTCHA (Enterprise) `recaptcha/enterprise.js`, hCaptcha, Arkose |

  Vendor-blog sourced items are marked (unverified).
- **Coverage guard:** a main document carrying a challenge signal → coverage warning "pass X was
  challenged; its results are not the real page", and the paywall and authz cells of that pass become
  `challenge`/UNKNOWN.

### 3.8 Client validation mirror, error/i18n state catalog, enum lifecycles — M (~600 lines)
- **Validation:**
  - minification-proof method chains: `.string().min(8).max(64).regex(/…/)`, `.email()`,
    `.nonempty()` (zod); `.required().matches(` (yup); `Joi.string().min(`; JSON-Schema object
    literals (`"type":"object","properties"`, `"required"`) for ajv; `__decorate([MinLength(8)…` for
    class-validator; `Validators.minLength(` for Angular;
  - HTML constraint attributes added to domscan forms;
  - output: "password: 8–64 chars, `pattern` present" per field name.
  - These are code facts, not user data. Regexes are capped at 200 chars and scrubbed.
- **Catalogs:** i18next/react-intl/vue-i18n resource objects. Keys are classified with a lexicon:
  `subscription_past_due, trial_expired, card_declined, payment_requires_action, seat_limit_reached,
  account_locked, rate_limited, email_unverified`. Result: "the backend can report these states". An
  error key with no client validator ("password_breached") → "server enforces rules not mirrored
  client-side" (INFERRED).
- **Enum lifecycles:**
  - literal sets from `case "x":` chains on `.status`;
  - TS enum emit (`e.ACTIVE="active"`);
  - i18n key families (`subscription.status.*`);
  - values observed on status-like paths across states and history;
  - ordering from a vendored lexicon (Stripe subscription: incomplete → trialing → active →
    past_due → canceled/unpaid/paused) or from transitions observed in history;
  - output: a Mermaid lifecycle "frontend-known states".

### 3.9 Meter-rule inference — S (~200 lines)
- Extends `paywall.js:351-365` with a counter series `c_k` (storage, cookie, API key paths), a wall
  indicator `w_k`, and an optional remaining `r_k`.
- **Rule fit:**
  - monotone step `s` (`c_k − c_{k−1}` constant);
  - limit `L` = the first k with `w_k = 1`, giving L = c at the first wall;
  - `r_k + c_k` constant gives a cross-check of L;
  - reset window from the counter cookie's `Expires`/`Max-Age` minus capture time (rounded to 1 d,
    7 d or 30 d) or from `resetAt`/`period` keys.
- **Verdict:** "metered: L=3 free views per 30-day rolling window (counter `pc` cookie, client-side,
  resettable)". CONFIRMED when the predicted wall load equals the observed one; INFERRED otherwise.
  It needs ≥ L+1 loads, and the report says so.

### 3.10 Deterministic "Explain the backend" narrative — M (~500 lines)
- **Fact graph:** typed facts `{id, kind, subject, predicate, object, status, refs}` produced by
  §3.1–3.9 and the paywall/posture analyzers.
- **Templates:** ~40 templates keyed on fact patterns with slot filling. Statuses map to verbs:
  CONFIRMED = "is", INFERRED = "is likely / consistent with", CONTRADICTED = "declares X but",
  UNKNOWN = "NOT DETERMINED: needs …". Sentence confidence = min over its facts; citations go
  through the E-index.
- **Ordering:** auth → gating → data delivery → billing → experiments → limits → coverage gaps.
  Paragraphs are de-duplicated by subject.
- **Example template:** `gate(ep, G2|G3) ∧ keying(ep, cookie c) ∧ field(ep, sub, F)` → "Content is
  gated server-side for {deny states} by {ep} ({status}), which keys on cookie `{c}`; {allow states}
  get {status} with field `{F}` [E…]".
- **LLM layer:** off. Optional later as a *rewriter* over the redacted fact graph only. Every output
  sentence must cite fact ids and a validator rejects uncited claims; see user decision 6.

## 4. Moonshots

1. **Coverage planner ("what to click next, in which session").** For every UNKNOWN authz cell or
   unseen flow edge, rank the routes whose bundle chunk references that endpoint string (static
   endpoints × route manifest × chunk graph). Output: "Open /library as session *free*: chunk 12 calls
   GET /api/downloads, whose gate is UNKNOWN for free". This turns Record Flow into guided passive
   discovery with no tool-made requests. *Feasibility: high.* MVP (~300 lines): list UNKNOWN cells
   plus the routes whose chunk contains the endpoint literal.
2. **Entitlement-rule synthesis with version spaces.** Learn the smallest boolean rule over observed
   attributes (JWT claims, cookies present, flag assignments, meter count, state kind) that predicts
   access outcomes. Use exhaustive search over ≤3-literal DNF and report ALL minimal consistent
   hypotheses: "access = plan∈{pro,team} ∨ meter_remaining>0 (consistent with 9/9 observations; 1
   alternative equally consistent)". *Feasibility: medium*, limited by data scarcity; an honest
   version space beats a single guess. MVP: 1–2 literal rules.
3. **Trust-boundary map from provenance.** Tag every value as server-minted, client-minted or
   third-party-minted, and flag server responses that echo client-minted values under
   price/amount/plan/role keys ("checkout session `amount` equals the amount the browser sent — server
   may trust client-supplied price; NOT TESTED"). It is the passive analogue of business-logic
   tampering tests. *Feasibility: medium-high* once the VPG exists; low-entropy amounts must stay
   candidates (coincidence).
4. **Backend digital twin export.** Bundle the OpenAPI 3.1 export (from the api-spec angle) with
   `links` (VPG), `x-rs-authz` per operation (matrix), `x-rs-flow` (state machine) and
   `x-rs-business` (plans, meters). The result is a replayable *model* for authorized test
   environments, not traffic. *Feasibility: medium*; MVP is a JSON/YAML export.
5. **Behaviour drift over time.** With the stable install key (user decision 1), track fingerprints
   of public catalog facts, experiment assignments and gates across scans: "price test: Pro showed
   $12 in 3 of 7 scans", "the free tier lost GET /api/export on 2026-11-02". MVP: diff of the catalog
   and matrix tables in `diff.js`.

## 5. Prior art

| Tool / paper | License | What to borrow / how ours is better | URL |
|---|---|---|---|
| RESTler (ICSE'19) | MIT | producer→consumer inference. Ours infers it from observed traffic by value fingerprints and never fuzzes | https://github.com/microsoft/restler-fuzzer |
| Morest RPG (ICSE'22) | paper | property graph of schema + operations, updated from responses. We build ours passively | https://arxiv.org/abs/2204.12148 |
| Schemathesis stateful | MIT | Location-header link inference; OpenAPI links. We infer links from any channel | https://schemathesis.readthedocs.io/en/stable/explanations/stateful/ |
| Deemon (CCS'17) | no license file | traces → property graph with data flow + state transitions. We get similar graphs without server instrumentation | https://arxiv.org/abs/1708.08786 |
| Black Widow (S&P'21) | paper | inter-state dependency tracking. We use it for flow mining, not attack | https://www.cse.chalmers.se/research/group/security/black-widow |
| Autorize (Burp) | no SPDX license | the authz-enforcement comparison idea. Autorize REPLAYS requests; we only compare natural fetches | https://github.com/Quitten/Autorize |
| Synoptic (FSE'11) | NOASSERTION | temporal invariants AFby/NFby/AP (names from memory, unverified) | https://homes.cs.washington.edu/~mernst/pubs/synoptic-fse2011-abstract.html |
| FlexFringe | GPL-3.0 | EDSM/Alergia state merging. Concepts only, no code | https://arxiv.org/abs/2203.16331 |
| PM4Py | AGPL-3.0 | DFG / heuristics-miner formulas. Concepts only | https://github.com/process-intelligence-solutions/pm4py |
| FCA role mining (Molloy et al.) | paper | lattice-based role discovery | https://docs.lib.purdue.edu/ccpubs/189 |
| EvoMaster | LGPL-3.0 | white-box taint for inputs. We do black-box value provenance | https://github.com/WebFuzzing/EvoMaster |
| Optic / mitmproxy2swagger | MIT / none | traffic → spec (api-spec angle). We add causality and authz | https://github.com/opticdev/optic |
| LaunchDarkly js-core | NOASSERTION | evalx endpoint and Flag shape (facts only) | https://github.com/launchdarkly/js-core |
| Statsig js-client | ISC | djb2 name hashing; init response fields | https://github.com/statsig-io/js-client-monorepo |
| GrowthBook SDK | NOASSERTION (MIT core, unverified) | FeatureRule fields | https://github.com/growthbook/growthbook |
| Optimizely JS SDK | Apache-2.0 | datafile URL + experiment schema | https://github.com/optimizely/javascript-sdk |
| IETF RateLimit fields draft-11 | IETF | header grammar | https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/ |
| Cloudflare challenge detection | docs | `cf-mitigated: challenge` | https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response |
| AWS WAF challenge | docs | `x-amzn-waf-action`, `aws-waf-token` | https://docs.aws.amazon.com/waf/latest/developerguide/waf-captcha-and-challenge-actions.html |

No code is vendored. Every item above is borrowed as concepts or formulas, implemented in a few
hundred lines of plain JS.

## 6. Must NOT do

- Replay a request under another state's credentials, strip cookies to "test" a gate, or request
  an endpoint in a state that did not call it (Autorize-style). Fill N/R cells only with natural
  traffic from more sessions or Record Flow.
- Fetch flag, pricing or entitlement APIs the page did not call. Never use harvested keys (LD
  client-side ID, Statsig client key, GrowthBook client key, Stripe `pk_`) against vendor APIs.
- Decrypt `encryptedFeatures`, AMP-encrypted or otherwise encrypted payloads, even when the key
  ships to the client.
- Solve or evade challenges: no CAPTCHA solving, stealth patches, TLS or UA impersonation, or IP
  rotation. Do not retry on 429 except to back off. Do not treat WAF challenge 403s as authorization
  denials.
- Submit forms, type into fields to learn validation, modify meters, cookies, storage or JWTs to
  "test" a rule, or click buy/cancel. The charge guard stays on.
- Persist raw IDs, cursors, JWTs, LaunchDarkly contexts, Statsig `user`/`evaluated_keys`, or the
  user's own invoices or amounts. Do not put hashes at rest in the default mode.
- Claim "endpoint X is protected", "no IDOR" or "no other flow exists" from absence of evidence.
- Send the fact graph to a remote LLM by default.

## 7. Tests & fixtures

New fixture sites in `test/fixtures/sites/` (zero-dep server, `.test` hosts; secret-shaped values
assembled at runtime as in `multi.js`). Each ships a ground-truth (GT) export.

| Fixture | Content | Assertion / metric |
|---|---|---|
| `provenance.js` | catalog → checkout session → fake PSP host `/c/pay/{id}`; JWT whose payload embeds the session id; base64-JSON `state`; URL-encoded cursor; `XSRF-TOKEN` cookie echoed in `X-XSRF-TOKEN`; meta CSRF token; plus decoys (same 4-digit number in unrelated JSON; 400-item feeds) | edge precision ≥0.95 and recall = 1.0 vs `GT.edges`; CSRF mechanism = double-submit + synchronizer; decoy edges = 0 or INFERRED only |
| `tiers.js` | cookie tiers guest/free/sub; endpoints: public, personalized, 401 authn, 403 `no_subscription`, 200 soft-deny `{entitled:false}`, field-redacted `fullText`, client-side-only gate (fullText for all + CSS wall), sub-only endpoint (N/R elsewhere), Bearer JWT with `plan` claim | matrix golden (100% cell accuracy); G0–G6 labels; keying names cookie `tier`; lattice = chain; N/R printed as UNKNOWN; coverage % |
| `tiers-addon.js` | two subscriber sessions with disjoint add-ons | lattice = incomparable → add-on model |
| `flags.js` | LD-shaped evalx (b64 context in path), Statsig-shaped init with djb2 names + bundle containing the names, GrowthBook features with weights/conditions + one `encryptedFeatures`, Optimizely-shaped datafile | experiments list golden; hashed names mapped; encrypted payload reported "NOT decoded"; no context attribute VALUE in scan dir |
| `pricing.js` | DOM "$9.99/mo", JSON-LD Offer, `/api/plans` 999 USD, a JPY plan, 14-day trial, coupon 20% × 3 months; Pro displays 12.00 while the checkout session says 1499 | catalog golden; JPY minor units; CONTRADICTED finding for Pro |
| `ratelimit.js` | `RateLimit-Policy: "burst";q=100;w=60`, decreasing `RateLimit` remaining across 2 endpoints, one 429 + `Retry-After`; fake bot cookies/headers on the main doc of one pass | quota parsed; shared bucket; challenge coverage warning; no extra requests (server log) |
| `validation.js` | minified zod-like and yup-like chains, JSON schema, HTML constraints, i18n catalog with `subscription_past_due`, status `switch` | rules and lifecycle golden |
| `recflow.js` (extend) | three pages + two SPA `pushState` steps + mutation; run as 2 recordings | DFG/state diagram golden; invariants with support; alignment output |
| `paywall.js` (extend) | counter cookie `Max-Age=2592000`, wall at load 4 | rule L=3, window 30 d, CONFIRMED |

Global assertions:
- (a) no planted ID, token, cursor or LD context value appears anywhere in the scan directory
  (extends the existing planted-secret sweep);
- (b) the fixture server log shows only page-made requests (observe-only proof);
- (c) replay of the journal reproduces `rs.provenance` and the matrix byte-for-byte;
- (d) a perf test where the VPG over a synthetic 800 × 400-item workload finishes in < 3 s on CI,
  with heap < 100 MB;
- (e) the ReDoS budget applies to every new regex;
- (f) regression tests for the bugs in §2: the 2nd session logged out is flagged; the date-path
  document is not an IDOR candidate.

## 8. User decisions (recommendation first)

1. **Value fingerprints at rest?** → Recommended: **per-run, in memory only**; journal edges and
   diffs without hashes. Alternative: HKDF(install-salt, "rs.value/1") HMACs at rest to enable
   cross-scan drift and multi-recording comparison (§4.5). The risk is dictionary attacks on
   low-entropy values if the keychain-protected salt leaks.
2. **Public business facts in reports** (plan names ≤40 chars, prices, currency, interval, trial
   length, discount %) → Recommended: **yes, if seen in a guest pass or visible on the page**;
   otherwise shape only.
3. **Code-like token allowlist** (status/error/enum codes, flag keys, variation names, GraphQL
   operation names; regex `^[A-Za-z0-9_.:-]{1,40}$`, minus a PII/entropy denylist) → Recommended:
   **yes**.
4. **Header value allowlist extension** (`ratelimit*`, `x-ratelimit-*`, `retry-after`,
   `cf-mitigated`, `x-amzn-waf-action`, numeric/enum guarded) → Recommended: **yes**.
5. **Multi-session Record Flow** (record the same flow once per session, sequentially; the tool
   aligns them; no replay) plus soft steps on SPA navigations → Recommended: **yes**.
6. **LLM narrative layer** → Recommended: **off**. If enabled later: a local model first; a remote
   API only with the redacted fact graph, an explicit per-scan consent and a citation validator.
7. **Offline Statsig hash mapping** (djb2 of names found in the site's own bundles) → Recommended:
   **yes**. It is offline and decodes no secret.
8. **Default enablement on the old laptop** → Recommended: VPG, matrix and flags on in
   standard/deep, off in quick. Disclose the caps.

## 9. Verification log

Verified (how):
- Repo behaviour read at the cited lines. Bugs verified by execution:
  - the `checks.access()` run with synthetic passes flagged
    `GET news.example.com/2024/11/29/story-title [sequential-looking number]` as an IDOR candidate;
  - `session-verdict` first-pass-only, confirmed by reading `session-verdict.js:14-17`;
  - Bearer/cookie JWTs not claim-analyzed: `pass.js:351` and `pass.js:810` only call `addOwn`;
    `analyzeJwt` is reached only through secrets engine hits (`secrets/engine.js:191`).
- VPG prototype (`/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/behavior/prov.js`):
  - recovered 3/3 planted edges (JSON body, URL path, JWT claim) with 0 false edges;
  - load: 480k produced leaves and 13k consumer checks;
  - 2.7 s and 74 MB heap on Node 22, 4 vCPU.
- Hash benchmark (`.../scratchpad/behavior/hashbench.js`), 300k values: HMAC-SHA256 513 ms; keyed
  FNV-2×32 59 ms.
- Statsig init fields and `hash_used: "djb2"`: fetched SDK test data; `_DJB2` source fetched
  (`client-core/src/Hashing.ts`).
- LaunchDarkly evalx paths and Flag fields: fetched js-core `Endpoints.ts` and `types/index.ts`.
- GrowthBook FeatureRule fields and `encryptedFeatures`: fetched sdk-js `types/growthbook.ts`.
- Optimizely datafile URL template and trafficAllocation/endOfRange: fetched javascript-sdk sources.
- Licenses via the GitHub search API: RESTler MIT, Schemathesis MIT, FlexFringe GPL-3.0, PM4Py
  AGPL-3.0, Statsig ISC, Optimizely Apache-2.0, EvoMaster LGPL-3.0, Optic MIT; Synoptic, LD and
  GrowthBook NOASSERTION; Deemon/Autorize/mitmproxy2swagger no SPDX.
- IETF RateLimit draft-11 (May 2026) existence and the `q`/`w` item syntax: datatracker via search
  results. The full text could not be fetched (www.ietf.org is not reachable from this session).
- Cloudflare `cf-mitigated: challenge`; AWS WAF `x-amzn-waf-action` and `aws-waf-token`: official
  docs via search.

Unverified:
- Synoptic invariant names (paper PDF blocked).
- Exact PostHog `/flags` v2 response keys (the docs conflict).
- The Stripe pricing-table network shape.
- Paddle, Chargebee, Recurly, Piano, RevenueCat Web and Zuora object fields (from memory).
- DataDome, HUMAN, Akamai, Kasada and Imperva signals (practitioner and vendor blogs only).
- Split, Unleash, Flagsmith, ConfigCat and VWO payload shapes.
- Cost on the 2015 MacBook Air (extrapolated 3–4× from this box).
- GrowthBook core license details.
