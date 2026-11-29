# v3 research 07 - The magic layer: Backend Knowledge Graph, moonshots, Backend Atlas UX, exports

Scope: the synthesis layer that every other v3 decoder writes into, the product
surface (report "Part 0", offline Backend Atlas, live progress), exports, and the
moonshots. Prototypes (BKG builder, schema-gated path templating, exporters,
zero-dep layouts, CSP-strict Atlas page) were written and run in the scratch
dir `scratchpad/moonshot-ux/proto/` against bundles produced by the REAL repo
pipeline (`reduceEvents -> passEvidence -> finishBundle`); numbers below come
from those runs unless marked (unverified).

## 1. TL;DR

1. **One Backend Knowledge Graph (`rs.bkg/1`)** that every decoder writes *claims* into (node/edge + signal + evidence ref + polarity) instead of free-form `facts.*`; statuses are computed, never asserted. Prototype: 27 KB (5 KB gz) for a small scan, 785 KB (75 KB gz) for ~600 endpoints built from 10k requests in ~0.3 s.
2. **Subjective-logic evidence fusion** (Beta mapping `b=r/(r+s+2)`, `u=2/(r+s+2)`) gives CONFIRMED / INFERRED / UNKNOWN / **CONTRADICTED** consistently across decoders, makes "a second load upgrades the claim" automatic, and is calibratable per signal on the benchmark corpus (print each label's measured precision in the report).
3. **One canonical endpoint identity** with *schema-gated* path templating (collapse a path position only if its values are id-shaped or their responses share one shape) - fixes three disagreeing normalizers and the "every user id is a new endpoint" report bug.
4. **"Decoded Backend" Part 0** at the top of every report: a deterministic, footnoted narrative + C4-style summary generated from BKG queries ("proof-carrying prose"); the 18 legacy sections follow.
5. **Backend Atlas**: one self-contained offline HTML (same hash-CSP model as `report.html`), layouts precomputed in a worker (hand-written force + Sugiyama, ~4 KB, no vendored lib needed); service map, endpoint explorer with role x status access matrix, schema/ER, flows, timeline, diff, evidence drill-down. Verified in headless Chrome under the strict CSP.
6. **Standards exports from the BKG**: OpenAPI 3.1 (3.2 opt-in for SSE `itemSchema`), AsyncAPI 3.0 for WebSockets, CycloneDX 1.7 SBOM + SaaSBOM with per-technique evidence confidence; Postman/Bruno/Insomnia via OpenAPI import. All three validated against official schemas, values-free.
7. **Moonshots**: offline **backend digital twin** (synthesized-value mock server from the BKG), **observation planner** (value-of-information ranked "visit these pages to decode more" - active learning with zero tool-sent requests), **backend genome** (archetype matching), **Ask the backend** (deterministic query engine first; LLM only as an opt-in with a whitelist serializer and citation verifier).
8. Repo bugs found: endpoint map ignores all non-primary passes; section 7 `backstopOnly` note can never print; diff silently caps at 100; "none observed" printed without a coverage check; history list parses 50 full bundles on the main thread.

## 2. What exists today

The capture side is strong (CDP network/WS/SSE, bodies hashed and scrubbed in a
worker, static JS extractors, journal + replay). The *synthesis* side - turning
evidence into one model of "the backend" - does not exist yet: every analyzer
writes its own ad-hoc `facts.*` blob and the reports are 18 text sections.

| Area | Today (file:line) | Depth / gap |
|---|---|---|
| Unifying model | `src/model/schema.js:9` `rs.bundle/1` = passes + findings + free-form `facts`; `src/analyzers/index.js:22-31` 8 analyzers write `facts.<name>` | No shared entity model: an endpoint, a vendor, a library are strings inside different facts blobs. Nothing can be joined, queried, diffed or exported generically. |
| Confidence | `src/model/finding.js:16` `confirmed/inferred/unverified/unknown` | No **CONTRADICTED**; no numeric strength; no combination of independent signals (two analyzers seeing the same thing do not reinforce; a contradiction is never detected). |
| Dedupe | `src/analyzers/index.js:57` keeps the FIRST finding per id | Comment says "keep the most specific" - it keeps the first registered (bug-ish: order decides). |
| Analyzer view | `src/analyzers/index.js:41` rebuilds `toLegacyData()` for every analyzer | 8x the same projection per scan; cheap today, quadratic-ish once a BKG builder and more decoders run on a 2015 laptop. |
| Endpoint identity | three different normalizers: `src/model/diff.js:13-19` `template()` (digits/uuid/hex), `src/analyzers/static.js:44` (`/\d+` only), `src/analyzers/derive.js:65-68` `hostPath()` (no templating at all) | **Bug/shallowness**: report section 7 lists `/api/users/123` and `/api/users/456` as two endpoints; static-vs-observed matching uses a different rule than diffing, so "JS-only endpoint" flags and diffs disagree. |
| Endpoint scope | `src/model/evidence.js:172` `network: pe.requests` (primary pass only), consumed by `src/report/txt.js:62` and `src/analyzers/summary.js:32` | **Gap**: API calls seen only in the guest, a second session or crawl passes never reach the endpoint map / summary (only `diff.js:27` looks at all passes). Whole-backend reconstruction needs the union with per-role attribution. |
| Section 7 duplication | `src/report/txt.js:396-417` re-implements `derive.apiEndpoints` (`derive.js:139`) | **Bug**: the copy never sets `backstopOnly`, so the "seen only by the network-layer backstop" note at `txt.js:417` can never print. |
| Response shape | `src/workers/tasks.js:137` `topLevelKeys()` only; `src/collectors/network.js:153` | No nested shape, no types, no arrays-of-objects, no enum/format detection -> no schema, no entity model (other v3 agents cover inference; the BKG must give it a home). |
| Realtime | `src/collectors/network.js:122-133` WS/SSE counts + up to 40 key names per socket | No per-direction message schemas, no message "types" (discriminator), nothing an AsyncAPI export could use. |
| Diff | `src/model/diff.js:54` endpoints added/removed `.slice(0,100)`; `diffLines` (`diff.js:85`) prints `.length` of the sliced arrays | **Bug**: a >100 change silently reports "+100"; cap not disclosed. WS/SSE channels (`diff.js:27` excludes them), schemas, vendors, auth never diffed. |
| "None" without check | `src/report/txt.js:441`, `txt.js:507` | Print "No payment endpoints / no request bodies observed" without checking the debugger step (section 7 does check, `txt.js:397`). Violates "never print none for something not checked". |
| HTML report | `src/report/html.js:29` strict CSP (`default-src 'none'`, hashed inline style+script), `html.js:43` sections dumped as `<pre>` | Safe but flat: no map, no drill-down, evidence index is a table at the bottom. The CSP model is exactly right for an offline Atlas (inline `<svg>` is DOM, not an `img-src` fetch - verified, section 9). |
| Exports | `src/report/formats.js` md / SARIF 2.1.0 / HAR 1.2; `formats.js:68` SARIF `informationUri: "https://github.com/"` placeholder | No OpenAPI / AsyncAPI / GraphQL SDL / Postman / ERD / SBOM. HAR is the only "replayable" artifact, and that is the wrong thing to make easy. |
| UI | `index.html:5` CSP `script-src 'self'`; `renderer.js:109-120` progress tree = pass/load/phase; `renderer.js:218-232` results = severity counters | Nothing shows *what was learned*; there is no in-app viewer - the user opens a folder (`renderer.js:207`). |
| History | `src/app/ipc.js:45` `JSON.parse` of up to 50 full `bundle.json` files synchronously in the main process on every refresh | On a 2015 MacBook Air with multi-MB bundles this freezes the UI; a ~5-20 KB per-scan BKG summary would fix it. |
| Privacy | `src/redact/ingest.js:9` URLs redacted at ingest; `src/redact/mask.js:49-56` short non-sensitive query values (<=32 chars) are kept | Fine for reports, but an export must never turn those kept values into `example:` fields (e.g. `?q=` search terms are user data). Policy in 3.1. |

## 3. Capabilities to add (ranked by leverage)

### 3.1 Backend Knowledge Graph `rs.bkg/1` + claim fusion (effort L, ~900 lines)

**What it decodes / why magic.** Every decoder (API surface, schemas, entities,
infra, auth, plans/entitlements, flows, tech stack) writes into one graph, so the
product can answer "what is this backend?" as a whole: services, what each
exposes, who may call it, what data it holds, which vendors it depends on, what
changed - and every node/edge can be clicked down to E-numbered evidence.

**Data model.** Closed enums (unknown types rejected, like `makeFinding`):

- Nodes: `Service, Host, Endpoint, Operation, Channel, Message, Schema, Field, Entity, AuthScheme, Role, Plan, Entitlement, Flow, Step, Vendor, Technology, Region, Release, Finding`.
- Edges: `HOSTED_ON, SERVES, HAS_OPERATION, ACCEPTS, RETURNS, HAS_FIELD, REFERENCES (Field->Entity, FK), FLOWS_INTO (Field->Param, value provenance), USES_AUTH, OBSERVED_AS (Operation->Role, statuses), GATED_BY (Operation|Field->Entitlement), OFFERS (Plan->Entitlement), NEXT / CALLS (Flow steps), PROVIDED_BY (->Vendor), RUNS_ON (->Technology), LOCATED_IN (->Region), CHANGED_IN (->Release), SUPPORTS / CONTRADICTS (Finding->x)`.
- Record: `{ id, t, k, p:{...value-free props}, c:{ r, s, direct, sig:{signal:count} }, o:{b,d,u,p}, s:STATUS, e:[evidence idx <= 8], eMore, first:{scan}, last:{scan} }`.
- `id = t[0] + sha1(t + "|" + canonicalKey).slice(0,11)` where the canonical key is value-free (templated path, `op key + status class` for response schemas). Stable ids make diffs, history and Atlas deep links trivial (same idea as finding ids, `src/model/finding.js:38`).
- `evidence: [[t, pass, id]]` deduped table; E-number = index+1. It should *replace* the per-report numbering in `src/report/evidence-index.js` so txt/html/md/SARIF/Atlas/exports cite the same E-numbers.

**Writing API (the only way decoders touch it).** `G.claim(target, signal, ref, against)`;
decoders never set `s`. A **signal catalog** (versioned data, `signalsVersion`) gives each
signal an evidence weight and a `direct` flag:

| signal | w | direct | example |
|---|---|---|---|
| `obs.cdp.request` | 8 | yes | request seen over CDP |
| `obs.cdp.status` | 6 | yes | status for a role (guest 401 vs session 200) |
| `obs.body.keys` / `obs.ws.frames` | 4 / 6 | yes | keys in a captured body / frames on a socket |
| `obs.header` | 5 | yes | `server: envoy`, `authorization: Bearer [..]` scheme |
| `static.js.call` / `static.js.string` | 3 / 1.5 | no | literal inside `fetch()` / anywhere in shipped JS |
| `catalog.host` | 4 | no | host matches vendor catalog (`derive.js:15`) |
| `template.cardinality` | 1 | no | path position collapsed |
| `name.heuristic` | 0.7 | no | token "billing" in a path |

Initial weights are priors; 3.8 replaces them with calibrated values.
Correlated repeats (same request in N loads, same literal in N bundle copies) add
`w * (1 + log2 n)` instead of `n * w` (dependency groups = same signal + same
canonical target + same pass kind).

**Fusion (subjective logic, Josang; Beta-evidence mapping, W = 2):**
`b = r/(r+s+W)`, `d = s/(r+s+W)`, `u = W/(r+s+W)`, projected `P = b + a*u`
(`a` = base rate per claim type, default 0.5). Cumulative fusion of independent
sources is simply addition of `r` and `s`, so decoders can run in any order.
Status (thresholds calibrated in 3.8):

```
if r >= 1 and s >= 1 and min(r,s)/max(r,s) >= 0.25 -> CONTRADICTED
elif u > 0.5 (i.e. r+s < W) or claim not covered  -> UNKNOWN (with coverage reason)
elif direct and b >= 0.80 and d < 0.05             -> CONFIRMED
elif b > d                                         -> INFERRED
else  report the NEGATED claim with mirrored (s, r)   # e.g. "public endpoint"
```

Prototype behaviour (real pipeline, synthetic SaaS): `GET /v2/me` with guest 401 +
session 200 -> "requires authentication" `r=6` -> `b=0.75` INFERRED; a second guest
load gives `r=12`, `b=0.857` -> CONFIRMED. `GET /v2/plans` guest 200 -> `r=0, s=6`
(the prototype printed UNKNOWN; with the negation rule it is reported as "public",
INFERRED after one load). Vendor membership from the host catalog alone stays INFERRED (indirect).
`unverified` (`finding.js:16`) maps to INFERRED with `u in (0.3, 0.5]`; add
`contradicted` to `CONFIDENCES` and to the HTML filter (`html.js:39`).

**Storage and size.** `bkg.json` next to `bundle.json` (journal-replayable: built by a
pure function of the bundle), plus `bundle.bkgSummary` (<= 20 KB: counts by
type/status, top services, hosts, auth schemes, change counts) which `listHistory`
reads instead of whole bundles (`src/app/ipc.js:45`). Measured: 21-request scan ->
58 nodes / 45 edges / 27 KB (5 KB gz); 10k requests over ~600 templates -> 958 nodes /
1545 edges / 788 KB (75 KB gz), build 274-311 ms, heap 87 MB (this container;
expect 3-5x slower on a 2015 dual-core - run in the existing worker pool
`src/workers/pool.js`). Caps: 8 evidence refs per element (`eMore` counted), 60 keys
per schema node, all disclosed.

**Diff.** By stable id: added / removed / changed (`status A -> B`, `+fields`,
`-fields`, statuses per role). Caps carry `{total, items, more}` - never a silent
`.slice(0,100)` (`diff.js:54`). Prototype: adding one endpoint between scans yields
exactly `Endpoint`, `Operation`, `Schema` added.

**Confidence model** = the fusion above. **Risks**: double counting correlated
signals (mitigated by groups + calibration); id churn when templating rules change
(version the canonicalizer; keep an alias map old-id -> new-id for one release).
**Observe-only/privacy**: consumes only already-redacted evidence; canonical keys
and props are templates, key names, types, counts - no values.
Refs: Josang, *Subjective Logic* (2016); https://www.openphilanthropy.org/wp-content/uploads/Josang2013.pdf (unverified content).

### 3.2 Canonical endpoint identity + schema-gated templating (effort S-M, ~200 lines)

One `canonicalEndpoint(method, url, siblings)` used by report, diff, static
matching, BKG and exports (replaces `diff.js:13`, `static.js:44`, `derive.js:65`):

1. shape rules per segment: `^\d+$ -> {id}`, UUID -> `{uuid}`, hex>=16 -> `{hex}`, `[REDACTED..]` -> `{token}`, `[A-Za-z0-9_-]{20,}` -> `{opaque}`;
2. cardinality collapse (Cloudflare-style "path normalization"): group concrete paths by (prefix, suffix, depth); a literal position joins a template only if >= 4 distinct values AND (all values id-like `^[A-Za-z]{0,4}[-_]?\d{3,}$` or mixed alnum >= 10) OR their response key-sets agree: core = keys present in >= 50% of variants, per-value Jaccard to core >= 0.6. Outliers stay literal.
3. path-parameter naming for exports: singularize the previous segment (`orgs/{id}/users/{id}` -> `/orgs/{orgId}/users/{userId}`; OpenAPI forbids duplicate parameter name+location).

Prototype results: `/products/{shoes,hats,socks,bags}` (same shape) collapse while
`/products/new` (form shape) stays literal; `/v2/{users,orders,plans,teams}/me` stay
literal; `INV-10023..26` collapse; 300 differently-shaped resources are NOT merged.
A naive cardinality-only rule merged all 300 resources into one endpoint and
`/products/new` into the template - the gate is essential. **Confidence**: template
membership via shape rule = INFERRED (`template.cardinality`), never CONFIRMED.
Refs: https://blog.cloudflare.com/ml-api-discovery-and-schema-learning/ ;
https://developers.cloudflare.com/api-shield/security/api-discovery/ .

### 3.3 "Decoded Backend" Part 0 + proof-carrying narrative (effort M, ~450 lines)

Every report (txt/html/md, Atlas home) opens with **Part 0 - Decoded Backend**:

```
DECODED BACKEND  app.acme.test   scan s2 vs s1   observe-only   2 states (guest, session-admin)
Shape:   1 first-party service on api.acme.test (envoy behind cloudflare) [E1,E13]  CONFIRMED
API:     REST /v2 (5 operations) + GraphQL (1 endpoint, ops by name) + 1 WebSocket channel
Access:  2 operations need login (guest 401 / session 200) [E2,E9]  INFERRED->CONFIRMED with 2 loads
Data:    entities User, Org, Invoice (keys only; relations INFERRED from shared id names)
Vendors: Stripe (payments), Sentry (errors), Intercom (support)  - data flow outbound
Changed: +1 endpoint GET /v2/orgs/{orgId}/audit-log since s1
Unknown: server-side entitlement checks NOT OBSERVABLE; billing routes never visited (see Next steps)
Next:    open Settings > Billing (3 endpoints referenced in JS, never observed)
```

Algorithm: ~12 paragraph templates, each = (BKG query, sentence template,
inclusion rule). A sentence is emitted only if its query returns elements; its
status word is the *weakest* status among cited elements; its footnote is the
union of their E-refs (max 4 + "and n more"). UNKNOWN facts get an explicit
"NOT DETERMINED (reason)" line from coverage; nothing is phrased as absence.
C4 export (3.5) is generated from the same queries. Tagline / naming in section 8.

### 3.4 Backend Atlas - offline interactive single-file HTML (effort L, ~1,200 lines)

**Views** (one page, hash-routed `#/service/<id>`):
1. *Home* = Part 0 + status donut (CONFIRMED/INFERRED/UNKNOWN/CONTRADICTED counts) + change badge.
2. *Service map*: lanes Browser | Edge/CDN | First-party hosts/services | Third-party vendors; edges weighted by request count; semantic zoom (services -> hosts -> endpoints) keeps <= ~150 visible nodes.
3. *Endpoint explorer*: trie by host/path segment; filters method/status/role/kind; per operation an **access matrix** (rows = roles from passes, cells = observed statuses) - the single most "magic" view for an auth model.
4. *Schema viewer* (fields, types, optional/required, formats, provenance) and *ER diagram* (entities + REFERENCES, crow's-foot glyphs in SVG).
5. *Flows*: Sugiyama layout of recorded flows / state machines (Record Flow steps).
6. *Timeline / change radar*: scans of this target, per-scan diff chips, click -> diff view (added green, removed red, changed amber).
7. *Evidence drawer* on every element: status, opinion bar (b/d/u stacked), signals with counts, E-refs with redacted descriptions, "what would confirm this" (moonshot 4.3).
8. *Search*: inverted index of labels/keys built at render time (no runtime parsing cost).

**Layout (no dependency needed).** Precompute coordinates in the worker at report
time and embed them, so the old laptop only draws:
- force: Fruchterman-Reingold with a uniform grid for repulsion (O(n+m)/iteration), seeded -> deterministic. Measured 300 iterations: 50 ms (100 nodes), 98 ms (300), 622 ms (1,000), 1.6 s (2,000).
- layered (flows/ER): DFS cycle breaking, longest-path layering, dummy nodes, 8 barycenter sweeps. Measured crossings 18 -> 5 (12 states), 368 -> 50 (40 states), 2016 -> 396 (80 states) in 1-10 ms.
- both together ~4.2 KB minified. Pack disconnected components (the prototype's raw force layout pushed small components to the borders - visible in the screenshot) and use lanes for the service map.
- Vendoring alternative (USER DECISION, section 8): `@dagrejs/dagre` 1.1.4, MIT, 96 KB min / 28.7 KB gz (layered only); `d3-force` 3.0.0 + quadtree/dispatch/timer, ISC, ~17 KB min / ~7 KB gz; `cytoscape` 3.30.2, MIT, 373 KB min / 117 KB gz; `elkjs` is `EPL-2.0 OR GPL-3.0` and 8 MB - avoid; `mermaid` 12.x is 131 MB unpacked with 22 deps - avoid (emit Mermaid *text* only).

**Security model (verified in headless Chrome, section 9).** Same as `html.js:29`:
`default-src 'none'; style-src 'sha256-..'; script-src 'sha256-..'; img-src 'none'`.
Data in `<script type="application/json">` (inert, not subject to `script-src`),
serialized with `<`, `>`, `&`, U+2028/9 escaped; DOM built with `createElementNS` +
`textContent` only (never `innerHTML`); presentation via SVG attributes, classes and
CSSOM (`el.style.x = ..` works; `setAttribute("style")` is blocked by
`style-src-attr`). A hostile label `</script><img onerror=..>` stayed text.
Caps: 5 MB data block (prune to summary + note beyond), 2,000 drawn nodes.

**In the app.** "Open Atlas" button (`renderer.js:207` area) opens the file in a new
`BrowserWindow` with `sandbox:true`, no preload, `nodeIntegration:false`,
navigation blocked, and the page's own CSP; no new IPC surface.

**Live progress - "the backend is materializing".** The runner already streams
`scan-progress` (`renderer.js:209`). Add throttled (<= 2/s) `bkg-delta` events from a
cheap incremental builder in main (host + template + method + role/status only):
"api.acme.test - 7 endpoints (2 need login) - realtime channel - vendors: Stripe,
Sentry". The final BKG is rebuilt from the journal, so the live view is a preview
and never the source of truth. Payloads use templated paths only.

### 3.5 Exports hub (effort M, ~700 lines; all values-free)

| Export | Built from | Notes (verified unless marked) |
|---|---|---|
| **OpenAPI 3.1.0** (`openapi.json`) | first-party Operations, Schemas, AuthSchemes | named path params, responses per observed status, `security` from observed schemes, `x-rs-status`, `x-rs-opinion`, `x-rs-evidence`, `x-rs-requires-auth`; `info.description` states "observed surface only; absence = NOT OBSERVED". Prototype validated with openapi-spec-validator 0.9.0. |
| OpenAPI **3.2.0** (opt-in) | + SSE / QUERY | 3.2.0 released 2025-09-19: `itemSchema` for sequential media types incl. `text/event-stream`, `additionalOperations`, `in: querystring`. Default stays 3.1 for tool support (unverified across importers). |
| **AsyncAPI 3.0.0** (`asyncapi.json`) | Channels/Messages | one server per WS host, channel per path, `send`/`receive` operations from frame directions, message payload = observed keys. Validated against the official 3.0.0 JSON Schema; 3.1.0 schema also exists. Needs per-direction message typing (capture gap, `network.js:133`). |
| **CycloneDX 1.7** (`bom.cdx.json`) SBOM + SaaSBOM | libraries (retire/static), Services/Vendors | `components[].evidence.identity[].methods[{technique, confidence}]` maps our signals (`hash-comparison`, `source-code-analysis`, `filename`, `dynamic-analysis`) and calibrated P; `services[]` with `endpoints`, `authenticated` (only if CONFIRMED), `x-trust-boundary`, `data[].flow`. 1.7 adds top-level `citations` (JSON-pointer attribution) for E-refs. Validated against bom-1.7 schema. |
| GraphQL SDL (partial) | GraphQL ops by `operationName`, root fields, variable keys | `type Query { me: Unknown # observed op GetMe [E3] }`; no introspection ever sent. |
| Mermaid `erDiagram` + DBML | Entity/REFERENCES | plain text; no Mermaid runtime. |
| Structurizr DSL (C4) + Mermaid flowchart | Services/Hosts/Vendors | container view per first-party service. |
| TypeScript types | Schemas | `fieldName?: unknown` until typed shapes exist. |
| Postman / Bruno / Insomnia | via OpenAPI import | Bruno documents an OpenAPI converter and OpenCollection YAML (default since 3.1) - no native exporters needed at first (Postman/Insomnia 3.1 import unverified). |
| SARIF (exists) | findings | fix `informationUri` placeholder (`formats.js:68`). |

Example-value policy (applies to every export): never `example(s)`, `default`,
`const` or `enum` from observed data; formats (`uuid`, `date-time`, `email`) and
types only; enums only for keys on a *safe-enum* allowlist (e.g. `status`,
`currency`, `type`, `role`, `plan` values seen >= 2 times, length <= 24, no digits
run >= 4, not matching `looksSensitiveValue` - USER DECISION); ids as `{id}` only.
Every export passes the leak guard; a golden test asserts no request value from the
fixture appears in any export.

### 3.6 Change radar (effort M, ~350 lines)

BKG diff across the history store (`src/store/history.js`) -> "what shipped":
new/removed services, endpoints, fields, auth changes (e.g. an operation that was
401 for guests is now 200: HIGH-salience change), vendor added, tech version bump
(retire), CSP/script changes (reuse `pci1161`). Temporal decay: evidence older than
a half-life (default 30 days) is down-weighted `w * 2^(-age/30d)`, so a stale
CONFIRMED claim not re-observed drifts to INFERRED instead of living forever.
Output: `changes.json`, Part 0 "Changed" line, Atlas timeline, optional SARIF for
CI. Salience = type weight x status (CONFIRMED > INFERRED) x first-party.

### 3.7 Ask the backend - deterministic first (effort M; LLM add-on M)

**Engine**: a tiny query algebra over the BKG: `select(type, where)`,
`neighbors(id, edgeType, dir)`, `path(a, b)`, `diff(scanA, scanB)`,
`group/count`. **NL front**: ~25 intent templates (regex + synonyms): "which
endpoints need login", "what third parties receive data", "what changed since
<date>", "how does checkout work", "where do plans come from", "which ids look
like MongoDB ObjectIds". Answers = rendered rows + footnotes; unmatched questions
-> list of supported intents; unanswerable -> "NOT DETERMINED (reason) - to observe
it: <planner suggestion>". Runs in the Atlas (no network) and in the app.

**Optional LLM (USER DECISION, off by default).** Local: Ollama requires macOS 14
Sonoma (official docs) -> not available on the Monterey target; llama.cpp CPU
builds with 1-3B Q4 models fit RAM but are slow and weak at faithful QA
(unverified). Remote: Claude API, default model `claude-opus-5-5` ($4 in / $20 out
per MTok, cache reads $0.20/MTok; table cached 2026-11-03 in the claude-api skill);
cheaper `claude-sonnet-5-5` ($2/$10) or `claude-haiku-5-5` ($0.10/$0.50 up to 100K
prompt) only if the user picks them. A 20K-token subgraph question costs about
$0.08 in + ~$0.02 out on Opus 5.5 (cache hit on the subgraph: ~$0.004) - my
arithmetic from that table. **Redaction boundary**: a whitelist serializer
(types, templated paths, key names, statuses, vendor names, opinions, node ids)
-> optional host pseudonymization (`api.acme.test` -> `h1.example`) -> leak guard ->
**preview of the exact payload + token/cost estimate** -> user approves each send.
Never journal, bodies, headers, cookie values, E-descriptions with URLs.
**Citation verifier**: the model must answer as JSON `{sentences:[{text,
ids:[...]}]}`; each id must exist and the sentence's certainty word must not exceed
the weakest cited status; uncited sentences are shown as "model commentary - not
evidence" or dropped. New outbound host `api.anthropic.com` is listed in the
report like the other opt-ins. Precedent for the boundary: Chrome DevTools AI
assistance withholds cookies, authorization and custom headers.

### 3.8 Confidence calibration loop (effort M, ~400 lines + corpus)

Use the benchmark corpus (fixture sites in `test/fixtures/sites/*` with known
ground truth, plus the eval agent's corpus) to fit signal weights: for each claim
type, logistic regression `logit P(true) = b0 + sum_k beta_k * g(n_k)` with
`g(n) = 1 + log2 n`; set `w_k = beta_k` (evidence units) and `a = sigmoid(b0)`.
Report per claim type: reliability diagram, ECE (10 bins), Brier; gates: CONFIRMED
precision >= 0.99, ECE <= 0.05. The report footer prints the empirical precision of
each label ("INFERRED claims were correct 84% of the time on corpus v3, n=412") -
a level of honesty no tool in section 5 offers. Weights ship as a versioned,
checksummed data file (`vendor/calibration/signals.json`).

### 3.9 Smaller items (S each)
- Endpoint map over **all passes** with per-role attribution (fixes `evidence.js:172` scope gap).
- Section 7 uses `derive.apiEndpoints` (removes duplicate, restores the `backstopOnly` note, `txt.js:396-417`).
- Coverage-checked "none" lines (`txt.js:441`, `txt.js:507`).
- `diffLines` prints totals and "+N more" (`diff.js:54,85`); add channels to `diff.js:27`.
- `listHistory` reads `bkgSummary`/a small `summary.json` (`ipc.js:45`).

## 4. Moonshots

### 4.1 Backend digital twin - verdict: FEASIBLE (stateless M) / RESEARCH (stateful L)
Generate `twin/` = `openapi.json` + a zero-dependency `server.js` (Node `http`,
binds 127.0.0.1, random port) that answers every observed operation with
**synthesized** values from Schema nodes: seeded PRNG per (operation, field) so
answers are stable; generators by inferred type/format (uuid v4, ISO date, small
ints, words from a fixed lorem list); never a captured value, never a replayed
body (unlike WireMock record/playback or MockServer HAR import, which replay real
responses). Role simulation: a header `x-rs-twin-role: guest` returns 401 where
"requires auth" is CONFIRMED. Every response carries `x-rs-twin: synthesized` and
`x-rs-status`. Stateful v2: infer CRUD semantics (POST collection creates, GET
`{id}` reads, entity REFERENCES keep ids consistent across endpoints) - research
grade, mark INFERRED. Atlas "Try it" buttons call the twin (needs `connect-src
http://127.0.0.1:<port>` only on that page variant - USER DECISION). MVP (~350
lines): stateless twin for first-party REST ops + WS echo of message shapes.
Why magic: the user can click through "their" decoded backend offline, build a UI
against it, or diff the twin's OpenAPI between scans - without one extra request
to the real site.

### 4.2 Backend genome - verdict: FEASIBLE MVP (M), research-grade at scale
A ~200-dimension fingerprint per scan: edge/infra headers (`cf-ray`,
`x-amz-cf-id`, `x-vercel-id`, `fly-request-id`, `x-served-by`, `server`), cookie-name
families (`JSESSIONID`, `connect.sid`, `laravel_session`, `csrftoken`, `_rails`),
API style (REST/GraphQL/JSON:API/HAL/tRPC/gRPC-web), **id formats** (int, UUIDv4,
UUIDv7, ULID, snowflake, 24-hex ObjectId, cuid/nanoid), pagination (cursor/offset/
page), error envelopes (RFC 9457 problem+json, GraphQL `errors`), key casing,
timestamp formats, auth token shape (JWT alg/claim names, opaque), vendor set.
Reference **archetypes** as a vendored data file (~40: Next.js+Vercel+Supabase,
Rails+Heroku, Django REST+Postgres, Spring Boot behind ALB, Laravel, Firebase,
Hasura, AppSync, Shopify storefront, WordPress+WooCommerce, Strapi, Directus,
PocketBase...). Similarity = IDF-weighted Jaccard over binary traits + exact match
on categorical ones; output top-3 with *shared* and *conflicting* traits; always
INFERRED. Derived claims: "24-hex ObjectId ids in 9 schemas -> MongoDB-family
datastore (INFERRED, P=..)". MVP: rules + 40 archetypes (~400 lines + data).
Novelty: turns dozens of weak fingerprints into an architecture hypothesis with
explicit counter-evidence; calibrate on the corpus like 3.8.

### 4.3 Observation planner (value of information) - verdict: FEASIBLE MVP (M), novel
Observe-only tools cannot probe, but the *human* can. For every UNKNOWN/INFERRED
claim, enumerate candidate human actions that would produce direct evidence:
visit a client route found in JS but never loaded (`static.routes`), open a page
whose bundle references unobserved endpoints, log in as another role, trigger a
realtime feature, repeat a load (meter). Expected gain per action
`VOI(a) = sum_claims importance(c) * (u_before(c) - E[u_after(c) | a])`, where
`E[u_after]` assumes the action yields that claim's typical direct signal weight
(`u_after = W/(r+s+W+w_direct)`). Present the top 5 as a **Record Flow checklist**
("Open Settings > Billing - expected 3 endpoints referenced in chunk 12; would
confirm 2 entitlement claims"), and tick items off live as the Record Flow
observes them. Zero tool-sent requests; it makes the human the active-learning
oracle. MVP: JS-referenced-but-unobserved endpoints/routes + "load again for
CONFIRMED" + "add a guest/second-role state" (~300 lines).

### 4.4 Proof-carrying narrative + auto C4 - verdict: FEASIBLE (M)
Part 0 (3.3) extended into a full "How this backend works" document: sections
Architecture, Edge, API style, Auth & roles, Data model, Realtime, Third parties,
Plans & entitlements, Flows, Change history, Unknowns. Every sentence is the
rendering of a BKG query with footnotes; an optional LLM may only *rephrase*
already-verified sentences behind the 3.7 verifier. C4 container diagram from the
same queries (Structurizr DSL + embedded SVG in the Atlas). Research angle: measure
"claim fidelity" = share of sentences whose cited evidence actually supports them
(human-rated on the corpus) - target 100% for deterministic mode.

### 4.5 Evidence-carrying backend history ("backend version control") - verdict: FEASIBLE (M)
Treat the BKG as a versioned artifact: every scan is a commit, diffs are
semantic (3.6), claims age (half-life), and a **Release** node is inferred when
many changes co-occur with a new script hash set / build manifest (`static.manifests`).
Output: "Release 2026-11-27 (INFERRED from 14 new chunk hashes): +audit-log
endpoint, +`mfaEnabled` field on User, guest access removed from /v2/plans".
MVP = 3.6 + release clustering by scan.

## 5. Prior art

The gap: tools either (a) need server-side traffic (eBPF/gateway: Akita/Postman
Insights, Levo, Akto, APIClarity, Cloudflare), (b) use cloud LLMs on raw captures
and generate code to *replay* requests (Integuru, Unbrowse, Burp AI, Caido), or
(c) turn a HAR into a spec with no confidence model and with real values as
examples (mitmproxy2swagger, Optic). None is honest (calibrated per-claim
confidence, CONTRADICTED, NOT DETERMINED), evidence-cited, observe-only, offline
and whole-backend (API + auth model + data model + vendors + flows + change).

| Tool / paper | License | Borrow / how ours is better | URL |
|---|---|---|---|
| Integuru (YC W24) | AGPL-3.0 (search result; no code reuse) | Request *dependency graph* (which response value feeds which request). We do it without an LLM via keyed-HMAC value matching -> `FLOWS_INTO` edges; no replay code generation. | https://github.com/Integuru-AI/Integuru |
| Unbrowse | Apache-2.0 (npm 13.1.0, 2026-11-23) | Passive "route graph" from browsing traffic for agents; shares learned routes in a marketplace and reads browser cookie DBs. Ours: local only, no cookie reuse, no calling routes. Paper arXiv 2604.00694 not readable here (unverified details). | https://www.npmjs.com/package/unbrowse |
| mitmproxy2swagger | MIT (PyPI 0.15.0) | HAR -> OpenAPI 3.0, two-pass curate step; `--examples` leaks data. Ours: 3.1/3.2, values-free, per-op confidence + evidence. | https://github.com/alufers/mitmproxy2swagger |
| Optic | MIT (npm 1.0.9); repo archived 2026-01 (search result) | Capture -> OpenAPI + spec diff workflow. Borrow the "diff as product" UX. | https://github.com/opticdev/optic |
| Akita -> Postman Insights | proprietary service (agent open source, license unverified) | Passive endpoint discovery, breaking-change detection across deploys. Ours is client-side and needs no server access. | https://learning.postman.com/docs/insights/overview |
| APIClarity (Cisco/OpenClarity) | Apache-2.0 (unverified) | Reconstructed spec, spec diff, shadow/zombie API labels -> our change radar labels. | https://github.com/openclarity/apiclarity |
| Akto / Levo.ai | MIT core / proprietary | Traffic-fed API inventory (eBPF, gateways). Not usable from a browser. | https://github.com/akto-api-security/akto |
| Escape.tech | proprietary | JS-AST + LLM schema reconstruction from the frontend; "sourcing/typing inference". Ours keeps JS literals as *indirect* signals, never CONFIRMED. | https://docs.escape.tech/documentation/validate/js-analysis-agent/ |
| Cloudflare API Shield | proprietary | Path normalization + ML discovery + schema learning -> our schema-gated templating (3.2). | https://blog.cloudflare.com/ml-api-discovery-and-schema-learning/ |
| Burp Suite AI (2025.2+) / Caido Assistant & Shift | proprietary | AI explain/assist; cloud only (Burp: credits, no offline; Caido: data to third-party LLM, up to 30 days). Borrow: AI off by default, explicit toggle. | https://portswigger.net/burp/documentation/desktop/burp-ai ; https://docs.caido.io/guides/assistant |
| Chrome DevTools AI assistance | proprietary | Redaction-boundary precedent: withholds cookies, authorization, custom headers. | https://developer.chrome.com/docs/devtools/ai-assistance/data-usage-and-enterprise-controls |
| HTTP Toolkit | AGPL-3.0 (httptoolkit-server on npm) | Excellent interception UX; do not reuse code. | https://github.com/httptoolkit |
| Microcks / MockServer / WireMock / Prism | Apache-2.0 (Prism npm 5.16.0, MockServer npm 9.4.0; others unverified) | Mocks from OpenAPI/AsyncAPI/HAR; Prism "dynamic" faker. WireMock/MockServer *replay recorded values* - our twin synthesizes only. | https://microcks.github.io/documentation/using/har/ ; https://github.com/stoplightio/prism |
| ApiCarv (ICSE 2023, arXiv 2305.14692) | paper | Spec inference from UI-driven browser traffic: 98% precision / 56% recall on endpoints - the realistic recall ceiling of observation; motivates the observation planner. | https://arxiv.org/abs/2305.14692 |
| OOPS "OpenAI for OpenAPI" (arXiv 2601.12735), Respector, REST-SpecIT | papers | LLM/static spec inference; evaluation protocol (path/operation TP definitions) to reuse in 7. | https://arxiv.org/html/2601.12735 |
| Automata learning vs process mining for user journeys (arXiv 2604.03686) | paper | Over- vs under-approximation trade-off for flow/state-machine decoders. | https://arxiv.org/html/2604.03686 |
| Josang, Subjective Logic | book/papers | Beta-evidence opinions, cumulative fusion, uncertainty mass = UNKNOWN. | https://www.mn.uio.no/ifi/english/people/aca/josang/publications/ |
| CycloneDX 1.7 / OpenAPI 3.2.0 / AsyncAPI 3.0-3.1 / Bruno OpenCollection | Apache-2.0 specs | Export targets (section 3.5). | https://github.com/CycloneDX/specification ; https://github.com/OAI/OpenAPI-Specification ; https://www.asyncapi.com/docs/reference/specification/v3.0.0 ; https://docs.usebruno.com/opencollection-yaml/overview |
| dagre / d3-force / cytoscape / elkjs / mermaid | MIT / ISC / MIT / EPL-2.0 OR GPL-3.0 / MIT | Layout options; we need none (3.4). | npmjs.com |

## 6. Must NOT do

- No "Try it" against the **real** target, no generated replay scripts/collections that embed auth, no Integuru-style "call this internal API" code. Exports describe; they do not act.
- No GraphQL introspection, OpenAPI/`/swagger.json` probing, or "fill the gaps" endpoint guessing to complete a spec; unobserved = NOT OBSERVED. JS-only endpoints stay INFERRED and labelled.
- No real values in any export, twin, Atlas or LLM payload: no `example`/`default`/`enum` from captures (except the opt-in safe-enum allowlist), no captured bodies replayed by the twin, no query values even when `redactUrl` kept them (`mask.js:49-56`).
- No LLM call by default; never send journal, bodies, headers, cookie names/values, raw URLs or E-descriptions; never let model text become a CONFIRMED claim; never auto-retry with a bigger payload.
- No CDN/remote assets or fonts in the Atlas; no `unsafe-inline`/`unsafe-eval`; no `innerHTML` with data; no `connect-src` except the explicit twin variant.
- Never print a status the fusion did not compute; never collapse CONTRADICTED into INFERRED for a cleaner story; never hide caps.
- No vendored GPL/AGPL code (elkjs is EPL-2.0 OR GPL-3.0: avoid; HTTP Toolkit/Integuru: ideas only).
- No sharing BKGs or "genome" fingerprints to any service (Unbrowse-style marketplaces are out).

## 7. Tests & fixtures

- **BKG contract (unit)**: build from bundles made with the real pipeline (pattern of `test/unit/m2-model-contract.test.js`: `reduceEvents -> passEvidence -> finishBundle`). Assert: closed enums; every non-UNKNOWN element has >= 1 evidence ref; ids stable across two builds and across replay (`tools/replay.js`); status never set by decoders (lint: grep for `.s =` outside `bkg/fuse.js`); purity (no fs/net requires, like the existing architectural test).
- **Fusion truth table**: (r,s,direct) -> status for the edge cases: (0,0)=UNKNOWN, (6,0,direct)=INFERRED, (12,0,direct)=CONFIRMED, (6,6)=CONTRADICTED, (1.5,0,indirect)=UNKNOWN, (0,6)=negated claim; dependency-group damping (same request in 5 loads != 5x weight).
- **Templating** (from the prototype cases): products {shoes,hats,socks,bags} collapse, `new` stays; `{users,orders,plans,teams}/me` stay; `INV-100xx` collapse; 300 heterogeneous resources stay distinct; duplicate `{id}` renamed `{orgId}/{userId}`.
- **Fixture site** `test/fixtures/sites/saas.js` (new): REST `/v2/me` (401 guest/200 session), `/v2/orgs/:org/users/:id` (6 ids), `/v2/plans` (public), POST search, GraphQL with operationName, a WebSocket with typed messages, SSE stream, a JS bundle referencing 3 unvisited billing endpoints and routes, vendor hosts mocked via `extraHosts`/hosts mapping. Ships a **ground-truth BKG** (`saas.truth.json`).
- **Metrics vs ground truth** (ApiCarv-style): endpoint/operation precision & recall, template accuracy (exact match), access-matrix accuracy, schema key recall, vendor precision; status calibration: CONFIRMED precision >= 0.99, ECE <= 0.05 per claim type on the corpus; regressions fail CI.
- **Diff**: scan the fixture twice with a toggled feature flag (adds `/audit-log`, adds a field, makes `/plans` auth-only) -> exact expected added/changed set; caps report `{total, more}`.
- **Exports**: validate in CI with *checked-in* official schemas (OpenAPI 3.1 meta-schema, AsyncAPI 3.0.0, CycloneDX 1.7 + spdx/jsf/cryptography refs) via a ~150-line zero-dep JSON-Schema subset validator, or keep the Python validators as an optional dev check (prototype: all three VALID; injected errors were rejected, so the validators were live). Golden test: no fixture value string appears in any export (canary values like `zz-canary-91` in bodies/query).
- **Atlas**: headless run (Electron in e2e, or Chrome `--headless --dump-dom`): page renders N nodes, zero CSP violations except an intentional probe, hostile labels stay text, data-block escaping, size cap message, deterministic layout (same coordinates for same seed) and a screenshot golden at 1280x760.
- **Narrative**: every Part 0 sentence has >= 1 footnote that resolves; sentence status word == weakest cited status; UNKNOWN lines carry a coverage reason (failure-injection test like the existing "NOT DETERMINED, never absence" test).
- **Ask the backend**: 25 intents x fixture -> expected rows; unknown question -> intent list; LLM path tested with a stub server only (no network in CI); verifier rejects invented ids and over-confident wording.
- **Performance**: 10k-request synthetic bundle builds BKG in < 2 s and Atlas data < 5 MB on the CI box (prototype: 0.3 s, 788 KB); record numbers in the report footer.

## 8. User decisions

1. **Adopt `rs.bkg/1` as the single model and migrate analyzers to claims?** Recommend YES, incrementally: BKG builder first reads existing facts/bundle (as in the prototype); new v3 decoders write claims natively; legacy sections later read from the BKG.
2. **Confidence vocabulary**: add `contradicted` to `CONFIDENCES` and retire `unverified` (map to INFERRED). Recommend YES (brief requires CONTRADICTED).
3. **Graph layout code**: recommend **no vendoring** (hand-written ~4 KB force + layered, precomputed in a worker). If you prefer a library: `@dagrejs/dagre` 1.1.4 (MIT, 96 KB min) for layered views only.
4. **LLM for "Ask the backend" / narrative polish**: recommend **off by default; deterministic engine only in v3.0**. If enabled: Claude API `claude-opus-5-5` (default; $4/$20 per MTok) with payload preview + approval per send and host pseudonymization; cheaper Sonnet 5.5 / Haiku 5.5 only by your choice. Local models are not viable on the Monterey target via Ollama (needs macOS 14). Check your org's data-retention / ZDR terms before enabling (unverified for this model).
5. **Safe-enum policy** for exports (status/currency/role/plan values seen >= 2x, short, non-numeric): recommend YES but opt-in; default exports carry no enum values at all.
6. **Digital twin + Atlas "Try it" against the twin** (adds `connect-src http://127.0.0.1:<port>` on a separate Atlas variant): recommend YES as an opt-in after the stateless twin lands.
7. **Default export set** per scan: recommend `openapi.json`, `asyncapi.json` (if channels), `bom.cdx.json`, `atlas.html`, `bkg.json`; the rest (SDL, ERD, C4, TS) on demand from the UI.
8. **Naming/branding**: recommend product name **"Magic Backend Decoder"** with the honest tagline *"Decodes what your browser can see of a backend - every claim with evidence, every gap named."*; window title and report title "Decoded Backend - <host>"; keep "observe-only" and the authorization checkbox prominent. Avoid wording like "full backend", "source", "reverse engineered internals" in UI copy.
9. **Calibration corpus**: OK to treat `test/fixtures/sites/*` + the eval agent's corpus as ground truth and ship calibrated weights as a checksummed data file? Recommend YES.

## 9. Verification log

Verified (how):
- Repo facts (file:line) by reading the code in this branch: `src/model/*`, `src/report/*`, `src/analyzers/index.js`, `derive.js`, `static.js`, `src/collectors/network.js`, `src/redact/{ingest,mask,guard}.js`, `src/workers/tasks.js`, `src/engine/runner.js`, `src/app/ipc.js`, `renderer.js`, `index.html`, `preload.js`. Bugs in section 2 confirmed by reading (txt section 7 entry object lacks `backstopOnly`; `toLegacyData().network` = primary pass only; `diff.js:54` slice and `diffLines` lengths).
- BKG prototype, fusion thresholds, templating cases, diff, sizes and timings: run with node v22 in `scratchpad/moonshot-ux/proto/` (`synth.js`, `bkg.js`, `run1.js`, `run2.js`) on bundles built by the repo's own pipeline functions.
- Exports: OpenAPI 3.1.0 validated with openapi-spec-validator 0.9.0; AsyncAPI 3.0.0 and CycloneDX 1.7 validated with jsonschema 4.26.0 against official schemas fetched from raw.githubusercontent.com (asyncapi/spec-json-schemas, CycloneDX/specification); negative controls (bad response key, `action: publish`, technique `magic`) were rejected.
- OpenAPI 3.2.0 release date 2025-09-19, `itemSchema` / `text/event-stream` / `additionalOperations` / `querystring`: read in `versions/3.2.0.md` of OAI/OpenAPI-Specification. AsyncAPI 3.1.0 schema exists (fetched). CycloneDX 1.7 `citations`, identity-evidence `methods.technique` enum and `services` fields: read from bom-1.7.schema.json (`citations` absent in 1.6).
- Atlas: generated single-file HTML rendered in headless google-chrome under the strict hash CSP: script executed, 18 SVG nodes drawn, `setAttribute("style")` blocked (`style-src-attr`), CSSOM styling worked, the only CSP violation was the intentional probe, hostile `</script><img onerror>` labels remained text; screenshot taken.
- Layout timings and crossing reductions: node benchmark in scratch (`layout.js`).
- Library sizes/licenses: npm registry metadata + downloaded tarballs measured (dagre 1.1.4, d3-force 3.0.0 + deps, cytoscape 3.30.2, graphlib 2.2.4); licenses of elkjs, mermaid, Prism, Optic, httptoolkit-server, MockServer, Unbrowse from npm; mitmproxy2swagger from PyPI.
- Claude model IDs/prices: claude-api skill model table (cached 2026-11-03). Ollama macOS 14 requirement: official docs via web search summary.

Unverified / from search summaries only:
- Integuru license (AGPL-3.0), Akto MIT, APIClarity Apache-2.0, Optic archive date, Postman Insights agent license, Burp AI/Caido/Escape/Levo/Cloudflare feature descriptions (vendor docs via search summaries, not read in full).
- ApiCarv 98%/56% numbers and other papers (search summaries; arXiv was unreachable from this session).
- Unbrowse paper content (arxiv.org blocked); Bruno/Postman/Insomnia import of OpenAPI 3.1 specifically.
- 2015 MacBook Air performance (estimated 3-5x slower than this container); llama.cpp feasibility on Monterey; ZDR eligibility of `claude-opus-5-5`.
- Subjective-logic formulas are from memory of Josang's book (implemented and behaviour-checked, primary text not re-read here).
