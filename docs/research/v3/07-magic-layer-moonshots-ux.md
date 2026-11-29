# v3 research 07 - The magic layer: Backend Knowledge Graph, moonshots, Backend Atlas UX, exports

Status: DRAFT (being filled in).

## 1. TL;DR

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

## 4. Moonshots

## 5. Prior art

## 6. Must NOT do

## 7. Tests & fixtures

## 8. User decisions

## 9. Verification log
