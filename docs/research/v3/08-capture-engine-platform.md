# v3-08: Capture fidelity and platform (Electron upgrade, CDP, raw tier, completeness)

Scope: what the browser layer has to capture, and on which Electron, so the v3 decoders get
complete and faithful evidence. The v2 CDP inventory (docs/research/02-capture-engine.md) is
not repeated here. This report covers what changed after Chromium 120, what the current code
gets wrong, and how to prove completeness.

Sources and method (details in section 9):
- npm registry metadata: electron dist-tags, electron-to-chromium@1.5.495 version map.
- devtools-protocol JSON at three revisions, diffed with scripts in my scratch dir:
  0.0.1213968 (about M120), 0.0.1616338 (April 2026, before the M150 branch) and
  0.0.1756183 (Nov 2026).
- Chromium 150.0.7871.250 source: inspector_network_agent.cc and network_handler.cc.
- Electron docs/breaking-changes.md at v43.8.13 and v45.5.0, and electron.d.ts 28.3.3 vs 43.8.13.
- About 8 web searches.

electronjs.org and releases.electronjs.org were blocked in this session, so those pages were
read through search snippets and GitHub raw files.

## 1. TL;DR

1. **Platform (verified).** Electron 28.3.3 (Chromium 120) went EOL on 2024-06-11.
   - The newest Electron that runs on macOS 12 Monterey is the **43.x line** (43.8.13 today; Chromium 150.0.7871.250, Node 24, V8 15.0).
   - Electron 44+ requires macOS 13. Electron 38 dropped macOS 11.
   - 43.x gets security fixes only until **2027-01-05**. After that the 2015 Air runs an unpatched engine, unless the user moves to OCLP/Ventura+ or Linux (USER DECISION).
   - Migrate to 43 now. The risk is low to medium: 6 code touch points, listed in C1.
2. **Durable, right-sized bodies.**
   - `Network.enable{enableDurableMessages:true, maxTotalBufferSize}` (about Chromium 141+) keeps response bodies in the network service as raw bytes. They survive target teardown and cross-process navigations.
   - Buffers should be sized per profile. Today they are 24 MB total / 4 MB per resource, against a Chromium default of 200 / 20 MB.
   - Add binary MIME types (protobuf, grpc-web, msgpack, cbor). Today they are dropped as `skippedType`.
3. **Streams.** `Network.streamResourceContent` (Chromium ~122+, absent in 120) returns the bytes buffered so far, then base64 chunks in `dataReceived.data`. Called on `responseReceived` for SSE / RSC / NDJSON / grpc-web / LLM token streams, it captures the full chunk sequence and its timing, without interception.
4. **Ephemeral raw tier.** Raw bytes live only as per-pass `Uint8Array`s, are transferred (zero-copy) to a decoder worker, and are zero-filled at pass close. They are never journaled. The journal gets versioned `rs.shape` events, so replay stays deterministic with the raw bytes gone.
5. **Coverage ledger.** A multiset, time-windowed 3-way reconciliation of CDP × webRequest × netlog, with the fixture server's access log as ground truth in tests. It reports body capture rate per resource type with reason codes, and states every cap.
   - Bugs to fix alongside: the backstop matches by Set (hides repeated requests) and has a silent 5000-entry cap.
6. **Call-site provenance.**
   - Keep the top initiator frames (the collector keeps only one URL today).
   - Optional `Debugger.setAsyncCallStackDepth` in the deep profile.
   - Record literal offsets in the JS extractor.
   - Together these give endpoint → function/module → source-mapped file. Static and dynamic evidence agreeing makes a binding CONFIRMED.
7. **Ingest fidelity fixes.** Stop deleting `response.timing` and `serviceWorkerRouterInfo` (ingest.js:140). Timing carries the server think-time / cache-tier signal and has no privacy cost.
   - Also add Early Hints, compression-dictionary headers, DBSC session metadata, speculation rules (`Preload.ruleSetUpdated`) and WebMCP tool schemas.
8. **Coverage-guided Record Flow.** The tool shows the operator which known routes and endpoints are still unexercised; it never clicks. Synthetic hover, scroll, viewport, locale or visibility passes are opt-ins with stated side effects.

## 2. What exists today

**Capture pipeline.** pass.js:9-21 runs raw event → raw-value ingest → `redactCdpEvent` → journal → collectors.
- Children are auto-attached recursively (pass.js:324-329, 405-420) and paused children always resumed (pass.js:416).
- Popups are adopted with a cap of 3 (pass.js:48, 426-443).
- Bodies are fetched at `loadingFinished` (pass.js:378-380, 264-311), plus an end-of-step sweep for responses that never finished (pass.js:558-567).
- The webRequest backstop (backstop.js:16-30) and netlog summary (backstop.js:66-105) run per pass.
- Depth is good for a v2 engine: correct sid-keyed requests, ExtraInfo merge (network.js:194-223), Page.getResourceContent fallback (pass.js:281-284), and an unload hop for beacons (pass.js:835-842).

**Current limits (all disclosed in `scan.config`):**

| Limit | Value | Where |
|---|---|---|
| CDP buffers per target | total 24 MB / per resource 4 MB / post 64 KB | pass.js:317 |
| Debugger script cache | 16 MB | pass.js:320 |
| Body caps (default) | 3 MB per body, 40 MB per pass, 400 bodies | context.js:22-23 |
| Body caps (quick) | 1 MB / 15 MB / 200 | profiles.js:18 |
| Body caps (deep) | 80 MB / 800 | profiles.js:27 (CDP buffer not raised) |
| WebSocket frames scanned | 400 per socket | pass.js:50 |
| Console | 300 | pass.js:51 |
| Frame scans | 12 | pass.js:49 |
| Script sources | 200 / 20 MB | pass.js:770-772 |
| Storage read | 300 items × 4096 chars | pass.js:83 |
| webRequest tap | 5000 entries | backstop.js:107 |
| netlog | 15 MB | backstop.js:157 |
| Journal | 64 MB | context.js:27 |
| Worker pool | size 1, 30 s task timeout | context.js:47 |
| Offscreen frame rate | 30 fps | pass.js:258 |
| Viewport | 1280×900; deep 1280×2400 | pass.js:251, profiles.js:28 |

**Bugs and shallowness found (file:line):**
- **B1, dangling `else` (pass.js:351-352).** The `else if (params.request.hasPostData) fetchPostData(...)` binds to the `if` inside the header loop. So `Network.getRequestPostData` runs once per non-auth header: about 10-20 times per POST, giving duplicate `rs.postData` events and N× secret-scan pool tasks. It also runs when postData was already inline.
- **B2, backstop reconciliation is set-based (backstop.js:125-134).** Five fetches of one URL against one CDP record count as "seen". The 5000-entry tap cap (backstop.js:107) drops silently, so the report's "CDP saw X of Y" (txt.js:176) can overstate coverage. That breaks the rule against claiming a check that was not done. The reverse gap (CDP-only: memory cache, SW-served, data:) is never computed.
- **B3, ingest deletes `response.timing` and `serviceWorkerRouterInfo` (ingest.js:140).** These are numbers and enums with no privacy cost. Without them, server think time (`receiveHeadersStart - sendEnd`), connection setup, SW fetch phases and SW router rule matches cannot be analysed.
- **B4, hashes are not over wire bytes (pass.js:286-287, tasks.js:29-35).** Base64 bodies are decoded with `toString("utf-8")` and then re-encoded to hash. For non-UTF-8 charsets and binary bodies, sha256/SRI therefore do not match the wire bytes, although blobstore.js:5 claims "keyed by the sha256 of the RAW bytes".
- **B5, `TEXT_MIME` excludes binary bodies (pass.js:45).** `application/x-protobuf`, `application/grpc-web+proto`, `application/msgpack`, `application/cbor` and `octet-stream` are all marked `skippedType` (pass.js:270). The decoders get nothing for gRPC-web or protobuf APIs. v2's "keep binary bodies as base64 + sha" was never built.
- **B6, 4 MB per-resource CDP buffer (pass.js:317).** Chromium does not retain larger bodies, so `getResponseBody` fails for modern 5-10 MB bundles. Only the script/document fallback can save them. The deep profile raises body totals to 80 MB but keeps the 24 MB ring, so bursts evict bodies before they are read.
- **B7, initiator reduced to one URL (network.js:57).** The journal keeps up to 10 frames with function, line and column (ingest.js:95-102), but the collector keeps one URL. Analyzers cannot link code to endpoints.
- **B8, raw netlog at rest.**
  - The netlog with full URLs is written into the scan dir (pass.js:245) and deleted only in `stopNetLog` (backstop.js:191). A crash or kill leaves it at rest, and nothing sweeps stale `netlog.raw.json` files.
  - It is parsed with `readFileSync` + `JSON.parse` on the main thread (backstop.js:168-171).
- **B9, journal close and replay load whole files.**
  - `Journal.close()` gzips the whole file synchronously on the main thread (journal.js:113): up to 64 MB, which stalls the UI and CDP for seconds on the Air (unverified timing).
  - `readJournal` loads the whole file and all its parsed objects (journal.js:129-133), which is a replay memory risk.
- **B10, base64 POST data ignored (pass.js:396-401).** M150's `getRequestPostData` returns `base64Encoded`, which the code ignores, so binary POST lengths and keys are wrong.
- **B11, deprecated calls.** `Storage.getStorageKeyForFrame` (pass.js:461, 788) is deprecated; use `Storage.getStorageKey`. `Network.getAllCookies` (pass.js:806) is deprecated; `Storage.getCookies` is already the fallback. Both verified deprecated in the protocol at about M150 and in trunk.
- **B12, streaming responses.**
  - `Network.dataReceived` is journaled per chunk (pass.js:373), but the chunk data is never captured.
  - Streaming `fetch` responses keep settle "active" (network.js:226-236). If they never finish, the sweep calls `getResponseBody` on an unfinished resource, which yields no body (pass.js:565).
- **Workers.** `pool.run` structured-clones body strings into the worker (pool.js:58, a copy, not a transfer). There is one worker for all secret, static and content work.

## 3. Capabilities to add (ranked by leverage)

### C1. Platform upgrade 28.3.3 → Electron 43.x, with a CDP capability probe (prerequisite for C2, C3 and C7)

**What it decodes / why it matters:**
- Every CDP feature below that is newer than Chromium 120 needs it.
- Chromium 120 has been unpatched for 30 milestones.
- The upgrade also gives exact wire bytes (durable messages), which fixes B4 at the source.

**Facts (verified unless marked):**

| Electron | Chromium | Status / note |
|---|---|---|
| 28.3.3 | 120.0.6099.291 | EOL 2024-06-11 |
| 38.0 | 140 | dropped macOS 11 (breaking-changes 38.0) |
| 43.8.13 | 150.0.7871.250 | last line that runs on Monterey |
| 44.0 | 152 | "macOS 13 (Ventura) or later will be required to run Electron v44.0.0 and higher" |
| 45.5.0 | 156.0.8078.109 | npm `latest` today |

- Electron 43.0.0 shipped Chromium 150.0.7871.46, Node 24.17 and V8 15.0 (Electron 43 blog, via search snippet).
- Chrome 150 is the last Chrome release for Monterey; Chrome 151 needs macOS 13 (MacRumors 2026-01-12).
- Support policy is the latest 3 majors, so 43 reaches EOL on **2027-01-05** (search snippets of the Electron 44 blog and eosl.date).
- Electron PR #49697 "restore macos 12 support in Node 24" exists, which shows Electron patches Node to keep 12 working (title only, unverified content).
- **Recommendation:** pin `"electron": "43.8.13"`, exact and with checksums (the package ships `checksums.json`).

**Migration touch points (28 → 43), from breaking-changes.md v43.8.13 and electron.d.ts 43.8.13:**

| Change (version) | Repo site | Impact | Fix |
|---|---|---|---|
| `console-message` positional args deprecated, `level` now a string (35) | pass.js:446, extras.js:90 | still works (deprecated) | use `({level,message,lineNumber,sourceId})`; map strings |
| Cookie `changed` causes renamed: `inserted`, `inserted-no-change-overwrite`, ... (41) | pass.js:246, extras.js:120 | set/removed counts and diffs shift | normalize causes; rebaseline goldens |
| OSR default device scale factor 1.0 (42) | pass.js:255 | page DPR and screenshot size | set `offscreen:{deviceScaleFactor:1}` explicitly |
| `electron` no longer downloads on postinstall (42) | test/e2e/harness.js:17-19 (`require("electron")` now downloads lazily); package `engines.node >= 22.12` | CI/dev setup | `npx install-electron --no`; dev Node ≥ 22.12 |
| PDFs become OOPIFs, not guest WebContents (41) | pass.js:405-420 | extra `chrome-extension://` iframe targets | skip domain enable for non-http(s) targets |
| `WebRequestFilter` empty `urls` no longer means all URLs (35) | backstop.js:109 (no filter), chargeguard.js:173 (explicit) | none | — |
| `--host-rules` deprecated (39) | lifecycle.js:33 already uses `host-resolver-rules` | none | — |
| `clearStorageData` quotas removed (42) | pass.js:229, ipc.js:84 (no options) | none | — |
| Detached WebFrameMain (33) | security.js:124 reads `senderFrame` synchronously | none | — |
| `File.path` removed (32); `protocol.register*` (25); `crashed` events (29) | not used (grep) | none | — |
| CDP deprecations | pass.js:461, 788, 806 | still work | B11 fixes |
| Electron 45 only: `safeStorage` sync API deprecated | secretbox.js:26-36 | n/a on Monterey | revisit at 45+ |

- `webContents.debugger`, `executeJavaScriptInIsolatedWorld`, `capturePage(rect, {stayHidden})`, `netLog`, `setWindowOpenHandler` and `app.getAppMetrics` keep the same signatures (d.ts diff).
- `contextIsolation` and `sandbox` defaults are unchanged since 12 and 20, and the repo sets both explicitly.
- Re-test the screenshot workaround comment at pass.js:536-538 (an Electron 28 SIGTRAP in `Page.captureScreenshot`).

**Capability probe.**
- At pass start, send every optional command with harmless params:
  - `Network.streamResourceContent{requestId:"0"}`: "does not exist" means supported, "'...' wasn't found" means unsupported.
  - `Network.enable{enableDurableMessages:true, maxTotalBufferSize}`
  - `Network.enableDeviceBoundSessions`
  - `Preload.enable`
  - `WebMCP.enable`
- Journal `rs.capabilities {chromium, electron, features:{name: ok|unsupported|error}}`. The report prints the matrix, so absent features read NOT DETERMINED, never "none".

**Rest of the card:**
- Confidence: the platform facts are CONFIRMED from primary docs and the npm map; feature availability is CONFIRMED per scan by the probe.
- Effort: M, about 150 lines plus a full e2e rerun and golden rebaseline.
- Risks:
  - Chromium behaviour changes alter baselines (diff noise for the first scan after the upgrade). Add a `tool.chromium` major-change note to diff.js.
  - Post-EOL unpatched engine (USER DECISION U1).
- Observe-only and privacy: unchanged.

### C2. Durable, exact, right-sized body capture (including binary)

**What it decodes:**
- Raw JSON, protobuf, grpc-web, msgpack, RSC and HTML bytes for every API response, as wire bytes.
- Exact hashes for cross-scan identity.
- Bodies of requests whose target died or navigated away (OOPIF checkout frames, unload beacons, SPA hard navigations).

**Mechanism (verified in Chromium 150 source):**
- With `enableDurableMessages`, `NetworkHandler::GetResponseBody` asks the network service's `DurableMessageCollector` first. It returns UTF-8 bytes as-is, or base64 for non-UTF-8 (network_handler.cc:4112-4150).
- The renderer agent then stops buffering (`!is_durable_messages_enabled_` guards in inspector_network_agent.cc:1732, 1789).
- Only `maxTotalBufferSize` reaches the collector (`http_storage_max_size`, nh:4912-4915). The per-resource size and the eviction policy were not checked (GitHub rate limit): unverified.
- The renderer-side defaults in M150 are 200 MB / 20 MB (ina:130-134), not v2's 100 / 10.

**Algorithm:**
1. Probe (C1). If durable is supported, `Network.enable{maxTotalBufferSize: P.durable, maxResourceBufferSize: P.res, enableDurableMessages:true}` on the root session. Otherwise use renderer buffers at P.res / P.total.
2. Keep reading at `loadingFinished` (unchanged); durable only adds survivability.
3. Work with bytes: `Buffer.from(body, base64 ? "base64" : "utf8")`, then hash over those bytes (fixes B4).
4. Add a `BINARY_API_MIME` set: `/(protobuf|grpc|msgpack|cbor|octet-stream|x-thrift|avro|flatbuffers)/`. Admit it only for xhr/fetch/other with size ≤ P.binMax. Store bytes in the raw tier (C4) only, never in the blobstore.
5. Use per-type reason codes (`rs.body.outcome`): `captured`, `truncated`, `evicted` (error text "No data found" / "No resource"), `targetGone`, `timeout`, `skippedType`, `skippedCap`, `noBody`, `streamPartial`.
6. Per-profile sizes:

| Profile | durable total | per resource |
|---|---|---|
| quick | 32 MB | 4 MB |
| standard | 64 MB | 8 MB |
| deep | 128 MB | 16 MB |

**Rest of the card:**
- Consumes: Network events. New capture: durable mode and binary MIME types.
- Output: `rs.body` with `bytes`, `sha256` over wire bytes, `encoding: utf8|base64`, `reason`.
- Confidence: a body hash is CONFIRMED identical to the wire only when it comes from the durable path, or from a non-base64 UTF-8 body. Otherwise mark `hash:"decoded-text"` (INFERRED identity).
- Effort: S-M, about 120 lines.
- Risks:
  - The collector may store images and media too and evict JSON (unverified); the e2e "bigbody" fixture decides whether durable is on by default (U8).
  - Network-service memory grows by up to `maxTotalBufferSize`.
- Observe-only and privacy: no requests are added. Binary bodies stay in memory only (C4). The blobstore policy is unchanged (code bodies only, blobstore.js:16).

### C3. Stream capture and stream framing (SSE, RSC Flight, NDJSON, multipart/mixed, grpc-web, LLM token streams)

**What it decodes:**
- The complete message sequence of streaming APIs, which is today invisible until `loadingFinished` (often never).
- Framing protocol: `data:`/`event:` SSE; RSC `id:Tag payload` lines; GraphQL `@defer` multipart; grpc-web 5-byte frame headers (flag + length) with trailers.
- Per-stream cadence: time to first chunk, inter-chunk Δt, bytes per chunk.
- This makes server-side generation, push and long-poll architectures directly visible.

**Mechanism (verified in source, ina:1697-1717, 1784-1804):**
- `streamResourceContent` errors if the resource already has content ("already finished loading").
- Otherwise it returns `bufferedData` and adds the requestId to `streaming_request_ids_`. Every later `DidReceiveData` then carries `data` (base64) in `dataReceived`.
- It is added in protocol rev 0.0.1234845 (2023-12-08), so about M122 / Electron 29 (milestone mapping approximate). It is absent in M120.

**Algorithm:**
- On `Network.responseReceived` in session s, start streaming if mime matches `STREAM_MIME = /(event-stream|x-component|ndjson|jsonl|json-seq|multipart\/mixed|grpc-web|x-ndjson)/` or `transfer-encoding: chunked` + `fetch`. Also require `s.streams < P.maxStreams`.
- Send `mux.send("Network.streamResourceContent",{requestId},{sessionId:route.cdpSid})`. On "finished" fall back to C2.
- In `handleEvent`, before pass.js:373 drops the data: if the request is streaming, append `Uint8Array.fromBase64(data)` (fallback `Buffer.from`) to its RawTier ring (cap P.streamBytes, then count overflow).
- Record `{t, n}` cadence tuples. Keep the first 512 exactly; after that, histogram buckets with log2 Δt.
- Framing detectors run in the worker over the byte ring: an SSE line parser; RSC Flight row regex `^[0-9a-f]+:[A-Z]?` (unverified exact grammar: test against Next.js fixtures); NDJSON per line; grpc-web header `[flags u8][len u32be]`.
- Output: `rs.stream {key, framing, messages, bytes, overflow, ttfbMs, gapP50/P95, shapes:[rs.shape refs]}`.

**Rest of the card:**
- Confidence: framing is CONFIRMED when at least 3 consecutive frames parse with no residue; otherwise INFERRED. A cadence claim needs at least 20 chunks.
- Effort: M, about 250 lines (capture 80, framers 170).
- Risks:
  - CPU: base64 plus IPC per chunk; caps bound it.
  - There is no "stop streaming" command, so data keeps flowing to the main process after the cap (counted).
  - Streams that started before attach are partially covered via `bufferedData`.
- Observe-only and privacy: read-only. Nothing is modified or paused, and the page sees identical timing, unlike Fetch interception (section 6). Payloads live in the raw tier only.
- Refs: CDP Network domain (https://chromedevtools.github.io/devtools-protocol/tot/Network/), ina150.cc.

### C4. Ephemeral raw tier: per-pass, memory-only raw evidence for the decoders

**Design:**
- `class RawTier { put(key, u8, meta); take(key); close(); stats() }`, one per `runPass`.
- Contents are **`Uint8Array`s only**: never JS strings. Strings cannot be zeroized, but bytes can.

**Lifetime:**
- Created after `hardenPartition` (pass.js:219).
- `close()` runs in a `finally` around the whole pass, after the drain (pass.js:834-845) and before `journal.close()`. It does `u8.fill(0)` on every held buffer, clears the map and journals `rs.rawTier {peakBytes, held, dropped:{cap, memoryGuard, type}, handedOff}`.
- Shapes needed across the loads of one pass are derived per step; raw bytes never cross a pass boundary.
- Values needed for cross-response joins (an `id` in one response matching an `ownerId` in another) are turned into keyed HMACs in the worker. The per-pass key is memory-only, like `ctx.contentKey` (context.js:53).

**Not persistable by construction:**
- `toJSON()` throws.
- `Journal.append` and `guardValue` reject any `ArrayBuffer`/`Uint8Array` value (assert plus a counter).
- Crash reporting stays off (it is not started today); minidumps could hold heap pages.
- macOS swap is encrypted by default (unverified for Monterey specifics).

**Worker hand-off:**
- `pool.run(task, [u8.buffer])` with a transfer list. Gotcha: a `Buffer` from `Buffer.from(string)` can be a slice of Node's shared 8 KB pool, and transferring it detaches the pool. Transfer only if `byteOffset===0 && byteLength===buffer.byteLength`, otherwise copy into `new Uint8Array(len)`.
- The worker decodes with `TextDecoder` (fatal:false), runs the shape builder, fills the buffer with zeros, and returns only the shape.
- The main process keeps no copy once handed off (`take()` removes the entry).

**Streaming shape builder (worker, zero-dep, about 250 lines):**
- An incremental JSON tokenizer emits `(path, kind, lexeme-class)` tuples. It does not build the object graph: `JSON.parse` of a 4 MB body costs roughly 10-20× in transient objects (estimate).
- It keeps raw number lexemes, so integers above 2^53 are flagged as precision-unsafe IDs.
- Truncated input yields a partial shape marked `truncated:true`.
- Per path it keeps: type set, count, nullability, string-format class (uuid, iso-date, url, enum-candidate by cardinality ≤ 12 and length ≤ 32), and array length stats.

**Replay determinism:**
- Event: `rs.shape {v: decoderVersion, key, inputSha256, inputBytes, truncated, parser, schema, stats, hmacClasses}`.
- tools/replay.js:194-210 already replays collectors over journals. Shapes are journal facts, so replay is bit-exact.
- A newer decoder cannot re-derive from vanished raw bytes. Replay prints "shapes from decoder vN (raw not retained)", and re-deriving requires a rescan.

**Caps (8 GB Air):**

| Profile | raw tier total | per body |
|---|---|---|
| quick | 16 MB | 2 MB |
| standard | 48 MB | 4 MB |
| deep | 96 MB | 8 MB |

- Priority when full: xhr/fetch JSON and binary > stream frames > documents. Scripts keep the existing path.
- A memory guard (C9) can stop intake.

**Rest of the card:**
- Confidence: a shape from a complete body is CONFIRMED for that sample; across samples it is INFERRED with n stated.
- Effort: M-L, about 400 lines (tier 80, transfer 40, tokenizer and shape builder 250, journal guard 30).
- Risks: transient raw JS strings remain in the main heap between `getResponseBody` and conversion (unavoidable with CDP; documented).
- Privacy: values never reach disk. The enum and example policy belongs to the decoder agents (shapes only).

### C5. Coverage ledger: proving what was and was not seen

**Join:**
- The key is `method + URL without fragment`, matched as a **multiset with time windows**.
- Per key, sort each source by start time, then greedily pair CDP.wallTime with webRequest `timestamp` within ±3 s, then pair netlog URL_REQUEST start times converted with `constants.timeTickOffset`.
- Classes: `all3`; `cdp+wr`; `cdp-only`; `wr-only`; `netlog-only`.

| Class | Usual explanation |
|---|---|
| cdp-only | memory cache, `fromServiceWorker`, data:/blob:, served from prefetch cache |
| wr-only | before attach, unattached target, browser-initiated prefetch, beacon after detach |
| netlog-only | preconnect/DNS, tool-made requests (`ctx.activeRequests`), other partitions (unverified scoping) |

- Every class carries per-member reason heuristics.
- Fix B2: record `tapDropped` and print it.

**Body ledger:**
- Eligible = has-body (status ∉ {204, 304, 1xx, 3xx}, method ≠ HEAD) ∧ type admitted.
- Report the rate per `resourceType × reason` (from C2 codes) and stream byte recall = captured stream bytes / Σ `encodedDataLength` (approximate, because of compression).

**Score:**
- `observed = |cdp ∪ wr ∪ nl| / max(|wr|, |nl_http|)`.
- The report states "Request visibility CONFIRMED complete" only if wr-only = 0 ∧ netlog-only ⊆ explained ∧ no tap or journal truncation. Otherwise it states "INFERRED, N gaps (by reason)".

**Netlog:**
- Parse in the worker, so the main thread stays free (B8).
- Delete stale `netlog.raw.json` at app start and at pass start.
- Keep the raw file out of the scan dir. Write it under `app.getPath("temp")`/rs-netlog-<rnd> (still at rest; USER DECISION U9 to disable netlog on sensitive targets).

**Rest of the card:**
- Effort: M, about 220 lines.
- Tests use the fixture server's access log as ground truth (section 7).
- Prior art: Lighthouse network-recorder joins CDP records; chrome-har does event-to-HAR joins.

### C6. Call-site provenance (endpoint ↔ code)

**What it decodes:**
- Which module or function produces each backend call, for example "`getEntitlements` in `src/api/billing.ts` calls `GET /api/v2/users/{id}/plan`".
- This reconstructs the client API layer, and from it backend service boundaries (one client module per service is a common pattern, INFERRED).

**Mechanism:**
- Chromium already attaches the initiator stack for script-initiated requests. `BuildInitiatorObject(..., max_async_depth=INT_MAX)` is called at requestWillBeSent (ina:1403-1406). Async parents exist only when V8 async stack tracking is on (`Debugger.setAsyncCallStackDepth{maxDepth}`).
- `Network.setAttachDebugStack` stamps a DevTools stack id on requests (ina:1563-1577). This is useful for page → SW causality (stack ids resolvable with `Debugger.getStackTrace`). Effect not tested: unverified.

**Algorithm:**
- Fix B7: keep `frames[0..2] = {fn, scriptId, url, line, col}` in the collector record, plus the first async-parent `description` (for example "await" or "setTimeout").
- Extractors: add `pos:{line,col}` to every endpoint literal (extractors.js:85, from `l.s`).
- Join: an observed request R with frames F and URL template T(R) (path segments that vary → `{id}`) binds to a static literal L in the same script if L's position lies inside the enclosing function span of F[0..2] and match(L.url-template, T(R)).
- With an opt-in source map (sourcemaps.js), map (line, col) to (source, original name).

**Rest of the card:**
- Confidence: CONFIRMED when the dynamic frame and the static literal agree; INFERRED for a frame only; UNKNOWN for parser-initiated requests.
- Cost: async depth adds CPU in V8 (unmeasured: unverified). It is on in deep only (depth 8; U4).
- Effort: M, about 200 lines.
- Privacy: frames are already URL-redacted (ingest.js:98); function names are code, not user data.

### C7. Ingest fidelity: keep cheap, high-value signals

- **Response timing and SW detail.** Keep `response.timing` (all numeric fields, including `receiveHeadersStart`, `workerFetchStart`, `workerRespondWithSettled`, `workerRouterEvaluationStart`, `workerCacheLookupStart`), plus `serviceWorkerRouterInfo`, `serviceWorkerResponseSource`, `alternateProtocolUsage`, `fromEarlyHints` and `connectionId/Reused`. This fixes B3 at about 400 B per request.
- **Early Hints.** Journal `Network.responseReceivedEarlyHints`, header names plus the `link` header through the URL redactor (rev 2024-04, about M125).
- **Compression dictionaries.** Add `use-as-dictionary` (keep `match=` through the URL redactor; drop `id`), `available-dictionary` (hash: keep its shape) and `dictionary-id` (length only) to the header policy (ingest.js:24-45). `Audits` `SharedDictionaryIssue` already flows. This reveals the CDN or build delta-compression pipeline. Refs: draft-ietf-httpbis-compression-dictionary.
- **DBSC.** `Network.enableDeviceBoundSessions` emits `deviceBoundSessionsAdded/EventOccurred` with site, `refreshUrl` (redact), `inclusionRules` and bound cookie names. This shows which cookies are short-lived and device-bound, and the refresh endpoint and cadence, which is auth-model evidence. Never journal `cachedChallenge`. The code depends on `BUILDFLAG(ENABLE_DEVICE_BOUND_SESSIONS)` (nh:1645-1647); Electron build flags are unverified, so the probe decides.
- **Speculation rules.** `Preload.enable` → `ruleSetUpdated.sourceText` (the page's declared next-route list and where-conditions) plus `prefetchStatusUpdated`. This is a route inventory without any request by the tool. Store URL patterns redacted; Electron support for speculation rules is unverified.
- **WebMCP** (protocol rev 2026-03, about M148). `WebMCP.enable` → `toolsAdded[{name, description, inputSchema, outputSchema, annotations, stackTrace}]`. These are the site's own machine-readable action schemas. Read only; **never `WebMCP.invokeTool`**. They probably appear only if the browser exposes the API (feature flag, unverified), so U6.
- **Skip** Storage interest-group and shared-storage tracking: those commands are removed in trunk by Nov 2026 (protocol diff).
- **Skip** WebAuthn: virtual authenticators change behavior.
- Effort: S-M, about 150 lines in total.

### C8. Passive coverage expansion and coverage-guided Record Flow

**Observe-only compatible (no input, the page makes every request):**
- Longer dwell (an opt-in "long dwell 5-10 min" in an idle background state) catches polling, heartbeat and token refresh. The refresh interval is an estimate of token TTL, and the decoder states that as INFERRED.
- Cold vs warm reloads (loads 1..N) show validators and 304s.
- The tall viewport already exists (profiles.js:28).
- Speculation rules, WebMCP and static route tables give the "known but unexercised" set.
- **Coverage-guided Record Flow.** The live panel lists route and endpoint templates known from static, speculation and WebMCP evidence and not yet observed. The human decides what to click; the tool never clicks (pass.js:680-686).

**Condition changes (labelled extra passes, opt-in like leak channels with per-domain attestation, runner.js:41-48):**
- Mobile viewport + UA (`Emulation.setDeviceMetricsOverride`) can reveal a mobile BFF or different persisted queries.
- `Emulation.setLocaleOverride`, `setTimezoneOverride` and Accept-Language can reveal i18n and pricing endpoints.
- True geo-IP routing is NOT DETERMINED (a VPN is out of scope).

**Synthetic interaction (USER DECISION U5, off by default):**
- Hover via `Input.dispatchMouseEvent` triggers link prefetch (Next.js `?_rsc=` route payloads).
- Programmatic scroll triggers infinite-scroll APIs.
- Toggling visibility via `Page.setWebLifecycleState` or focus emulation triggers refetch-on-focus.
- Risks: these may count as reads on metered sites or consume a subscriber's meter, inflate analytics, and change behavior.
- Effort: M, about 250 lines (panel 120, passes 130).

### C9. Performance budgets for a 2015 MacBook Air (i5-5250U, 2 cores / 4 threads, 8 GB, Monterey)

| Profile | App RSS target (`app.getAppMetrics()` Σ workingSetSize) | Pool | OSR fps | Async depth | Streams × cap |
|---|---|---|---|---|---|
| quick | ≤ 1.5 GB | 1 | 15 | 0 | 4 × 1 MB |
| standard | ≤ 2.0 GB | 2 | 30 | 0 | 8 × 2 MB |
| deep | ≤ 2.8 GB | 2 | 10 at 2400 px height | 8 | 16 × 4 MB |

- Raw tier and durable sizes are as in C2 and C4. All targets are proposals to be measured (unverified).
- Pool size = `clamp(os.availableParallelism() - 2, 1, 2)`. The Air reports 4, so 2. Use 1 on 4 GB machines (`os.totalmem() < 6e9`).
- **Memory guard:** sample `app.getAppMetrics()` every 2 s.
  - Above 85 % of budget: stop raw-tier and stream intake (`dropped.memoryGuard`) and lower fps.
  - Above 100 %: end the pass with step `memoryGuard: partial`. This is disclosed, never silent.
- **Main-thread hygiene:**
  - Gzip the journal while streaming (`zlib.createGzip()` piped from the write stream) instead of `gzipSync` at close (B9).
  - Replay reads with `readline` over `createGunzip()`.
  - Parse the netlog in the worker (B8).
- **OSR cost.** A 1280×2400×4 bitmap is 12 MB per frame; at 30 fps that is about 370 MB/s of copying, if Electron copies frames without a `paint` listener (unverified). Lowering fps in deep throttles rAF, which is a fidelity tradeoff to measure.
- Effort: S-M, about 120 lines.

## 4. Moonshots

1. **Server think-time spectroscopy.**
   - Per endpoint template, collect `think = receiveHeadersStart - sendEnd` (needs the B3 fix) across loads and states.
   - Fit a 2-3 component log-normal mixture: cache hit / origin / slow path (DB or fan-out).
   - Cross-check each component against `x-cache`/`cf-cache-status`/`age`/`server-timing` (kept headers, ingest.js:36-38).
   - Compare guest vs session: a guest-only fast mode suggests shared-cache personalization boundaries.
   - Verdict: feasible.
   - MVP: median plus bimodality coefficient `(skew²+1)/kurtosis > 0.555` per endpoint with n ≥ 8; INFERRED until headers agree.
2. **Stream cadence fingerprinting.**
   - From C3 cadence data plus framing *shapes* (never content), classify streaming backends: token-by-token generation (steady Δt of 15-60 ms with small chunks), server push, long-poll, RSC suspense flushes (bursty, aligned with DOM mutations from the observer).
   - Identify vendor protocols by frame key-paths, for example `choices[].delta` vs `content_block_delta` event names.
   - Verdict: feasible on fixtures; noisy across real networks. MVP: framing + Δt histogram + key-path signature.
3. **Signed completeness certificate.**
   - A Merkle root over per-request evidence records (redacted), the C5 ledger classes, every cap and drop counter, and the capability matrix, all bound into `bundle.json`.
   - The report can then claim "complete for this pass" in a falsifiable form, and diffs prove they compare like with like.
   - Verdict: easy to build. Its value depends on adoption. MVP: sha256 chain over journal lines (already sequenced, journal.js:80-95).
4. **Cross-target causal DAG.**
   - Join page initiator → SW fetch (stack ids via `setAttachDebugStack` + `Debugger.getStackTrace`, SW timing phases, router rule ids) → network → cache tier.
   - Result: "this API call was answered by SW rule #3 from cache X".
   - Verdict: research grade, because stack-id resolution across targets is unverified. MVP: URL + time + `workerFetchStart` join.
5. **Site-declared agent surface (WebMCP).**
   - If the site registers WebMCP tools, its input/output JSON Schemas are a first-party, versioned API manifest. Diff it across scans and map tools to endpoints when the human triggers them in Record Flow.
   - Verdict: depends on adoption and flags (unverified). MVP: journal tool names, schema shapes and the registering script.

## 5. Prior art

| Tool / paper | License | Borrow / how ours is better | URL |
|---|---|---|---|
| Chrome DevTools frontend | BSD-3 | Initiator and async stack UI, HAR export, EventSource view; we add redaction at ingest, a ledger and offline replay | https://github.com/ChromeDevTools/devtools-frontend |
| Lighthouse network-recorder | Apache-2.0 | Joining redirects and ExtraInfo into records; we add a multi-source ledger | https://github.com/GoogleChrome/lighthouse |
| chrome-har | MIT | CDP → HAR field mapping; ours has redacted HAR and shapes instead of bodies | https://github.com/sitespeedio/chrome-har |
| Playwright HAR / tracing, Puppeteer | Apache-2.0 | ExtraInfo ordering logic; their body capture via Fetch routes intercepts, ours does not | https://playwright.dev/docs/mock#recording-a-har-file |
| Chromium netlog viewer | BSD-3 | Event and source semantics for the netlog join | https://netlog-viewer.appspot.com |
| mitmproxy, mitmproxy2swagger | MIT | Traffic → OpenAPI ideas; they need a MITM certificate and proxy, ours is in-browser and passive | https://github.com/alufers/mitmproxy2swagger |
| Optic | MIT | API diffing from traffic | https://github.com/opticdev/optic |
| Postman Live Insights (Akita) | proprietary | Passive API discovery on the server side (eBPF); ours is client side | https://www.postman.com/product/live-insights/ |
| WebPageTest agent | Polyform Shield | Ideas only, no code (license) | https://github.com/catchpoint/WebPageTest.agent |
| @streamparser/json | MIT | Streaming JSON tokenizer design; we write our own (zero deps) | https://github.com/juanjoDiaz/streamparser-json |
| electron-to-chromium, devtools-protocol | ISC / BSD-3 | Version map and protocol JSON (could be vendored, pinned, as DATA for the probe) | https://www.npmjs.com/package/devtools-protocol |

## 6. Must NOT do

- **No `Fetch` domain, not even pass-through.**
  - Request-stage pauses add a main-process round trip per request. A busy main thread (GC, gzip, netlog parse) then stalls the page and changes races and timeouts. A missed event hangs requests forever.
  - Response-stage `Fetch.getResponseBody` buffers whole bodies before the page gets them. That breaks SSE, RSC and LLM streaming semantics and long-polls.
  - Durable messages (C2) and `streamResourceContent` (C3) make Fetch unnecessary. Keep the invariants in pass.js:20 and chargeguard.js:9.
- **No requests the page did not make:**
  - no `Network.loadNetworkResource` outside the existing opt-ins;
  - no `WebMCP.invokeTool`;
  - no `Network.replayXHR`, `setExtraHTTPHeaders`, `setRequestInterception`, `setBypassServiceWorker` or `setCacheDisabled` in baseline passes (v2 rule);
  - no replay of captured streams.
- **No behavior-substituting emulation:**
  - no `WebAuthn.enable` virtual authenticators;
  - no `DigitalCredentials`/`BluetoothEmulation`/`SmartCardEmulation`;
  - no UA switching to unlock dark-launch flags, beyond the attested crawler-UA leak channel (runner.js:38);
  - no VPN or proxy for geo variants (evasion).
- **No main-world hooks** for WebRTC data channels or upload streams. These stay NOT DETERMINED; report "request body streamed (not capturable)" when a POST has no body and `hasPostData` is false.
- **No raw-tier persistence:**
  - never `JSON.stringify` the raw tier;
  - never put raw bytes into the blobstore, HAR, crash reports or IPC to the UI;
  - never keep the netlog in `includeSensitive`/`everything` mode;
  - never persist `DBSC.cachedChallenge` or values from `Preload` rule texts beyond redacted URL patterns.
- **No staying on Electron 28** (unpatched since 2024-06). No shipping an Electron ≥ 44 build to the Monterey machine (it will not start).

## 7. Tests & fixtures

**New fixture sites** (test/fixtures/sites/*). The fixture server logs every request with bytes sent and the sha256 of each body; that log is the ground truth.

- `streams.js`:
  - SSE (named events, ids);
  - NDJSON over chunked fetch;
  - RSC-like `text/x-component` rows;
  - an "LLM" stream of 200 chunks at 25 ms;
  - long-poll that never finishes;
  - a stream that starts before attach (served from about:blank → navigation race).
  - Metrics: stream byte recall ≥ 0.99, exact message count, median |Δt error| < 20 ms, framing CONFIRMED.
- `bigbody.js`:
  - 6 MB JSON, a 12 MB bundle, and a burst of 40 × 1 MB JSON.
  - Metric: eligible body capture rate per type for {renderer buffers, durable} × {quick, standard, deep}; target ≥ 0.98 with durable. This also decides U8 and records eviction behavior.
- `crossnav.js`: an XHR that finishes 30 ms before a cross-process navigation, plus an OOPIF removed right after its fetch. Body captured only with durable; record both outcomes.
- `binary.js`: grpc-web+proto, protobuf, msgpack and cbor. Bytes sha256 equals the server's sha (fixes B5 and B4).
- `charset.js`: a Latin-1 script and HTML. SRI equals the server's sha384 (B4 regression).
- `initiator.js`: a bundle plus source map with named API functions and `await` chains. Endpoint ↔ function precision and recall = 1 with depth 8; frame-only INFERRED with depth 0.
- `speculation.js`: list and document speculation rules; `wmcp.js` (only if the probe says supported): tool registrations. Assert journal shapes are redacted.
- `postdata.js`: a POST with 15 headers. Exactly 1 `rs.postData` event and 1 pool task (B1 regression).

**Existing multi.js** (SW, worker, OOPIF) plus a `ledger.test.js`.
- Inject: a memory-cache hit, a SW cache-first response, data:, a pre-attach request, an unload beacon, duplicate URL fetches (B2), and more than 5000 requests (tap cap disclosed).
- Assert the class and reason of every request against the server log. Recall per source is printed in the test output.

**Raw-tier tests:**
- Canary values in all bodies → grep scan dir, userData and the OS temp dir after the scan: 0 hits.
- `rs.rawTier.peakBytes ≤ cap`.
- A test hook keeps a reference and checks all bytes are zero after `close()`.
- `replay(scanDir)` output equals the live report (existing replay contract).
- `Journal.append` with a `Uint8Array` throws or counts.

**Platform tests:**
- The probe maps error strings correctly (unit, with recorded responses).
- e2e asserts `process.versions.chrome` major = 150 on the pinned build.
- Golden reports rebaselined once, with the diff reviewed.

**Performance:** a manual run on the 2015 Air with an `app.getAppMetrics()` log per process every 2 s. Report peak workingSet per process type against the C9 budgets, and the guard trips.

## 8. User decisions

- **U1, engine after 2027-01-05.**
  - Recommended now: Electron 43.8.x.
  - Then, before the EOL, either (a) install Linux on the Air and run Electron 45+, or (b) OpenCore Legacy Patcher → macOS 13+ (MacBookAir7,x is listed for Ventura by OCLP; an unofficial OS) and run Electron 45+.
  - Or (c) stay on 43 with an "unpatched engine since 2027-01-05" banner in the UI and every report, and scan only authorized targets.
  - Never stay on 28.
- **U2, hardened mode after the EOL:** `--js-flags=--jitless` shrinks the V8 attack surface but slows JS about 2-3× and disables wasm, which changes page behavior (unverified magnitude). Recommendation: offer as an opt-in, off by default.
- **U3, raw-tier caps:** recommend 16 / 48 / 96 MB (quick / standard / deep), and decoders also run in quick.
- **U4, async stacks:** recommend depth 8 in deep only.
- **U5, synthetic interaction** (hover prefetch, scroll, visibility toggle): recommend off. If enabled, require per-domain attestation, and list every extra request and the meter risk in the report.
- **U6, WebMCP / experimental feature flags** that make the browser advertise APIs: recommend off (it changes what the page sees).
- **U7, streaming JSON parser:** recommend writing our own (about 250 lines) rather than vendoring @streamparser/json (MIT).
- **U8, durable messages by default:** recommend yes on 43, after `bigbody.js` and `crossnav.js` pass and show acceptable eviction.
- **U9, netlog:** recommend keeping it in default mode with the raw file in the OS temp dir plus a startup sweep. Let the user disable it per target.

## 9. Verification log

**Verified:**
- Electron dist-tags (latest 45.5.0) and per-major latest versions (npm registry).
- Electron → Chromium versions 28-45 (electron-to-chromium@1.5.495 full-versions.json).
- Breaking changes 28-45: macOS 11 removed in 38, macOS 12 removed in 44, console-message (35), cookie causes (41), OSR scale factor and postinstall (42), quotas (42), WebRequestFilter (35), host-rules (39), PDFs as OOPIF (41), safeStorage (45). Source: raw `docs/breaking-changes.md` at v43.8.13 and v45.5.0.
- The electron.d.ts 28.3.3 vs 43.8.13 API signatures listed in C1, and `engines.node >= 22.12` (43.8.13 package.json).
- CDP availability via protocol diffs, with first protocol revision found by bisect:

| Feature | First revision | Date |
|---|---|---|
| `streamResourceContent` | 0.0.1234845 | 2023-12-08 |
| `enableDurableMessages` | 0.0.1504847 | 2025-08-22 |
| `configureDurableMessages` | 0.0.1559729 | 2025-12-17 |
| DBSC | 0.0.1565416 | 2026-01-07 |
| WebMCP | 0.0.1596832 | 2026-03-10 |
| Early Hints | 0.0.1281655 | 2024-04-03 |

- Also verified from the protocol diffs: deprecated `getAllCookies` and `getStorageKeyForFrame`; Privacy Sandbox storage commands removed in trunk.
- Chromium 150.0.7871.250 source:
  - buffer defaults 200 / 20 MB;
  - `streamResourceContent` semantics;
  - the durable-message path in network_handler.cc;
  - `BuildInitiatorObject` async depth;
  - `setAttachDebugStack` stamping a stack id.
- Repo facts were read directly with file:line (B1 by reading pass.js:351-352).

**From search snippets (secondary, consistent across several hits):**
- Chrome 150 is the last Chrome for Monterey (MacRumors, 9to5Google).
- Electron 43 EOL 2027-01-05 (Electron 44 blog snippet, eosl.date).
- Electron 43.0 = Chromium 150.0.7871.46 / Node 24.17 / V8 15.0 (releases.electronjs.org snippet).
- Electron 28 EOL 2024-06-11 (isitpatched, endoflife.ai).
- OCLP lists MacBookAir7,2 for Ventura (dortania).

**Unverified:**
- The milestone mapping from protocol publish dates (approximate).
- Durable collector per-resource limit and eviction policy (GitHub rate-limited).
- Whether DBSC, WebMCP, speculation rules or BFCache are enabled in Electron builds.
- webRequest visibility of SW and prefetch requests in Electron 43.
- netlog scoping per session.
- Async-stack and OSR CPU costs, and all memory budgets (C9).
- jitless slowdown; macOS swap encryption specifics; Node 22 / 24 minimum macOS for dev tooling.
- The RSC Flight row grammar.

**Not done:** no npm install or tests in the repo. Experiments were limited to the scratch dir:
`/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/engine/`
(scripts/cdpdiff.py, bisect.py, show.py, usecheck.py; dl/ protocol, electron and Chromium files).

**References:**
- https://github.com/electron/electron/blob/v43.8.13/docs/breaking-changes.md
- https://electronjs.org/blog/electron-44-0
- https://electronjs.org/blog/electron-43-0
- https://www.macrumors.com/2026/01/12/google-chrome-150-last-version-support-macos-12/
- https://groups.google.com/a/chromium.org/g/embedder-dev/c/SiZ-erHY-G0
- https://isitpatched.com/eol/electron
- https://endoflife.date/electron
- https://github.com/chromium/chromium/blob/150.0.7871.250/third_party/blink/renderer/core/inspector/inspector_network_agent.cc
- https://github.com/chromium/chromium/blob/150.0.7871.250/content/browser/devtools/protocol/network_handler.cc
- https://chromedevtools.github.io/devtools-protocol/tot/Network/
- https://dortania.github.io/OpenCore-Legacy-Patcher/MODELS.html
- https://nodejs.org/api/worker_threads.html
- https://w3c.github.io/webappsec-dbsc/
- https://github.com/webmachinelearning/webmcp
- https://datatracker.ietf.org/doc/draft-ietf-httpbis-compression-dictionary/
