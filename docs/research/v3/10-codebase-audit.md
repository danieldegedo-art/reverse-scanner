# 10 - Codebase audit (foundation for the Magic Backend Decoder)

Scope: all of `src/` (~10.9k lines), `main.js`, `preload.js`, `renderer.js`, `index.html`, `lib/*` shims,
`tools/replay.js`; tests skimmed. Bugs were confirmed by reading the code and, where the module is pure,
by scratch scripts in `scratchpad/audit/` (they `require()` repo files and write nothing into the repo).
Severity: **S1** = raw sensitive value at rest / main-process stall or crash / security exposure;
**S2** = wrong or overclaimed result, caps not disclosed, robustness; **S3** = minor / hygiene.
"(unverified)" marks claims I did not reproduce.

## 1. TL;DR

1. **The "nothing sensitive at rest" promise is broken in 7 concrete paths**: cookie values (`Audits.issueAdded.rawCookieLine`), raw URLs and e-mails in browser-log and console text, article headings and link text in the DOM scan, secrets base64-hidden in stored JS (inline source maps), JSONP or user-data JS stored verbatim, raw net logs left after a crash, and legible screenshots. Fix these before v3 adds more capture (section 2.1).
2. **One regex can freeze the Electron main process**: `URL_SECRET_HINT` (`pass.js:46`) is quadratic on every request URL. It measured 10.7 s on a 400 KB data: URL. Make it linear and skip `data:`/`blob:`.
3. **`fetchPostData` runs once per request header** (`pass.js:351-352`, an `else` attached to the wrong `if`). The result is N duplicate CDP calls, events and worker scans per POST.
4. **The engine runs on end-of-life Electron 28 / Chromium 120** while it loads untrusted sites. `npm audit` lists 45 Electron advisories, including a use-after-free in exactly the offscreen paint path the scanner uses. Electron 43.x (Chromium 150) is the last line that still runs on macOS 12 Monterey. That makes the upgrade a USER DECISION, with a deadline.
5. **Some "CONFIRMED" verdicts are really absence of evidence.** Paywall C4 "server-side enforced" and C5 "no leak observed" ignore body caps and failed bodies. Framework fingerprints taken from spoofable page-world globals are also labelled CONFIRMED. Caps recorded via `arr.dropped` disappear in JSON.
6. **The architecture will not scale to about 15 decoders as it stands.** Facts are untyped blobs merged with `Object.assign`. Dependencies (`after`) are documented, not enforced. Pass roles are guessed from label regexes. `toLegacyData` and the 763-line `txt.js` re-derive analysis at render time. Refactor first: explicit pass metadata, an analyzer DAG with declared inputs and outputs, and a shared evidence-backed knowledge-graph store (`rs.bundle/2`).
7. **Performance:** the worker pool really is used for bodies, text, blocks and maps, but its size is 1. Identical JS bodies are re-analyzed in every load and state, because there is no sha256 memo. The guard, redaction, journal gzip, net-log `JSON.parse`, all analyzers, report rendering and `listHistory` run synchronously on the main thread. Rough cost: ~150-200 µs of main-thread time per CDP event on a 2015 MacBook Air.
8. **Tests:** unit 76/78 test entries pass. The 2 failures are files that `require("electron")` at import time. E2E runs in this container (xvfb + `--no-sandbox` as root): 14 files, 26/26 pass. Docs drift: the README says unit tests need no Electron; the plan says "six research reports" (five exist), still reads "DRAFT", and promises DOMSnapshot, which was never built.

## 2. What exists today

### 2.1 Confirmed bugs, ranked

**S1 - privacy and redaction (raw values reach disk or report)**

| # | Where | What (how confirmed) | Fix |
|---|---|---|---|
| R1 | `src/redact/ingest.js:225-226` (`Audits.issueAdded` -> `deepRedact`) | `cookieIssueDetails.rawCookieLine` (the raw `Set-Cookie` line, emitted by Chromium for malformed or blocked cookies) passes through `guardValue` only. The test value `session=s%3A...; Path=/` was stored verbatim (`pii1.js`). It also lands in `diagnostics.issues[].samples` (`collectors/extras.js:80`). | Map `rawCookieLine` through `redactSetCookieLine`. Better: an allowlist of issue-detail fields per issue code, and `deepRedact` should drop every string not on it. |
| R2 | `ingest.js:221-223` (`Log.entryAdded`), `engine/pass.js:446-449` (`console-message`) | Free text is only `scrubSecrets`-ed, so raw URLs stay in it. Example: `...?session=abc123def&email=bob@corp.io` survived unchanged while the `url` field next to it was redacted (`pii1.js`). Console text can also contain anything the page logs (PII). | Redact free text with one helper: URLs -> `redactUrl`, e-mails/phones -> tag, digits >= 6 -> `{n}`. Store a template, level, source and length, not the text. |
| R3 | `collectors/inpage/domscan.js:43-52, 62` + `ingest.js:280-301` | `headings.samples` (h1-h6, 5 each, 300 chars), `links.sample[].text` (40 link texts), `iframes[].title`, `title` and `meta.*` values are not removed by `redactDomResult`. They go to the journal and `bundle.json`; h1 texts are printed in `report.txt` (`report/txt.js:210-211`). Headings below the wall are article text; titles and link texts on logged-in pages often hold the user's name or e-mail. | Keep counts, lengths and a keyed hash. Make "print the h1" an explicit opt-in. The title can be templated (digits/e-mail masked). |
| R4 | `workers/tasks.js:236-239, 263` | Secrets found only inside an inline (`data:`) source map get no span, so `scrub()` leaves them in the stored JS blob, base64-encoded where `guardValue` cannot see them. Confirmed: a fabricated `sk_live_...` key could be decoded back out of `store/blobs/**.gz` (`blob1.js`). | Store the JS with the whole `sourceMappingURL=data:` comment replaced by `[[RS:inline-map:<sha256>]]`. Store the map separately as a scrubbed JSON blob. |
| R5 | `tasks.js:261-264`, `store/blobstore.js:102` | Every `*javascript*` body is stored, scrubbed of secrets only. A JSONP body `cb({"email":"alice@example.com",...})` is flagged `jsonp:true` and still stored with the e-mail (`blob1.js`). Server-rendered `config.js`/`user.js` files are the same case. | Do not store when `jsonp`, when PII counts are > 0, when the response is `Cache-Control: private/no-store`, or when it was fetched with credentials and its hash was never seen in the guest pass. Store hash and metadata only. |
| R6 | `engine/backstop.js:66-71, 102` | The raw Chromium net log (full URLs and non-cookie headers) is written to `scans/<id>/passes/<p>/netlog.raw.json` and deleted only by `stopNetLog`. After a crash, kill or power loss it stays inside the scan directory, which retention keeps (code read). | Write it to an OS temp directory with mode 0600 and sweep stale `netlog.raw.json*` files at startup. Or drop the net log in favour of the webRequest backstop. |
| R7 | `pass.js:533-551`, `txt.js:711` | Screenshots are 320 px JPEGs (q40) of a 1280 px viewport, so a 4x downscale. 40-60 px headlines become 10-15 px and stay legible. Yet the report says "text not legible by design" (reasoning; the image was not inspected). | Make screenshots opt-in, or blur them (box-blur 3 px) and downscale to 160 px. Or keep a layout wireframe from element boxes instead of pixels. |
| R8 | `analyzers/secrets/util.js:111-160` | `maskValue` shows the first 4 characters of any value of 9 or more characters ("Summ... (len=11)" for a password). `scrubSecrets` keeps lowercase names, phone numbers and SSNs in secret contexts (`"phone":"5551234567"`, `"ssn":"123-45-6789"` survive; `pii1.js`). | Generic or suspected secrets: show length and shape only. Prefixed tokens: show only the structural prefix (already done for `prefix` rules). Run the PII masker over contexts too. |
| R9 | `redact/mask.js:37-47, 49-56`; `pass.js:86-95` | `redactUrl` keeps e-mails under 20 characters in path segments (`/u/bob@corp.io/`), `user_id=`, `customerId=`, `lat`/`lon`, and numeric IDs. `reduceValue` stores any number of 12 or fewer digits raw (`num`) for storage values and cookies, which covers phone numbers and user IDs (`pii1.js`). | Check for an e-mail before the length gate. Add `*_id`/`*Id` plus geo params to `SENSITIVE_PARAM`. Keep `num` only for values <= 4 digits, or for keys matching a counter name. Write down an ID/enum policy (section 8). |
| R10 | `pass.js:157-160` | WebSocket/SSE JSON keys (`rs.wsKeys`) skip `safeKey()`, unlike every other key path (`shared/capture-helpers.js:25-54`), so e-mail-keyed maps leak. | `.map(safeKey)`. |

**S1 - stability and security**

| # | Where | What | Fix |
|---|---|---|---|
| P1 | `pass.js:46, 346` | `/[?&#].*(key\|token\|...)=/i` runs on the **main thread** for every raw request URL and is O(n x k): 0.16 s at 50 KB, 2.5 s at 200 KB, 10.7 s at 400 KB (`redos1.js`, SVG data URL with `&amp;`). Any `%xx` in a URL also ships the whole URL to the worker. | Skip `data:`/`blob:` URLs (they are reported as length only anyway). Parse with `URL` and test parameter **names**. Cap the length (8 KB). |
| P2 | `package.json:15` (`electron 28.3.3`) | Chromium 120 (Dec 2023), end of support since mid-2024. `npm audit`: 45 advisories, including "Use-after-free in offscreen child window paint callback" (<39.8.1; the scanner renders offscreen, `pass.js:255`), "Incorrect origin passed to permission request handler for iframes" (affects `hardenPartition` reporting) and two context-isolation/sandbox escapes. Chromium's own CVEs come on top. As root, the app runs with `--no-sandbox` (`app/lifecycle.js:19`). | Upgrade to Electron 43.x (Chromium 150, Node 24), the last line that runs on macOS 12 (Electron 44 needs macOS 13). This is USER DECISION 1. |
| P3 | `store/journal.js:24` | `fs.createWriteStream` has no `'error'` listener. ENOSPC or EIO raises an uncaught exception and kills the main process mid-scan. | Add `stream.on('error')`, mark the journal failed and disclose it via a coverage finding. |
| P4 | `pass.js:162-869` | `runPass` has no `try/finally`. Any throw (for example in `enableAll` or a pool call) leaks the hidden window, child windows, the debugger attachment, the webRequest tap, the cookie listener, the charge guard and the net log. On a **live persistent partition** the listeners outlive the scan. | Wrap the body. Move teardown into `finally`, ordered: guard -> tap -> netlog -> listeners -> windows -> journal. |

**S2 - capture correctness and races**

| # | Where | What | Fix |
|---|---|---|---|
| C1 | `pass.js:351-352` | `for (hk of headers) if (authHdr) {...} else if (hasPostData) fetchPostData(...)`: the `else` binds inside the loop. A POST with N non-auth headers fires N `Network.getRequestPostData` calls, N `rs.postData` events and N worker scans of the same body. With only auth headers it fires none. | Call it once, after the loop, `if (hasPostData && postData == null)`. |
| C2 | `pass.js:376-382` | The side effect (resuming a paused child in `onAttached`, queueing a body) runs **after** `emit()` (redact -> guard -> journal -> collectors). If redaction or journaling throws for `Target.attachedToTarget`, the child stays paused forever and the iframe or worker hangs. Each child also stays paused for up to 6 s while 6 domains are enabled one after another (3 s timeout each). | Resume first, then journal. Enable the domains in parallel (`Promise.all`) and resume as soon as `Network.enable` returns. |
| C3 | `runner.js:279 vs 290`; `journal.js:32` | `append()` after `close()` silently returns -1. The runner journals "Baseline diff failed" **after** closing the scan journal, so the failure is lost. Late pool results (after the 10 s drain timeout) are dropped the same way, with no count. | Count `lateDropped` in the summary and disclose it. Write post-close diagnostics to `bundle.diagnostics`. |
| C4 | `collectors/extras.js:10` | `cap()` records overflow as `arr.dropped`. `JSON.stringify` drops non-index array properties, so every cap on writes, cookie changes, SPA navs, lifecycle, logs, console, reports, frame DOMs, window opens and client redirects vanishes from the bundle. Also silent: scripts capped at 3000 (`extras.js:148`), the backstop at 5000 (`backstop.js:18`), `MAX_POPUPS`/`MAX_WS_FRAMES_SCANNED`/`MAX_CONSOLE`, and shingles at 20000 (`content/text.js:21`). | One `CapLedger` per pass (`{name, limit, dropped}`) journaled at pass end and rendered in the coverage section. |
| C5 | `pass.js:740-761` | Sub-frame scans walk the frame tree from **every** route. OOPIF frames that also appear in the parent tree are tried through the parent session, which fails (`failed++` -> "partial"), and they use up `MAX_FRAME_SCANS=12` slots before deduplication (unverified on a real OOPIF). | Deduplicate by `frame.id`, prefer the owning child route, apply the cap after deduplication. |
| C6 | `pass.js:838-840` | `unloadHop` is recorded "ok" no matter what `loadWithTimeout` returned. | Record the actual result. |
| C7 | `pass.js:493-499` | The storage seed runs in the **main world** and leaves `sessionStorage.__rs_seeded`. The page can see it, and the later storage snapshot reports it as a site key. | Use `addScriptToEvaluateOnNewDocument({worldName})`, exclude `__rs_*` keys, or seed via `DOMStorage.setDOMStorageItem`. |
| C8 | `pass.js:453-455` | The observer is injected on `did-navigate` (after commit), so early mutations are missed. | `Page.addScriptToEvaluateOnNewDocument({source, worldName:"rs_obs"})`. |
| C9 | `pass.js:373` | Every `Network.dataReceived` chunk is journaled (often most of all events), although only settle needs it. | Aggregate per request in memory; journal one `rs.dataStats` event at `loadingFinished`. |

**S2 - honesty and overclaiming**

| # | Where | What | Fix |
|---|---|---|---|
| H1 | `analyzers/paywall.js:307, 421` | C4 "server-side enforced" and C5 "no leak observed" are **CONFIRMED** whenever the guest got <30% of the reference text "over every observed channel". They ignore `bodyStats.skippedCap/failed/truncated`, body fetches of guest XHRs that never ran, WebSocket payloads (never shingled) and opaque or encrypted blobs. | Downgrade to INFERRED unless the coverage ledger shows the guest pass complete (no body caps hit, no failed document/XHR bodies). List the unobserved channels in `reason`. |
| H2 | `pass.js:578-580`, `analyzers/summary.js:115` | Page-world `globals-probe` frameworks (spoofable) are merged into `dom.frameworks` and reported as CONFIRMED stack fingerprints. | Keep `frameworksDom` (isolated world, still heuristic: INFERRED) apart from `frameworksPageReported` (INFERRED, labelled). |
| H3 | `report/txt.js:396-417` vs `analyzers/derive.js:139-159` | Section 7 rebuilds the endpoint map itself and never sets `backstopOnly`, so "(seen only by the network-layer backstop)" is never printed. Endpoints with no CDP headers or body look fully observed. | Use `derive.apiEndpoints` (the import is already there, unused). |
| H4 | `engine/sourcemaps.js:66`, `lazychunks.js:156`, `metadata.js:192`, `crawl.js:65` | `rs.active` (the "requests made by the scanner" list) is emitted only after a **successful** fetch. Timeouts and network errors sent a request but are not listed, so the report can say "none" (`txt.js:182`) when that is false. | Emit before sending and patch the status afterwards. |
| H5 | `runner.js:247` + `sourcemaps.js:16` | First-party source maps are fetched through the **live session partition** with `useSessionCookies: true`, i.e. with the operator's credentials. The report does not say so. "Cookie-less" metadata, robots and chunk partitions still accept and resend cookies that responses set during the run. | Fetch maps cookie-less by default and add an explicit "with session" opt-in. Disclose the credential mode per tool request. |
| H6 | `sourcemaps.js:16-21` | `net.request` follows redirects, so a first-party map or chunk URL can redirect to a third-party host that is then fetched. After `maxBytes` the download continues (the data is merely discarded) until the timeout. | `redirect: 'manual'` plus a host re-check; `request.abort()` once `size > maxBytes`. |
| H7 | `engine/crawl.js:66` | robots.txt 5xx or network error -> `groups=[]` -> **everything allowed**. RFC 9309 §2.3.1.4 requires "complete disallow" on server errors. The report still says "robots.txt honoured". | 5xx or unreachable -> do not crawl; 4xx -> allow. |
| H8 | `crawl.js:18` | `DENY` misses state-changing GET verbs (`add`, `buy`, `purchase`, `checkout`, `confirm`, `verify`, `activate`, `accept`, `join`, `follow`, `vote`) and one-time token links (`?token=`, `?code=`, `/magic/`). Crawling such a link can consume a login or reset token. | Skip links whose query names match `SENSITIVE_PARAM`, plus those verbs. |
| H9 | `analyzers/session-verdict.js:264`; `secrets.js:205` | Only `passes[0]` is checked for "session looks logged out" (session-2..n never are). Own-credential fingerprints are indexed only for labels `/^session/` and `/^guest/`, so a session token seen on a crawl or rescan page (`crawl-N`, `crawl-N-guest`) becomes an "embedded" secret at full severity. | Explicit `pass.state` metadata (section 3, A1). |
| H10 | `pass.js:839-846` | The drain awaits `pending` twice and the unload hop once. Body fetches started by unload beacons after the last snapshot of `pending` are never awaited, and they are not counted as "unfinished". | Loop until `pending` stops growing or the deadline passes; count what was abandoned. |
| H11 | `sessions/store.js:149-156` | If the salt fails to decrypt (keychain reset), a new salt is written and still reported `stable:true`. Every secret-finding ID then changes, and the diff shows them all as new or resolved. | Return `{stable:false, rotated:true}` and show it in the report and the diff. |
| H12 | `renderer.js:36-43, 163-165` | Opt-ins (crawl, lazy chunks, metadata) persist in `settings.json` across launches: "off by default" becomes "on forever". The authorization checkbox stays ticked when the target host changes. | Reset per scan or on host change; per-host attestation. |

**S3 - smaller items:** `ipc.js:76` creates an orphan session record when the login window is already open. `lifecycle.js:84-129`: `RS_SMOKE_URL` works in packaged builds and auto-acknowledges authorization ("smoke runner"), so it should be gated on `TEST_MODE`. `crawl.js:44`: regex-based robots matching can be made polynomial by a hostile `Disallow: /*a*a*a...` rule; use a linear glob matcher. `decode.js:96`: the HTML-attribute regex is quadratic but bounded (76 ms per 20 KB). `cdp.js:83-88`: timeout timers are never cleared. `redactUrl` does not percent-encode kept values (`q=john smith`), so `&`/`#` inside values can corrupt the structure. `formats.js:77`: SARIF `informationUri` is a placeholder. `vendor/VENDOR.json` checksums are verified only by tests, not at load time.

**Suspected but refuted:** I suspected that Electron's `loadURL` rejects with `ERR_ABORTED` on client redirects (`pass.js:77`) and would mark navigation "failed". A real run of the `edge` fixture (meta refresh then JS redirect, `navprobe.js`) recorded `navigation: ok`, `reachable: true`, HTTP 200. Redirects that happen *during* load, before `did-finish-load`, remain untested.

### 2.2 Tests (run in this container, Node v22.23.5)

- `npm run test:unit`: 78 entries, **76 pass, 2 fail**. `test/unit/m11-crawl.test.js` and `test/unit/m8-posture.test.js` fail with "Cannot find module 'electron'". They import the pure `parseRobots`/`robotsAllows` (`engine/crawl.js:13`) and `parse` (`engine/metadata.js:10`), whose modules `require("electron")` at the top. CI passes only because `npm ci` installs Electron first. Fix: move the pure parsers into `src/engine/robots.js` and `src/engine/metadata-parse.js` (no Electron), or require Electron lazily inside `crawl()` and `fetchMetadata()`. Also add a CI job that runs the unit tests **without** `npm ci`, so the README promise ("no Electron needed") stays true.
- `npm ci` installed `electron@28.3.3`; the binary download through the proxy worked (`npm audit`: 2 high, covering electron and extract-zip).
- `npm run test:e2e` under `xvfb-run` (present at `/usr/bin/xvfb-run`; root, so the harness adds `--no-sandbox`): **14 files, 26 tests, 26 pass, 0 fail**, roughly 4-5 minutes. Caveat: the e2e suite does not assert navigation or reachability on redirect fixtures, or the absence of heading or link text in journals. The R1-R10 leaks pass the suite; the guard only knows secret shapes, so "guard hits = 0" does not mean "nothing sensitive".

### 2.3 Docs drift

- `README.md:96` "pure logic only (no Electron needed)" is false (see 2.2).
- `docs/IMPLEMENTATION_PLAN.md:3` still says "Status: DRAFT - awaiting your confirmation". Line 4 cites six reports including "06 architecture, outputs & testing"; `docs/research/` has 01-05 only.
- Plan line 179 promises "Per-frame DOMSnapshot with computed styles". No `DOMSnapshot` call exists in `src/`; visibility is computed by in-page isolated-world scripts (`textblocks.js`). Either build it (cost estimate in 2.5) or amend the plan.
- `main.js:14` lists the `src/report` renderers as "(txt, json)" but html, md, sarif and har exist. The plan's "Heavy work runs on a worker thread" holds only for body, text and map work (2.5).

### 2.4 Architecture review (fitness for ~15 graph-building decoders)

**Today:** `pass.js` emits CDP events and journals them -> 11 static collectors (pure reducers, `collectors/index.js:78`) -> `passEvidence()` flattens about 60 fields (`model/evidence.js:140-185`) -> `assembleBundle()` -> 8 analyzers in a fixed order (`analyzers/index.js:23-32`) -> `txt.js` model -> txt, html and md renderers. The good parts are worth keeping: redaction at ingest, a pure collector/analyzer core, replay from journals, findings with stable IDs and evidence refs, and the leak guard as a last line.

Coupling problems, worst first:
1. **No shared entity model.** `facts` is a bag merged by `Object.assign(facts, r.facts)` (`index.js:43`). A later analyzer can silently overwrite a key. Each analyzer invents its own identity for "endpoint", "host" or "script" (`derive.apiEndpoints`, `txt.js` epMap, `diff.template`, `static.js` epMap: four endpoint normalizers). Fifteen decoders that build one backend graph need one canonical ID scheme and one store.
2. **Pass role is a naming convention.** `/^session/`, `/^guest/`, `/^(crawl|leak)-/` appear in runner, paywall, secrets, summary, content-overlap and evidence. Crawl and rescan labels already break it (H9).
3. **`after` is documentation.** Order is hard-coded, nothing is topologically sorted or checked, and there is no declared input. So nothing can be cached, made incremental or parallelised.
4. **`toLegacyData`** (`evidence.js:268-314`) is rebuilt for every analyzer. It exposes a v1 shape (`auth`, `guest`, `network` = primary pass only), so analyzers written against it only ever see the primary pass (summary, auth-context).
5. **Rendering does analysis.** `txt.js` (763 lines) recomputes `payClassify`, endpoint maps and `buildSummary` (lines 133, 396-417, 681). That is H3's root cause, and every new decoder would need edits to `txt.js`.
6. **`pass.js` (871 lines) mixes eight concerns:** target attach/resume and routing, raw-value ingest hooks, body capture, in-page probe orchestration, Record Flow, frame scans, storage and cookie inventory, backstops and teardown. New capture (for example GraphQL operation capture or SW fetch-event tracing) would grow it further.
7. **Bundle shape:** `rs.bundle/1` checks structure only (`schema.js`), and `facts` has no schema. Each bundle carries every request of every pass, so with crawl (25+ passes) it reaches tens of MB. `listHistory` parses 50 of them on the main thread for every UI refresh (`ipc.js:38-52`).

### 2.5 Performance (2015 MacBook Air: i5-5250U, 2 cores / 4 threads, 8 GB)

Measured in this container (its CPU is unknown; assume the Air is ~2-3x slower single-threaded, unverified):

| Work | Thread | Measured here | Note |
|---|---|---|---|
| redact + guard + journal + 11 collectors per CDP event | **main** | 52-67 µs/event (`ingest-bench.js`: 100k events, 60 MB journal, 5.2 s) | A heavy page produces 20-60k events per pass (mostly `dataReceived`, C9), so ~3-10 s of main-thread CPU per pass on the Air. CDP dispatch and UI share this thread. |
| leak guard (`guardValue`, 75 patterns, keyword prefilter) | main + writers | 41 MB/s | Runs on every journal line, every `deepRedact` string and every output file. |
| journal close (`gzipSync`) | **main** | 393 ms per 60 MB | Up to 64 MB per pass: ~1 s blocking on the Air. Use async `zlib.gzip` or stream through `createGzip`. |
| JS body (tokenize + secrets + extractors + retire + 2 hashes) | worker (pool size 1) | ~3 MB/s (4.5 MB in 1.4 s) | 10 MB of JS per load is ~7-10 s of worker time on the Air. **Identical bodies are re-analyzed per load and per state**: no sha256 memo (`pass.js:293`, `tasks.js:214`). A 15 MB source map plus 5 MB of first-party tokenization can exceed the 30 s pool timeout (`context.js:47`, unverified). |
| HTML body (secrets + PII + shingles) | worker | 12 MB/s | fine |
| `URL_SECRET_HINT` | **main** | quadratic (P1) | |
| net log parse (`JSON.parse` of up to 15 MB) | **main** | not measured | Heap spike of roughly 5-8x the file size. |
| analyzers + 5 renderers + HAR per pass | **main** | not measured | Synchronous after the scan, so the UI freezes. |

Is the worker pool used where the plan claims? **Yes** for `op: body/text/blocks/sourcemap` (`pass.js:199, 293, 604, 776`; `sourcemaps.js:70`; `lazychunks.js:163`). **No** for ingest redaction, the guard, URL regexes, `computeTextOverlap`, analyzers, rendering, gzip, net-log parsing, retention and the history scan. Memory is fine: journals stream to disk; shingle sets are capped at 20k entries per set (but not disclosed, C4).

## 3. Capabilities to add (fixes and refactors, ranked by leverage)

**A0. Redaction hardening sprint (R1-R10, P1)** - effort M (~400 lines).
- *What it buys:* the foundation every decoder relies on. Today a decoder adding fields would inherit the same holes.
- *Algorithm:*
  - one `redactFreeText(s)` = URLs -> `redactUrl`, e-mail/phone/IBAN/card/SSN regexes -> `[PII:kind len]`, digit runs >= 6 -> `{n}`;
  - per-CDP-event **allowlists** replace `deepRedact` (an unknown field is dropped and counted in `rs.redact.unknownField{method,path}`, never passed through);
  - a `redactDomResult` allowlist (counts and shapes only);
  - blobstore admission rules (R4, R5);
  - a PII canary set for tests.
- *Confidence model:* n/a.
- *Test:* a "canary site" fixture that plants unique markers (e-mail, phone, article sentence, cookie value, `sk_live_` fake) in each channel (headings, link text, console, `Log` text, malformed `Set-Cookie`, JSONP, inline map, WS keys), plus an e2e step that greps **every** file under `userData` (gunzipped) for each marker. Zero hits required.
- *Risks:* over-redaction may hide endpoint shapes; keep path templates.

**A1. Explicit pass metadata + capture split** - effort M (~300 lines moved, ~150 new).
- `runPass(spec)` gets `spec.role = {state: "session"|"guest", sessionId, kind: "primary"|"compare"|"crawl"|"rescan"|"leak"|"record", page: templateId}`, journaled in `rs.pass.start` and copied into `bundle.passes[i].role`.
- Replace every label regex with `role.state`/`role.kind` (fixes H9).
- Split `pass.js` into:
  - `engine/targets.js` (attach, resume-first, routes; fixes C2),
  - `engine/ingest.js` (raw hooks -> redact -> journal),
  - `engine/bodies.js` (queue, drain loop, memo; fixes H10),
  - `engine/probes.js` (a registry of in-page probes `{id, world, when, source, reduce}`),
  - `engine/record.js`,
  - `engine/teardown.js` (`finally`; fixes P4).

**A2. Analyzer DAG with declared I/O + typed facts namespaces** - effort M (~250 lines).
- Registry entry: `{id, version, inputs: ["passes.requests", "facts.api-spec"], outputs: ["facts.authz"], scope: "pass"|"scan", run}`.
- At startup: topological sort, error on a cycle, a missing producer, or two producers for one output.
- `facts[outputKey]` is frozen once written. Analyzers receive a read-only view of only their declared inputs. That isolation is what later allows caching and workers.
- Delete `toLegacyData` once summary, auth-context and the renderers read facts. Renderers become templates over `facts`, plus section contributions declared by analyzers (`sections: [{id, part, order, render(facts)}]`). This shrinks `txt.js` to layout code and fixes H3 structurally.

**A3. Shared backend knowledge graph (`facts.graph`) as the v3 spine** - effort L (~600 lines).
- *Nodes:*
  - `Host{reg, host}`, `Origin`, `Service{guess}`,
  - `Endpoint{method, hostTemplate, pathTemplate}` with ID `ep:` + sha1(method|host|template),
  - `Operation{graphqlName|rpcMethod}`, `Schema{shapeHash}`, `Field{path, type}`,
  - `Entity{name}`, `AuthScheme`, `Cookie{name, domain}`, `StorageKey`, `Script{sha256}`, `Plan`, `FlowState`.
- *Edges:* `calls(Script->Endpoint)`, `returns(Endpoint->Schema)`, `has(Schema->Field)`, `refersTo(Field->Entity)`, `authBy(Endpoint->AuthScheme)`, `sets(Endpoint->Cookie)`, `servedBy(Endpoint->Host)`, `transitions(FlowState->FlowState)`.
- *Every node and edge carries:* `ev: [EvidenceRef]`, `by: "analyzer@ver"`, `conf: confirmed|inferred|unknown|contradicted`, `firstSeen`/`lastSeen` scan IDs.
- *Merge rule:*
  - same ID -> union of evidence;
  - confidence = max over independent evidence classes (direct observation > code reference > naming);
  - CONTRADICTED when two decoders assert incompatible values for one attribute; keep both, with evidence.
- *Storage:* adjacency arrays in `bundle.graph` (`nodes[]`, `edges[]`), plus `graph.json.gz` per scan for history diffs (node/edge set diff = "backend changed").
- *Single normalizer:* replace the four endpoint normalizers with `model/ids.js` (`templatePath`: numeric/uuid/hex/redacted -> `{n}`/`{uuid}`/`{hex}`/`{r}`; hosts lower-cased; registrable domain from the PSL).

**A4. Bundle `rs.bundle/2` and history shards** - effort M (~250 lines).
- `bundle.json` = scan metadata + coverage ledger + findings + graph + small facts.
- Per-pass evidence moves to `passes/<label>/evidence.json.gz`.
- New `summary.json` (what `listHistory` needs: ~2 KB).
- `schema: "rs.bundle/2"` with `facts` keyed by `analyzerId@major`, a JSON Schema per namespace in `docs/schema/`, and `migrate1to2()` for old scans and baselines (diff must work across versions).
- Validation in tests: every fact namespace must validate.

**A5. Performance pass** - effort M (~300 lines).
- (a) sha256 memo for body and JS analysis within a scan (key = sha256 + kind + salt id); expected 2-4x less worker time with 2 loads x 2 states.
- (b) pool size `min(2, cpus-1)`, with priorities: capture-path tasks before deferred deep work.
- (c) async gzip.
- (d) move the analyzer DAG + renderers to a worker that reads shards from disk (the main process only sends the scan dir path; avoids a structured clone of tens of MB).
- (e) stop journaling `dataReceived` (C9).
- (f) `guardValue` once per output file instead of per line + per field (keep per-line for journals; skip `deepRedact`'s per-string guard when the line guard follows).
- (g) net log: stream-parse or drop it.
- Budget target on the Air: main-thread CPU per CDP event < 40 µs; UI never blocked > 100 ms.

**A6. Coverage ledger (caps, drops, late events, unknown fields)** - effort S (~150 lines).
- One structure per pass: `{caps: [{name, limit, used, dropped}], late: n, unknownFields: [...], bodies: {...}}`.
- `coverage.js` turns every non-zero entry into an `unknown` finding.
- The H1 downgrade logic reads it. "Complete coverage" becomes a computable predicate that other decoders can use to decide CONFIRMED vs INFERRED.

**A7. Tool-request ledger** - effort S (~80 lines). Every tool-made request is recorded before it is sent, with `credentialMode: none|session`, `redirected: host`, `bytes` and `abortedAtCap` (fixes H4-H6). The report lists them all.

**A8. UI for a graph-backed report** - effort L (~800 lines, still vanilla JS).
- Load `summary.json`, then the graph shards over IPC in pages (never the whole bundle).
- Views: findings table (filter by confidence/severity), entity and endpoint explorer (lists + an adjacency drill-down; avoid a force layout on the old GPU), and an evidence pane that resolves `evt` refs by reading only redacted journal lines (new IPC `read-evidence {scanId, pass, seq}`, validated).
- History timeline of graph diffs. Keep the strict CSP; use `textContent` only (already the pattern in `renderer.js`).

## 4. Moonshots

1. **Formal redaction proof by taint typing.**
- Wrap every raw CDP string in a `Raw` box at the `CdpMux` boundary. Only the redaction module has `unwrap()`. `JSON.stringify` of a `Raw` throws.
- The journal, blobstore and renderers accept only plain strings.
- *Feasibility:* high for JS (a boxed class + an ESLint-free runtime check in tests); ~2 days.
- *MVV:* box only `params.request.url`, header values and free-text fields; run the e2e suite with the throw enabled.
2. **Differential replay as a regression oracle.**
- Every analyzer change replays the last N stored scans (journals are redacted, so they are safe to keep) and diffs the graphs. Decoders are judged on stability (same input -> same graph) and on provenance churn.
- *MVV:* `tools/replay.js --diff-graph old.json`.
3. **Confidence calibration from fixture ground truth.**
- Every fixture site ships a `truth.json` (endpoints, entities, auth model, plan rules).
- A calibration script computes precision and recall per decoder and per confidence label. The report shows "CONFIRMED claims of decoder X were right 98% of the time on the fixture corpus".
- *Feasibility:* medium. It needs about 10 richer fixtures.

## 5. Prior art

| Tool / paper | License | What to borrow / how ours is better | URL |
|---|---|---|---|
| Puppeteer target/frame management | Apache-2.0 | Resume-first attach, OOPIF frame ownership (C2, C5); ours keeps the journal + redaction | https://github.com/puppeteer/puppeteer |
| Playwright tracing (`trace.zip`) | Apache-2.0 | Sharded, lazily loaded trace viewer; resource dedup by sha1 (A4, A5); ours is redacted at ingest | https://playwright.dev/docs/trace-viewer |
| Chrome HAR sanitizer (Google) | Apache-2.0 | Allowlist-based header/cookie scrubbing (A0) | https://github.com/google/har-sanitizer |
| gitleaks / Nosey Parker | MIT / Apache-2.0 | Masking conventions: prefix-only for structured tokens (R8) | https://github.com/gitleaks/gitleaks |
| RFC 9309 (robots) | IETF | 5xx -> complete disallow; linear matching (H7) | https://www.rfc-editor.org/rfc/rfc9309 |
| Electron release / OS support notes | MIT | Electron 43 = Chromium 150 = last for macOS 12; Electron 44 drops it | https://electronjs.org/blog/electron-44-0 |
| Chrome 150 last on Monterey | - | Upgrade deadline context | https://9to5mac.com/2026/01/12/google-chrome-151-to-drop-support-for-macos-12-monterey/ |

## 6. Must NOT do

- Do not "fix" coverage gaps by fetching what the page did not fetch (for example re-requesting failed bodies or guest XHRs). That breaks observe-only; mark them NOT DETERMINED instead.
- Do not keep raw net logs, screenshots or text "temporarily" in the scan directory. Anything raw goes to a 0600 temp location, is swept at startup, or is never written.
- Do not fix H1 by lowering thresholds. CONFIRMED needs positive evidence plus complete coverage.
- Do not move redaction later in the pipeline to make the analyzers simpler. Workers may see raw bodies only inside `tasks.js`; anything they return stays masked.
- Do not upgrade Electron past 43.x without a decision about macOS 12 users (USER DECISION 1).
- Do not let the `Raw`/allowlist refactor silently drop evidence: count unknown fields (A6).

## 7. Tests & fixtures

- **Canary fixture** (`test/fixtures/sites/canary.js`): unique markers in headings, link text, title, console, `Log` network errors, a malformed `Set-Cookie`, JSONP, `config.js`, an inline source map containing a fake key, WS e-mail keys, a short-email path, `user_id` and `lat`/`lon` params. The e2e test greps every file under `userData` after gunzip, and `report.*`, `har/*`, `diff.json`, `findings.sarif`. Expect **0** marker hits (covers R1-R10).
- **Main-thread budget test:** feed a 400 KB data: URL `requestWillBeSent` through the ingest path in a unit test. Assert < 20 ms (P1). Add a micro-benchmark gate: `ingest-bench` < 80 µs/event on the CI runner.
- **POST count:** fixture POST with 8 headers. Assert exactly one `rs.postData` per requestId (C1).
- **Teardown:** an `RS_FAULT=throw-in-pass` fault. Assert no BrowserWindow remains, `ses.webRequest` listeners are removed, and the journal is closed (P4). ENOSPC simulation: journal into a read-only directory, expecting a coverage finding instead of a crash (P3).
- **Caps:** fixture with 700 storage writes. Assert the coverage finding "writes capped at 500 (200 dropped)" (C4).
- **Honesty:** a guest pass with `maxBodiesPerPass: 1` on a client-side-gated fixture. Assert C4/C5 become INFERRED with the reason "coverage incomplete" (H1). Also a backstop-only endpoint annotation (H3) and a failing source-map fetch listed as a tool request (H4).
- **robots:** a fixture returning 503 for robots.txt. Assert crawl pages = 0 and the reason is disclosed (H7).
- **Unit without Electron:** a CI job running `node test/run.js unit` with no `node_modules`.
- **Replay equality:** an existing live-vs-replay report test, extended to assert equal bundles when the journal is truncated (C3/C4 disclose the difference).

## 8. User decisions

1. **Electron upgrade** (recommended: **yes, now, to 43.x**). 43.x (Chromium 150, Node 24) fixes the listed advisories and still runs on macOS 12. Electron 44+ needs macOS 13, so the 2015 Air on Monterey can never move past 43, and 43 leaves Electron's 3-major support window when 46 ships (2027, unverified). Alternatives: OpenCore Legacy Patcher to run macOS 13+ on the Air, or accept an unpatched engine with a report banner.
2. **Screenshots** (recommended: off by default; when on, blurred and 160 px wide). Today they can show headlines and user names.
3. **ID / enum / example policy** (recommended):
   - numbers of 4 digits or fewer may be kept raw;
   - IDs become a keyed HMAC plus shape (`int:9`, `uuid`);
   - enums are kept raw only when they match an allowlist (plan, tier, status, currency, ISO country);
   - e-mails, names, phones and geo coordinates are never kept;
   - h1 or title text is opt-in per scan, printed but not journaled.
4. **Credentialed tool requests** (recommended: source maps cookie-less by default, with an explicit opt-in "fetch maps with session").
5. **Net log** (recommended: drop it; the webRequest backstop plus CDP already reconcile coverage, and the raw file is a crash-time leak).
6. **Schema break to `rs.bundle/2`** (recommended: yes, with `migrate1to2` so baselines keep diffing).

## 9. Verification log

Verified by running code (scripts in `/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/audit/`):
- `redos1.js`: P1 timings; `decode.js:96` quadratic but bounded.
- `pii1.js`: R1 (`rawCookieLine` verbatim), R2 (raw URL and e-mail in `Log` text), R8 (mask heads; phone, SSN and lowercase names kept in contexts), R9 (short-email path, `user_id`, `lat`/`lon`, numeric IDs kept; `valueShape("15551234567")` = number).
- `blob1.js`: R4 (secret recoverable from the stored blob), R5 (JSONP with an e-mail stored); guard throughput 41 MB/s; 75 guard patterns.
- `ingest-bench.js`: 52-67 µs/event, 100k events -> 60.6 MB journal, gzipSync 393 ms.
- `js-bench.js`: JS ~3 MB/s, HTML ~12 MB/s in `runTask`.
- `navprobe.js`: a real Electron run on the redirect fixture refuted the `loadURL` ERR_ABORTED suspicion for post-load redirects.
- `npm run test:unit`: 76/78. `npm ci` + `npm run test:e2e` under xvfb: 26/26 tests in 14 files. `npm audit`: 45 Electron advisories (list printed from `npm audit --json`). Vendored file sha256 values match `VENDOR.json`.

Verified by reading code (exact lines cited): R3, R6, R7 (the legibility claim is reasoning; the images were not inspected), R10, P2-P4, C1-C4, C6-C9, H1-H12, the docs drift, and the worker-pool usage map.

Unverified:
- OOPIF duplicate frame scans (C5);
- the 2015 Air slowdown factor;
- the pool timeout on large maps;
- Electron 43's end-of-support date;
- `loadURL` behaviour for redirects during load;
- whether Chromium auto-attaches service workers via page-level `setAutoAttach` in this Electron build.
