# Reverse Scanner

Electron desktop tool for **authorized, observe-only** analysis of a website's
paywall: page structure, network and API endpoints, payment/billing flow,
security posture and exposed secrets (always redacted). Every finding is backed
by captured evidence; nothing is guessed, fuzzed or bypassed.

Use it only on sites you are authorized to test.

## Magic Backend Decoder (v3)

From what a browser observes while you use a site, the decoder reconstructs
how its backend works, and says how sure it is of every statement
(CONFIRMED, INFERRED, CONTRADICTED or NOT DETERMINED, with evidence):

- **Part 0, "Decoded backend"**: a cited summary at the top of every report,
  a trust table (labels per claim family and the measured bench precision),
  and *what to observe next* to answer the open questions (the tool never
  clicks or requests on its own).
- **API contract**: operations with schema-gated path templates, request and
  response schemas per status, auth and its enforcement, pagination, rate
  limits, error envelopes; operations referenced only in client code (from
  an AST of the scripts) are listed as INFERRED and never requested.
- **Protocols**: GraphQL (operations and a partial SDL), real-time framings
  (Socket.IO, graphql-ws, Phoenix / Supabase, SignalR, STOMP, MQTT, SSE...),
  PostgREST, tRPC, JSON-RPC, Firestore, React Server Components, AI streams.
- **Data model**: entities, foreign keys and cardinality, ID formats
  (snowflakes, UUIDv7, ULID, vendor prefixes...) with creation months only
  under the publication policy, DB / ORM fingerprints.
- **Infrastructure**: CDN / edge and POPs, provider ranges, tech stack (two
  independent signal classes for CONFIRMED), service boundaries.
- **Access**: an authorization matrix per operation and state with gate types
  (public, personalized, login, plan / role, server redaction, client-side
  only, inconsistent), bot-management / WAF / CAPTCHA / rate-limit posture,
  and multi-session Record Flow aligned step by step.
- **Binary protocols and modules**: gRPC-web / Connect / `application/x-protobuf`
  bodies decoded to wire schemas (field numbers, wire types, nesting,
  streaming; field names never travel on the wire), and WebAssembly modules
  parsed for their JS interface, memory, toolchain (wasm-bindgen, Emscripten,
  Go, TinyGo, AssemblyScript, WASI, .NET), languages and embedded libraries.
- **Outputs**: `atlas.html` (an offline, CSP-locked explorer with an "Ask"
  box answering questions deterministically), OpenAPI 3.1, `.d.ts`, Postman,
  AsyncAPI 3.0, GraphQL SDL, a partial `.proto`, Mermaid ERD and DBML,
  CycloneDX 1.7 (libraries, WebAssembly modules + third-party services), the
  knowledge graph, a change radar against the previous scan, and a disclosure
  draft the tool never sends.

Opt-in digital twin: `npm run twin -- <scanDir>` serves the decoded API on
127.0.0.1 with synthesized responses only (it never contacts the real site),
so a client can be built or tested against the reconstruction.

Everything stays value-free: shapes, types, templates and counts, never the
observed values. Third-party APIs keep integration facts only. The Decoder
Bench (`npm run bench`) scores every decoder against fixtures with ground
truth; CI fails when a score drops below `test/bench/thresholds.json`.
A weekly Docker bench (`.github/workflows/docker-bench.yml`, also on
demand) scans pinned local copies of Swagger Petstore, VAmPI, OWASP Juice
Shop, DVGA and crAPI through a tap proxy that records what the browser
exercised; a test-only operator script under `test/` clicks for the person
recording (`node test/bench/docker/run.js`, Docker required).

## Run

```sh
npm install   # Node >= 22.12; Electron 43 downloads its binary on first use
npm start
```

The browser engine is Electron 43 (Chromium 150), the last line that runs on
macOS 12 Monterey. Its security support ends on 2027-01-05; from then on every
report carries an "unpatched engine" warning until the app moves to a newer
engine (Electron 45+ needs macOS 13 or Linux; see `docs/V3_PLAN.md`, D1).
Each report lists the engine and which optional capture features it supports.

1. **Sessions** – create a named session (free / subscriber / custom), log in
   manually in the window that opens, press Enter to save. Each session has its
   own persistent browser profile; scans run inside it (cookies, storage,
   IndexedDB and service workers exactly as after login). An encrypted export
   (Electron `safeStorage`, i.e. the macOS Keychain) is the fallback. Without
   OS encryption, sessions are kept in memory only.
2. **Scan** – enter the paywalled URL, tick "I am authorized to test <host>"
   (required), press Start, then download the report.

Paywall analysis (report section 4) gives eight claims (C1-C8: paywall present,
vendor, mechanic, enforcement location, leak, structured-data consistency,
caching risk, crawler cloaking), each CONFIRMED / INFERRED / UNKNOWN /
CONTRADICTED with its evidence. Text is compared across states with per-run
keyed hashes of 8-word shingles held in memory only: no article text is ever
written to disk. Without a logged-in subscriber session, leak claims stop at
INFERRED.

Secrets and JavaScript static analysis: ~140 provider rules behind one keyword
prefilter, scored (offline checksums such as GitHub's CRC32, entropy and
placeholder gates, known public examples, test/live mode, public-by-design
keys), bounded decoding of obfuscated values (escapes, gated base64, string
joins, fromCharCode), an offline JWT analyzer, AWS account-ID derivation with
honeytoken labelling, and provenance (the operator's own session credential vs.
embedded vs. third-party). One tokenizer pass per script feeds the extractors:
endpoints, GraphQL operations, client routes, public env keys, feature flags,
internal hosts, cloud buckets, masked e-mails, developer comments, debug
builds, admin routes, client-side access checks and library versions, matched
against a pinned retire.js database (`vendor/retire/`, date shown in the
report). Source maps (up to 30 / 75 MB) yield a first-party tree, package
versions and developer paths (masked).

Security posture, payment and privacy (report Part II, sections 19-32): TLS
facts, a header matrix with a csp-evaluator-style CSP breakdown, HSTS /
framing / nosniff / referrer / isolation headers, disclosure headers, caching
of authenticated responses, a cookie table with ASVS rules, tokens in storage
and URLs, CSRF signals, OAuth/OIDC shape, CORS, the script inventory with SRI
and served-byte hashes (PCI DSS 6.4.3 / 11.6.1 support tables and a baseline),
tag managers / session replay / third-party listeners on sensitive inputs,
payment provider detection with SAQ inference (always labelled as inference),
client-supplied amounts and off-site redirect parameters (candidates, never
tested), guest-vs-session access differences, PII counts, error disclosure,
consent / trackers / Consent Mode / PII in pixels. Two scores are never
merged: a header grade compatible with the legacy Mozilla Observatory table,
and a risk rating over all findings. A "NOT TESTED" list states every active
check that is deliberately out of scope.

Opt-in checks (off by default, under "Opt-in checks"): a bounded crawl
(breadth-first over the pages' own links, same host as the authorized target,
25 pages, depth 2, robots.txt honoured, at least 2 s between pages, GET links
only, forms never submitted, logout / delete / cancel / unsubscribe-style
links never followed, one page per path template; the most interesting pages
are re-scanned in the other session states), public metadata files
of the target origin (robots.txt, security.txt, OpenID configuration and other
well-known files; GET only, cookie-less), fetching the lazy JS
chunks / build manifests the page's own bundles reference (same site,
cookie-less, max 150 files), and leak channels - a load
with JavaScript disabled, a load declaring a crawler user agent, and the page's
own advertised alternates (AMP / feed / print). They need a separate per-site
authorization tick, record counts only, and every extra request is listed in
the report. Opt-ins are per scan: they are never saved, so every launch starts
with all of them off, and the authorization ticks clear when the target host
changes.

Requests the scanner makes itself (robots.txt, metadata files, source maps,
lazy chunks) go through one gateway: listed before they are sent (so failures
are listed too), cookie-less unless the operator opts in ("fetch source maps
with session"), redirects followed only to in-scope hosts, downloads aborted
at their cap. robots.txt answering 5xx or unreachable means the crawl stops
(RFC 9309).

Privacy at rest: response bodies are never stored except scrubbed code
(JavaScript / CSS without inline source maps; JSONP, bodies with personal data
and private session responses are not stored). Unkeyed SHA-256 / SRI hashes are
kept for code only; every other body gets a keyed HMAC. URLs are redacted with
typed tags (`[REDACTED:email:len=9]`, `[REDACTED:uuid-v1:len=36]`, ...), free
text (console, browser log, dialogs, issue details) goes through one redactor,
and session passes keep no page text and take no screenshots by default. A
write-time guard masks secret-shaped values and personal data (e-mail, card,
IBAN, phone) in every output and reports each hit as a redaction bug. The
Chromium net log is off by default.

Record Flow (third card in the UI): a visible window opens in the first
selected session at the start URL; you click through pricing, checkout and
account pages yourself (the tool never clicks or types). Every navigation is
a step; Mark step, Snapshot now and Stop & analyze are in the main window;
popups are adopted; 30-minute cap. The charge guard (on by default, can be
turned off per recording) cancels payment confirmations at known payment
providers (Stripe confirm / charges, PayPal capture, Adyen payments, ...) via
`session.webRequest`, and the report lists every blocked request.

Security: every renderer is sandboxed, the UI is served from `app://ui/`,
scan windows deny popups, permissions and downloads (each is recorded as
evidence), and the structural DOM scan runs in an isolated JavaScript world so
the page cannot falsify it.

## Tests

```sh
npm test            # unit + end-to-end
npm run test:unit   # pure logic only (Electron is blocked: test/lib/no-electron.js)
RS_COVERAGE=1 node test/run.js unit   # with the coverage gate (test/coverage.json, Node >= 22.8)
npm run test:e2e    # real Electron against local fixture sites
```

End-to-end tests launch the real app against a local, zero-dependency fixture
server (`test/fixtures/`). Fixture hostnames such as `news.rsfix.test` and
`pay.rspay.test` resolve to 127.0.0.1 in test mode only. On Linux without a
display the tests run under `xvfb-run`. Each run uses a throwaway userData
directory, so tests never touch a real saved session.

Golden files live in `test/golden/`; regenerate with `RS_UPDATE=1 npm test` and
review the diff. In CI (`CI` set) a missing golden fails, and `RS_REQUIRE_E2E=1`
turns an unavailable e2e environment into a failure instead of a skip.

The canary sweep (`test/e2e/canary-sweep.test.js`) plants unique fake personal
data and secrets in every channel of a fixture account page and proves none of
them appears, in any of 12 encodings, in any file the scanner writes.

Every scan writes a per-scan directory under `<userData>/reverse-scanner/scans/`
containing `report.txt`, `bundle.json` (versioned evidence + findings) and
redacted, gzipped event journals (`scan.ndjson.gz`, `passes/<pass>/events.ndjson.gz`).
`node tools/replay.js <scanDir>` rebuilds the bundle and report offline from the
journals alone. Smoke runs print `[smoke] scanDir=...`.

Each scan directory also holds `report.html` (offline, every value escaped,
locked down by its own hash-based CSP, collapsible sections and a filterable
findings table), `report.md` (summary), `findings.sarif` (SARIF 2.1.0),
`har/<state>.har` (HAR 1.2, values redacted, no bodies) and, from the second
scan of a target on, `diff.json`: findings new / resolved / persisting,
endpoint templates, scripts and their hashes, security headers / CSP and
cookies compared with the pinned baseline (History -> "Pin as baseline") or
else the previous scan; payment-page changes are tagged for PCI DSS 11.6.1.
Every finding cites numbered evidence (E1...En, appendix of each report).
Retention keeps the last 10 scans per target and at most 2 GB (pinned
baselines are never removed).

## Design documents

- `docs/IMPLEMENTATION_PLAN.md` – the v2 plan (milestones M0–M11)
- `docs/research/` – the research the plan is based on
