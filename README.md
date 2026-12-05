# Reverse Scanner

Electron desktop app that **maps paywalls and access gates**. Paste one URL
behind a paywall and it explains the gate completely, in plain words, with
evidence for every statement:

- **what is gated** and **who may pass**;
- **which decision lets them pass, and where it is made** (the site's server,
  your browser, or only the page design);
- **what the browser receives and what you see**, and **when the wall
  appears** (first visit, after N articles, when credits run out, on a
  feature);
- **how access comes back** through the site's own paid path (mapped, never
  used);
- **what might be hidden** (requests named in the site's code but never made)
  and **what could not be checked, and why**.

It observes only. It never bypasses a wall, never changes, replays or
guesses a request, never solves a bot check, never submits a form and never
buys anything. Use it only on sites you are allowed to test.

## How to use it (no settings)

1. **Save a login (once per site).** Paste the site's login page into the box
   and press Enter. A normal browser window opens there: log in as you always
   do (two-step codes, single sign-on and "I'm not a robot" checks are yours to
   solve). Come back to the app and press Enter. The app checks that you are
   logged in ("Saved: you're logged in on example.com"; if it can't tell, it
   asks "We couldn't confirm you're logged in. Save anyway?"), stores the
   login encrypted in the OS keychain and names it after the site. Save a free
   and a paid account and both are compared.
2. **Map a page.** Paste the page with the paywall (an article, product,
   feature or checkout page) and press Enter. The app picks the saved logins
   of that site on its own, always adds the guest view, asks once whether you
   are allowed to test the site (remembered for 90 days, covers the extra
   checks), and runs to a finished answer.

3. **Download results.** One click saves the all-in-one results file to your
   Downloads folder (`<site>-paywall-map-<date>.html`, shown in Finder): the
   answer, the paywall flow page by page, every paywall endpoint with its
   status, the coverage numbers, the full report with its evidence index and
   the data, embedded. It opens in any browser, offline; no script runs in it.
   Every recent report has the same button.

Expired logins are flagged with one action, "Log in again". A site without a
saved login is mapped as a guest, with the suggestion to add one. Progress is
shown in seven plain stages (loading the page, checking who you are, watching
the content requests, finding the access decision, comparing guest and your
account, looking for hidden endpoints, preparing your report). Cookie and
token values are never shown, exported or written anywhere.

## The answer

The answer card (in the app and at the top of every report) answers eight
questions, each labelled **Confirmed** (two independent signs, at least one
seen directly), **Likely** (one sign, or indirect signs) or **Not determined**
(the reason is given, and what would settle it).

Every gate gets a **type** - metered article, usage/quota, credit, AI
model-access, plan-feature, seat, workspace-role, trial-expiry or API-quota
wall, or **login required** when a guest is sent to the login page - and an
**enforcement verdict**:

| Verdict | Meaning |
|---|---|
| UI-only | the content reached the browser; the wall is only presentation |
| Client-side entitlement | the browser decides from data it already holds (a plan flag, a local counter) |
| Server-issued decision | the server sends a yes / no / how-many-left answer that the page enforces |
| Server-side denial | the server withholds the content itself (refusal, teaser, empty or truncated answer) |
| Variance, not a gate | the difference follows an experiment, region or cache, not who you are |
| Risk control | bot protection, CAPTCHA or rate limiting - reported on its own, never as the paywall |

The report then reconstructs the gate's **lifecycle** in eight stages, each
with evidence or "not seen": entry, identity, request, decision (what
produced it and where, its inputs and outputs as field names - never values),
outcome, wall UI (and its timing relative to the decision), upgrade path
(mapped from what the page shows and calls; never executed) and restored
access (what changes for an entitled login). Everything technical follows
under "Expert detail" with a glossary.

**The paywall flow.** For each saved login and the guest: the page opened,
its redirects and where it ended (the upgrade page, the login page, ...),
then every upgrade, plan, pricing, billing and checkout page the pages link
to, page by page, with the paywall requests each page made, and where the
flow continues on another domain (a payment provider's hosted checkout:
recorded, never opened). Then **every paywall endpoint**: called (by whom, on
which page, with which answer), named only in the site's code (listed, never
called), or a payment provider's (integration facts only), each with why it
counts. An upgrade or pricing page is reported as the upgrade path itself, not
as content behind a wall.

**How much it covered**, in numbers: the site's code files read of all found
(by host, plus code loaded later and source maps), upgrade pages visited of
all linked and why the rest were not, paywall endpoints called and code-only,
limits that were reached, and an upper bound of what may still be missing
("up to 12 code files we could not read may name more requests").

## What a scan does on its own

The app always runs its deepest safe plan and adapts to what it sees
(`src/engine/adaptive.js`):

- the guest view plus every saved login of the site; full capture, all
  decoders, bundle and source-map analysis, WebSocket / EventSource capture,
  screenshots of guest pages only;
- as a guest it keeps loading until the wall appears and stays, while a view
  counter moves, or until a wall that comes and goes shows its pattern
  (variance); if reloads never move the meter, it reads up to 8 other
  articles of the same site (robots.txt honoured) to find the limit and its
  reset rule; at most 12 loads;
- each saved login gets 2 loads; one that looks logged out is reported as
  expired;
- 429 / 5xx: it waits the site's Retry-After once (at most 30 s), then stops;
- a bot challenge stops the whole scan and is reported as risk control; a
  check shown to the load that announces Google's crawler is reported as
  "the site checks crawlers (expected)";
- the site's own code is read completely, also when it comes from a
  separate asset domain (detected: most of the page's scripts come from it;
  public CDNs and vendors never count), each file once per scan, with its
  lazily loaded files and source maps; nothing on that domain is ever called;
- the upgrade path is followed: from the page each state ended on, the
  upgrade, plan-variant, pricing, billing, checkout and subscription pages the
  pages link to are visited as that state (page visits only, robots.txt, at
  most 15 per state and 40 in all, two links deep, two seconds apart). Links
  that act - buy, pay, confirm, start a trial, cancel, delete, log out - are
  never followed, and the charge guard is on for every page;
- with the per-site authorization it also runs, and lists in the report:
  a load with JavaScript off, a load announcing Google's crawler (to detect
  content served to crawlers but not to readers), the page's own AMP / print
  / feed versions, the site's lazily loaded code files, robots.txt and public
  well-known files.

## Under the hood: the backend decoder (v3, now under "Expert detail")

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

See "How to use it" above. Internals stay reachable for tests through
environment variables only (test mode, `RS_TEST=1`): `RS_SMOKE_URL` runs one
headless scan, `RS_SMOKE_PROFILE=auto` the automatic plan,
`RS_SMOKE_SITE_CHECKS=1` the per-site checks, `RS_SMOKE_LOADS` pins the
load count, `RS_CAPS_JSON` overrides capture limits, `RS_SEED_STATE` seeds
saved logins, `RS_UX_PROBE=1` drives the whole UI flow.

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

Extra checks (automatic once the site is authorized; every one is listed in
the report with its outcome): public metadata files of the target origin
(robots.txt, security.txt, OpenID configuration and other well-known files;
GET only, cookie-less), the lazy JS chunks / build manifests the page's own
bundles reference (same site, cookie-less, max 150 files), and leak channels:
a load with JavaScript disabled, a load declaring a crawler user agent, and the
page's own advertised alternates (AMP / feed / print). They record counts
only. The meter probe reads other articles of the same site only through
links on the page (same path shape, robots.txt honoured, never logout /
delete / buy-style links). The broader bounded crawl (25 pages, depth 2)
remains in the engine for tests (`RS_SMOKE_CRAWL=1`); the app does not use it.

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

Record Flow (offered by the report as the next step when page loads alone
cannot show how access comes back): a visible window opens at the page, with
the site's saved login; you click through pricing, checkout and account
pages yourself (the tool never clicks or types). Every navigation is a step;
popups are adopted; 30-minute cap. The charge guard is always on: it cancels
payment confirmations at known payment providers (Stripe confirm / charges,
PayPal capture, Adyen payments, ...) via `session.webRequest`, and the report
lists every blocked request. Nothing is ever bought or started.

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

The gate bench (`npm run bench`, fixtures `test/fixtures/sites/bench-gate-*.js`)
runs 24 scenarios on the app's automatic plan - metered news (per view, per
distinct article, client-side), client-side-only and server-side walls,
freemium credits, AI model access, seats and workspace roles, trial expiry,
API quota and in-app usage, experiment variance, bot challenge and rate
limiting - each with named free / paid logins and planted values. The ratchet
(`test/bench/thresholds.json`, `gate.*`) requires enforcement-verdict accuracy
of at least 0.95 per gate type, no wrong CONFIRMED label and no planted value in
any output. `test/e2e/m5-ux.test.js` drives the real window through the whole
flow (paste the login URL, log in inside the window, Enter, paste the paywall
URL, Enter) with no other input.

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
cookies compared with the pinned baseline (pinned through the history API) or
else the previous scan; payment-page changes are tagged for PCI DSS 11.6.1.
Every finding cites numbered evidence (E1...En, appendix of each report).
Retention keeps the last 10 scans per target and at most 2 GB (pinned
baselines are never removed).

## Design documents

- `docs/V3_PLAN.md` – the v3 plan; its last section is the paywall-mapping
  refocus (decisions D17-D21, milestones and measured results)
- `docs/IMPLEMENTATION_PLAN.md` – the v2 plan (milestones M0–M11)
- `docs/research/` – the research the plan is based on
