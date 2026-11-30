# Reverse Scanner v2 — Implementation Plan

Status: IMPLEMENTED (M0–M11, commits 0a60d37..df913a2). Superseded by the v3 plan (`docs/V3_PLAN.md`).
Based on five research reports (saved next to this file in `research/`):
01 gap audit · 02 capture engine (CDP/Electron 28) · 03 paywall detection · 04 secrets & JS static analysis · 05 security posture, payment & privacy. (A sixth report on architecture, outputs and testing was planned but not written; its topics are covered by `research/v3/`.)

---

## 0. Ground rules (kept from v1, made enforceable)

1. **Observe-only by default.** No fuzzing, no endpoint guessing, no brute force, no form submission, no tampering, no bypass. Anything that sends a request the page itself did not make is an explicit opt-in, listed in the report.
2. **Evidence or "NOT DETERMINED".** Every finding cites evidence IDs (request, event, body hash, screenshot). If a collector failed, timed out or was skipped, the report says so. It never prints "none found" for something it could not check.
3. **Nothing sensitive at rest.** Raw secret values, cookie and token values, and article text are never written to disk or put in a report. What gets stored instead: masks, keyed fingerprints (HMAC), lengths, counts and hashes. A leak guard scans every output file, and the test suite fails if any planted fake secret appears.
4. **Runs on a 2015 MacBook Air.** Three profiles (quick, standard, deep). Heavy work runs on a worker thread. Every cap is disclosed in the report.
5. **Zero runtime npm dependencies.** A few pinned, checksummed data files are vendored:
   - Public Suffix List (MPL-2.0)
   - retire.js vulnerable-library DB (Apache-2.0), with its date shown in the report
   - trimmed gitleaks stopwords (MIT)

   trufflehog is AGPL, so only regex facts are reused from it, never its code.

---

## 1. Milestones

Each milestone ships on its own with all tests green, and gets its own commit.

### M0 — Safety net (S, ~600 lines)
- **Test runner.** `node:test` runner (`test/run.js`), working on Node 18 (Electron's runtime) and Node 22.
- **Fixture server.** Zero-dependency HTTP/HTTPS server. Multiple hostnames (`news.rsfix.test`, `pay.rspay.test`, …) are mapped to 127.0.0.1 in test mode only, so iframes are genuinely cross-origin.
- **End-to-end harness.** Runs real Electron under `xvfb-run` with an isolated userData directory. This also fixes the smoke test overwriting your real session file.
- **Golden snapshot** of today's .txt report.
- **CI workflow.** GitHub Actions: unit tests on Node 18 and 22, end-to-end tests on Ubuntu under xvfb.
- **Research reports** committed under `docs/research/`.
- **Probe.** Check whether hidden scan windows report `visibilityState: hidden` or throttle rendering. The answer decides between hidden windows and windows shown offscreen. Some paywalls only fire on visible pages.
- Verified: Electron 28.3.3 can be downloaded in this container, so end-to-end tests can run here.

### M1 — Critical correctness & redaction fixes on the current code (M, ~800 lines)
**Redaction leaks.**
- Request bodies are only parsed into "keys" for form and JSON content types. Today a token sent as a body ending in "==" is printed whole.
- The context scrubber no longer leaks neighbouring secrets.
- One `redactUrl()` is applied to redirect chains, final URLs, iframe src and form actions. Today OAuth codes and magic-link tokens print raw.
- The 240-character text sample is removed. Storage values are reduced to name, length and shape.

**Secret dedupe.**
- Dedupe on an in-memory HMAC fingerprint. Today different keys with the same mask merge into one finding.
- The OpenAI pattern no longer matches Anthropic keys, and `sk-` no longer matches CSS class names.
- PEM detection covers PGP and ENCRYPTED keys. JWTs with `alg:none` are detected.

**Session honesty.**
- Cookie restore keeps `hostOnly`/`sameSite` and omits `domain` for host-only and `__Host-` cookies.
- Every failed cookie is reported.
- "Authenticated" is only claimed when a session was applied.
- `auth.ok` no longer counts as reachable when the navigation failed.

**Capture correctness.**
- The settle loop counts each requestId once. Today every redirect leaves a permanent +1, so the scan always waits the full 12 s.
- Long-lived streaming requests (EventSource, long-poll) no longer block settle.
- Iframe documents no longer overwrite the main status or redirect chain.
- Redirect hops of non-document requests are kept.
- 4xx/5xx bodies are captured (401/402/403 denial JSON is core paywall evidence). `text/x-component` (Next.js RSC) is captured too.
- The HTTP cache is cleared between passes.
- `executeJavaScript(…, userGesture=false)`, and a window-open handler on scan windows.

**Coverage gaps.**
- Inline scripts are no longer stripped from HTML bodies and then left unscanned.
- The script index labels match.
- Source maps:
  - use the last `sourceMappingURL`;
  - include `data:` maps, CSS maps and the `SourceMap` header;
  - fix the port bug in `regDomain`;
  - stop truncating maps at 3 MB;
  - show fetch errors in the report.

**Heuristic false positives.**
- The paywall keyword regex matches whole class tokens. Today "navigate" matches "gate" and "remember" matches "member".
- `data-paywall` is actually matched.
- Payment-stage labels apply only to API, document and WebSocket requests. Fonts, images and analytics are no longer labelled "charge" or "pricing".
- `regDomain` is replaced by the Public Suffix List.

**Login.**
- The confirm listener is registered before page load.
- Storage capture has a timeout, so it can't hang.
- Storage is captured for every origin visited during login.

**Guest pass.**
- Guest network data is kept, not discarded.
- Guest and authenticated passes get equal settle and dwell time (today 4 s vs 12 s).

**Report.**
- A "Capture coverage" section prints "NOT CAPTURED (reason)" instead of "none".
- The section-count test that passes trivially is fixed.

### M2 — Core restructure (L, ~2,000 lines)
- **New layout:**

  | Folder | Contents |
  |---|---|
  | `src/app` | app lifecycle |
  | `src/engine` | scan runner, passes, CDP multiplexer |
  | `src/collectors` | capture plugins |
  | `src/analyzers` | pure analysers |
  | `src/model` | finding/evidence schema, report model |
  | `src/report` | renderers |
  | `src/store` | journal, body store |
  | `src/redact` | redaction, leak guard |
  | `src/workers` | worker threads |
  | `src/sessions` | session storage and restore |
  | `src/shared` | shared helpers |

  `lib/` keeps re-export shims so nothing breaks.
- **Plugin interfaces.**
  - Collector: domains, targets, events, `finalize()` returning a status.
  - Analyzer: pure; declares its inputs; must report `unknown` when an input failed.
  - Reporter: renders the report model.
- **Finding schema:**
  - stable fingerprint ID, category and severity;
  - confidence: confirmed, inferred, unverified or unknown;
  - evidence refs;
  - refs (CWE, ASVS, PCI) and tags.
- **Event journal:** NDJSON per pass, redacted on the way in.
- **Body store:** content-addressed, gzipped. It is keyed by the raw hash so diffs and SRI checks stay accurate, but it stores scrubbed text only.
- **Leak guard** over every output file.
- **Worker thread** for regex, hashing and gzip, so the UI and CDP event handling never stall.
- **Coverage engine:** every collector and analyzer status feeds the report.
- **ScanContext** replaces the global progress emitter.
- **Replay tool:** re-runs the analysis offline from a saved journal without touching the site again.
- **Outputs:** `.txt` keeps today's sections, rendered from the report model, plus a versioned `bundle.json`.

### M3 — Hardening & sessions (M, ~800 lines)
- **Electron hardening:**
  - sandbox for all renderers;
  - the main window can never navigate;
  - `window.open` is denied or adopted into the same partition;
  - permissions are denied and logged;
  - downloads are cancelled;
  - every IPC call checks its sender and validates arguments;
  - the UI is served from an `app://` scheme;
  - the DOM scan runs in an isolated JS world, so the page can't falsify it.
- **Named sessions** (free / subscriber / custom labels):
  - encrypted with Electron `safeStorage` (macOS Keychain);
  - the old plaintext `session_state.json` is migrated, then deleted.
- **Session fidelity (recommended):** each named session keeps its own persistent login partition, and scans run inside it.
  - This keeps cookies, storage for every origin, IndexedDB tokens (e.g. Firebase) and service workers exactly as they were after login.
  - The HTTP cache is cleared per pass.
  - The cookie export/restore path stays as a fallback, with per-cookie failure reporting.
  - Every pass records whether the page actually looked logged in.
- **Authorization:** a required "I am authorized to test <host>" acknowledgement per target, stored with each scan.

### M4 — Capture engine completeness (L, ~1,500 lines)
**Child targets.**
- Recursive flattened auto-attach: cross-site iframes (Stripe/PayPal/Piano), dedicated, shared and service workers, and popups such as PayPal.
- Every paused child is resumed in `finally`, plus a watchdog.
- Requests are keyed by `session:requestId`.

**Network.**
- Raw sent and received headers, including Cookie and Set-Cookie, and blocked-cookie reasons (`requestWillBeSentExtraInfo` / `responseReceivedExtraInfo`).
- Values for an allowlist of security headers; everything else as names only.
- POST bodies over 64 KB and binary bodies.
- WebSocket frames (capped) and EventSource messages.
- Beacons, preflights, CORS failures, cache and service-worker flags.
- Reporting API reports.
- Bodies fetched immediately, with buffers sized per session.

**Browser diagnostics.**
- Audits issues: CSP, CORS, cookie and mixed-content.
- Console and log entries, without `Runtime.enable`.
- TLS details per endpoint.
- Frame tree, SPA navigations (`pushState`), lifecycle events, dialogs (dismissed and logged).

**State over time.**
- DOM storage write events and cookie change events.
- End-of-pass full cookie dump, including HttpOnly, partitioned and size.
- IndexedDB and CacheStorage names, service-worker registrations.

**Scripts, DOM and visuals.**
- Script inventory from `Debugger.scriptParsed`, with pauses disabled. It covers eval'd, injected and worker scripts. Sources are fetched lazily in the deep profile.
- Stylesheet inventory.
- Per-frame DOMSnapshot with computed styles, for objective "present but hidden" evidence. *(Not built: per-block visibility is computed by isolated-world scripts, `src/collectors/inpage/textblocks.js`.)*
- 3–4 timed screenshots.
- Mutation timeline from an isolated-world observer (when and how the paywall appears).

**Backstops.**
- `session.webRequest`, non-blocking listeners.
- Chromium net log (default mode).
- Result: a coverage line "CDP saw X of Y requests".

**Never.**
- Never monkey-patch the page's fetch, XHR or history functions.
- The user agent is the stock Chromium string with the "Electron" token stripped, and it is recorded in the report.
- The scan window navigates to `about:blank` before detaching, so unload beacons (e.g. meter pings) are captured.

### M5 — Orchestration & UI (L, ~1,000 lines)
- **Profiles:**
  - quick: about 1 min;
  - standard: 3–4 min, the default;
  - deep: about 15 min or less.

  The effective configuration is stored with each scan.
- **State matrix:** guest plus each selected named session. Equal settle and dwell time for every state. Multi-load N per state, to watch meter counters change.
- **Control:** cancel, per-phase timeouts, and a "cancelled/partial" banner on the report.
- **UI** (still plain JS, no framework):
  - progress tree: pass › step › collector;
  - results panel with severity counts and coverage warnings;
  - session manager, scope settings, profile and state pickers, output formats;
  - scan history.

### M6 — Paywall analysis (L, ~1,500 lines + catalog)
- **Vendor catalog,** about 35 entries: Piano/Tinypass, Zephr, Poool, Supertab, Pelcro, Sophi, Arc XP, Evolok, Memberful, Ghost, Substack, Steady, WordPress membership plugins, Pico, Admiral, Axate, Google Subscribe with Google and Extended Access, AMP access/subscriptions, consent-or-pay CMPs, billing portals and identity providers.
  - CONFIRMED needs 2 independent signal classes, e.g. host + global.
- **Enforcement location & leak measurement.**
  - Word counts compared across: raw server HTML (parsed without scripts), post-JS DOM, layout text, visible text, and the subscriber reference.
  - Matching uses per-run keyed shingle hashes.
  - Output: "client-side gated", "server-side enforced" or "unknown", with a leak ratio. No article text is stored.
- **Per-block visibility:** visible / hidden by CSS (with reason) / clipped / obscured / offscreen. Reasons include line-clamp, max-height, blur, opacity, clip-path, mask, overlay by paint order, and scroll lock.
- **Hydration and state blobs:** `__NEXT_DATA__`, `self.__next_f`, `__NUXT__`, `__APOLLO_STATE__`, `Fusion.globalContent`, `_preloads`, Remix and SvelteKit data, among others. The scan looks for article text and meter or entitlement keys inside them.
- **Structured data:** `articleBody` length vs what the guest sees. Google paywall-markup rules: `isAccessibleForFree`, `hasPart.cssSelector` must match, `content_tier`.
- **Timing:** mutation timeline (wall injection delay, how long text was visible before being hidden).
- **Delivery and meters:**
  - which authenticated response delivered the content, and with which credential;
  - encrypted or obfuscated content delivery;
  - decision and meter APIs: key names, statuses, meter numbers;
  - meter diff across loads, to tell client-side counters from server-side ones;
  - entitlement flags or JWT claims readable by page scripts.
- **Wall classification:**
  - wall types: subscribe, register, ad-block, consent-or-pay;
  - meta and header signals: 402, `X-Robots-Tag`, Next.js middleware headers;
  - caching risk on premium responses.
- **Verdict model:** claims C1–C8 (paywall present, vendor, mechanic, enforcement location, leak, structured-data consistency, caching risk, crawler cloaking). Each claim gets a confirmed / inferred / unknown / contradicted threshold. Without a subscriber session, leak claims are capped at INFERRED.

### M7 — Secrets & JS static analysis (XL, ~2,000 lines + catalog)
**Detection.**
- About 135 provider patterns covering payments, paywall vendors, cloud, comms, dev and SaaS tools, AI providers, database URIs and all private-key types.
- Each pattern is labelled with a public-by-design flag and a test/live mode.

**False-positive control.**
- One combined keyword prefilter, then windowed confirmation, so a 40 MB bundle costs about one pass.
- Entropy gates, placeholder and stopword lists, and a known-example allowlist stored as hashes.
- Offline checksums: the GitHub CRC32 algorithm was verified locally.
- AWS account-ID derivation, with a check against the public list of honeytoken accounts.

**Provenance.**
- The operator's own session token: info severity, plus a note on where it is stored.
- A secret embedded in a static bundle: full severity.
- A third-party vendor script: labelled out of scope.

**Decoding.** Bounded, depth 2, never `eval`:
- JS/JSON escapes, URL encoding, HTML entities;
- gated base64 (only for `atob` arguments, `eyJ`-prefixed values, or base64 forms of known secret prefixes);
- string concatenation, `fromCharCode` and array joins.

**JWT analyzer.**
- Reports `alg`, `kid`, `iss` host, expiry and lifetime, and claim names with types. Claim values only for a short non-PII allowlist.
- Flags: `alg:none`, non-expiring, long-lived, PII present, entitlement claims, Supabase `service_role`.

**Source maps.**
- Complete discovery: JS and CSS comments (last one wins), `SourceMap` header, inline `data:` maps, index maps. Up to 30 maps / 75 MB.
- Reports internal path structure and a package@version inventory.

**Extractors** (one tokenizer pass, no dependencies):
- endpoints, GraphQL operations and persisted-query hashes, client routes;
- public config and env keys, feature flags;
- internal hosts and IPs, cloud bucket names, masked emails;
- developer comments, debug flags, admin surface;
- client-side access checks (`isPremium`, `entitlements.includes(`, meter counters in storage);
- library versions matched against a pinned, dated vulnerable-library DB.

**Bundle manifests.** Parsed for webpack, Next.js, Vite, Nuxt, Remix and Angular. Fetching the lazy chunks they reference is an opt-in.

**Tests.** A ReDoS test per regex: a 1 MB adversarial string must finish in under 50 ms.

### M8 — Security posture, payment & privacy (L, ~1,800 lines)
- **Headers:**
  - CSP, scored with Google csp-evaluator rules (unsafe-inline/eval, wildcards, missing object-src/base-uri, strict-dynamic, report-only, frame-ancestors);
  - HSTS, XFO, XCTO, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP;
  - headers that disclose server software or versions.
- **Caching:** of authenticated and entitlement responses (`private`/`no-store`, `Vary: Cookie`, CDN hit headers).
- **Cookies:** full table (class, Secure, HttpOnly, SameSite, prefix, scope, lifetime, size, readable by page scripts), with ASVS-based rules.
- **Auth and tokens:**
  - tokens in storage or URLs;
  - where Authorization headers are sent;
  - CSRF protection signals on state-changing calls;
  - OAuth/OIDC: implicit flow, PKCE S256, state and nonce;
  - logout, only if done by hand in Record Flow.
- **CORS:** ACAO with credentials, `null`, missing `Vary: Origin`.
- **TLS:** protocol, certificate expiry, Certificate Transparency, mixed content, redirects.
- **Third-party scripts:**
  - inventory with SRI and hashes;
  - tag managers and session-replay tools on payment or account pages;
  - third-party listeners on card, password and email inputs;
  - support tables for PCI DSS 6.4.3 and 11.6.1.
- **Payment integration:**
  - payment provider detection;
  - card-field location, mapped to "consistent with SAQ A / A-EP / D" (always labelled as inference);
  - price or amount sent by the browser (reported as a candidate, never tested);
  - Stripe `client_secret` leaking into storage, console or third parties;
  - live vs test keys;
  - off-site return/redirect parameters;
  - entitlement differential between guest and session.
- **Access control:**
  - endpoints returning identical data for guest and session;
  - IDs that look sequential (IDOR candidates, report only);
  - PII counted by type;
  - stack traces and debug endpoints.
- **Privacy:**
  - consent-management platform detection;
  - trackers firing before consent;
  - Google Consent Mode values;
  - PII in tracking pixels;
  - fingerprinting scripts.
- **Two separate scores, never merged:** a header grade compatible with Mozilla Observatory, and a risk rating.

### M9 — Outputs, history & diff (L, ~1,500 lines)
- **Outputs:**
  - offline HTML report: all text escaped, CSP-hashed, collapsible sections, filterable findings table;
  - HAR 1.2 per pass, with values redacted;
  - Markdown summary;
  - SARIF 2.1.0;
  - evidence index (E1…En), cited by every claim.
- **History & diff:**
  - scan history with pinned baselines;
  - diff of endpoints (path templates), scripts and hashes, headers, cookies, CSP, and findings (new / resolved / persisting);
  - payment-page changes tagged for PCI DSS 11.6.1.
- **Retention:** last 10 scans per target, 2 GB cap.

### M10 — Record Flow mode (L, ~800 lines)
- A visible window in the chosen session where you click through pricing, checkout and account pages yourself. Every collector records, and steps are cut automatically on each navigation.
- Controls: Mark step, Snapshot now, Stop & analyze. Popups are adopted and recorded. 30-minute cap.
- **Charge guard,** on by default: requests that would confirm a real payment at known payment-provider endpoints are cancelled through `session.webRequest`, and the report lists each block. It can be turned off per recording.
- The tool never clicks or types; only you do.

### M11 — Bounded crawl (opt-in, M, ~700 lines)
- Same-site breadth-first crawl: 25 pages, depth 2.
- Honours robots.txt, waits at least 2 s between pages, follows GET links only, never submits forms.
- Skips links matching logout, delete, cancel or unsubscribe.
- Deduplicates by path template.
- The top pages are re-scanned in the other session states.

---

## 2. Testing (built alongside each milestone)
- **One fixture site per detector:**
  - CSS-hidden article;
  - server-truncated article;
  - hydration leak;
  - Piano-like meter with a modal on the 3rd load;
  - delayed and shadow-DOM modals, with decoy class names;
  - cross-origin payment iframe;
  - service worker, WebSocket, EventSource;
  - redirect chains including meta refresh and JS redirects;
  - entitlement API returning 403 for guests and 200 for sessions;
  - cookies with bad flags, CSP variants, CORS variants;
  - source maps of every kind, with fake secrets assembled at runtime (GitHub push protection blocks secret-shaped literals);
  - robots.txt, a logout link and a POST form;
  - a hanging endpoint, an oversized body, a tracker host.
- **Global assertions:**
  - no planted secret, token or query value appears anywhere in the scan directory;
  - the fixture server's own log proves no POSTs and no logout fetches were made, and that robots.txt and delays were honoured;
  - injected collector failures render as NOT DETERMINED;
  - every regex passes the ReDoS budget.
- **Golden bundles** per fixture and profile (normalized). **Replay determinism:** re-running analysis from a saved journal gives an identical bundle. **Contract tests** over all collectors, analyzers and reporters.

## 3. Size & sequencing
- Codebase grows from ~2.4k to roughly 15–20k lines including tests.
- M0 → M5 run in sequence: each depends on the previous one.
- M6, M7 and M8 are independent once M5 lands, and can be built in parallel by separate agents in isolated worktrees.
- M9 → M11 come after those.
- Riskiest pieces, each covered by watchdogs, a test or a guard:
  - a paused child target that is never resumed freezes the page;
  - a redaction bug writing a secret to disk;
  - session passes that silently run logged out;
  - main-thread starvation on the old laptop;
  - real charges during Record Flow.

## 4. Permanently out of scope
- Forced browsing: `/.git`, `/.env`, backups, admin wordlists.
- Sending forged Origins to test CORS reflection; method tampering; replaying or modifying requests.
- Tampering with price, plan, coupon, IDs, cookies, storage or JWTs.
- Resetting meters, removing overlays, blocking vendor scripts.
- Bot-detection evasion; calling vendor or payment-provider APIs.
- Validating secrets against live provider APIs.
- TLS cipher enumeration.
- Clicking buy or cancel.
- Storing article text or raw credentials.

## 5. Decisions needed from you (recommendation first)
1. **"Leak channel" checks:**
   - a JavaScript-disabled load;
   - the page's own advertised alternate versions (AMP, RSS, print);
   - a load declaring a crawler user agent, to check whether the site serves full content to anyone who merely claims to be Googlebot.

   → Recommended: include as **opt-in, off by default**, behind a per-domain authorization acknowledgement. They record counts and hashes only, never content. Alternative: leave them out entirely.
2. **Extra requests the page didn't make:** public metadata files (robots.txt, security.txt, openid-configuration), referenced lazy JS chunks, the bounded crawl.
   → Recommended: include as opt-ins, off by default, each listed in the report.
3. **Active-testing module** (forced browsing, CORS origin reflection, etc.).
   → Recommended: do not build.
4. **Electron version.** 28.3.3 is end-of-life, so it no longer receives Chromium security fixes, and the scanner loads untrusted sites.
   → Recommended: keep 28.3.3 for this work and treat an upgrade as a separate step, after checking that the newer version supports Monterey on your MacBook Air.
5. **Session mode.**
   → Recommended: scan inside each named session's persistent login partition (highest fidelity), with cookie export/restore as a fallback. Trade-off: scans can advance real meter counters in that account.
6. **Delivery.**
   → Recommended: one commit per milestone on `claude/elegant-meitner-5cg4m3`, pushed after each milestone. No pull request unless you ask.
