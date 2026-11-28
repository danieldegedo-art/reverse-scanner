# Gap audit: reverse-scanner

I read every file. I left the repo exactly as I found it, with one note: `node test/logic.test.js` passes 31/31 but writes `test/sample-report.out.txt` (gitignored), and I deleted that file afterwards. I ran crafted inputs against lib/secrets.js and the report heuristics from a scratch script; items marked "(probed)" were reproduced that way. The CDP docs sites were blocked by the network, so CDP claims rest on protocol knowledge plus web search. Anything I could not confirm is marked (unverified).

## A. Confirmed bugs (ranked)

1. **Redaction leaks.** This breaks the "secrets always redacted" rule.
   - `main.js:201-202`: `extractPostKeys` parses any body containing "=" as a URL query. A text/plain JWT or base64 body ending in `==` becomes a "key" containing the whole token (probed). Multipart bodies produce `------WebKitFormBoundary…name` keys. These keys print raw at `report.js:285,339,374`.
   - `secrets.js:33-43`: the scrubber only masks tokens of 20+ chars that mix digits and letters, or that have a known prefix. Secrets sitting next to each other leak into each other's context. With `password:"CorrectHorseBatteryStaple",secret:"…"`, the second finding's context shows the first password raw. `s3cr3tP@ssw0rd!x` also leaks, because `@` and `!` split it into short pieces (probed).
   - Full URLs print unredacted:
     - redirect chain (`report.js:252,256`): OAuth `code=`, magic-link tokens;
     - final URL (`report.js:157,223,487`);
     - iframe src (`report.js:185`);
     - form action (`report.js:188`);
     - token-bearing path segments everywhere.
   - Fix: one shared `redactUrl()`; only parse post keys for form/JSON content types; run all keys through the scrubber.

2. **The settle loop never goes idle after any redirect** (`main.js:292`). `inflight` goes up on every `requestWillBeSent`, including redirect hops that reuse the same requestId. Only one `loadingFinished` follows, so each redirect leaves a permanent +1. Any page with a redirect (http→https, trailing slash) waits the full 12 s. EventSource and long-poll requests also never finish.
   - `main.js:305` overwrites the URL and status of redirect hops for non-document requests. A chain like `POST /api/checkout → 302 → checkout.stripe.com` loses its first hop.
   - Fix: count each requestId only on first sight, keep `redirects[]` per record, and use `Page.lifecycleEvent` networkIdle.

3. **Iframe documents overwrite the main status** (`main.js:289,302,311`). The code treats any `type==="Document"` as the main page, which includes same-process iframes. The report's "HTTP status" becomes the last iframe's (for example an embed returning 404), and iframe redirects are listed as the "Main-frame redirect chain". Fix: compare `frameId` against the main frame from `Page.getFrameTree`.

4. **Cookie restore silently drops or changes cookies** (`main.js:171-185`).
   - `sameSite` is never passed, and Electron defaults to lax. Cookies that were SameSite=None stop being sent cross-site (Piano/tinypass iframes, SSO APIs on another site).
   - `domain` is always passed, and Electron then normalizes it with a leading dot. Host-only cookies are widened to subdomains, and `__Host-` cookies are rejected because that prefix forbids a Domain attribute (likely; verify with a fixture).
   - `hostOnly` is never saved (`main.js:130-134`). Expired cookies are "restored" as no-ops.
   - Every failure is swallowed by `.catch(()=>{})` (`main.js:182`), so the report still says "Authenticated session: YES".

5. **"Authenticated" is claimed with no session.**
   - Lines `report.js:133,222,487` print "reachable with session", "AUTHENTICATED pass (saved session)" and a CONFIRMED "authenticated request" even when `usedSession` is false. The guest-vs-guest content delta can then still trigger the "session unlocks content" inference (`report.js:501`).
   - `auth.ok = dom.ok || nav.ok` (`main.js:388`), and `dom.ok` is hard-coded true (`domscan.js:13`). A failed navigation's error page is therefore reported as "reachable: YES (HTTP ?)" under CONFIRMED.

6. **Login confirm can be lost or hang.**
   - The confirm listener is registered (`main.js:161`) only after `loadURL` resolves (`main.js:117`), so pressing Enter during a slow load is dropped.
   - `executeJavaScript` at `main.js:140` has no timeout, and `resolved` is set to true first (`main.js:125`). An alert or an in-progress navigation hangs the save forever, and closing the window can no longer resolve it (`main.js:166`). The UI stays stuck in LOGIN_WAIT.
   - Capturing mid-navigation can record the origin `"null"`.

7. **Secret dedupe collisions.** The mask is first 4 chars + last 2 + length (`secrets.js:18-26`).
   - The dedupe key (`secrets.js:322`) merges distinct keys with the same length and last two chars: two different `sk_live` keys became one (probed).
   - Every generic value of 8 chars or fewer masks identically, so `secrets.js:299` drops each later short secret in the same source (probed).
   - All PEM blocks share one mask, so two keys collapse to one (probed).
   - Fix: dedupe on a SHA-256 of the raw value, held in memory only.

8. **Inline scripts go unscanned.**
   - `main.js:527` strips every inline `<script>` from every HTML body (including iframe documents and XHR'd fragments), assuming the DOM scan covers them.
   - The DOM scan covers only the top document, the first 30 scripts, and the first 200 000 chars of each (`domscan.js:210-212`).
   - So the tail of a large `__NEXT_DATA__`, script #31 onwards, scripts that remove themselves, and iframe inline scripts are scanned nowhere.
   - The script indexes don't match: `domscan.js:79` counts all scripts, `domscan.js:212` counts inline scripts only. A finding labelled "inline <script> #n" cannot be traced back.

9. **Source maps.**
   - `main.js:410` takes the first `sourceMappingURL` match. The spec says the last one counts, and the first is often a string literal inside tooling code.
   - `data:` maps are skipped (`main.js:414`), yet their base64 sourcesContent cannot be seen by the bundle scan.
   - The first-party check uses the host with its port (`main.js:416`): `regDomain("app.x.com:8443")` returns `"x.com:8443"` (probed), so it fails on non-default ports.
   - `fetchText` truncates at 3 MB (`main.js:453`), so typical maps fail JSON.parse. `entry.error` is never printed (`report.js:412-418`), so the report shows "fetched=yes (HTTP 200)" with no sources.
   - The cap of 5 maps is not disclosed, and per-chunk UTF-8 decoding can corrupt multibyte characters.

10. **Response bodies.**
    - Only status <400 is fetched (`main.js:316`), so 401/402/403 entitlement-denial JSON, the core paywall evidence, is never captured.
    - `TEXT_MIME` (`main.js:43`) misses `text/x-component` (Next.js RSC payloads, which carry article content) and protobuf/grpc-web.
    - `getResponseBody` failures are silent (`main.js:318`).
    - `bodiesSkipped` counts only truncated bodies. `report.js:515` says those were "not secret-scanned", but they were partly scanned; bodies skipped for cap, MIME or status are not counted at all.
    - The 40 MB total is checked before async bodies arrive, so it overshoots.

11. **Observer effect.**
    - `executeJavaScript(DOMSCAN_SOURCE, true)` (`main.js:371`, also `main.js:144`) grants the page user activation, so it can open popups or change behaviour during the 10 s body drain. Pass `false`.
    - The scan window has no `setWindowOpenHandler`, so `window.open` creates visible, uncaptured windows that are never destroyed.

12. **Cookie header detection is dead.** `inferAuthContext` (`main.js:467`) looks for a Cookie header, which the network stack adds after `requestWillBeSent`; it only appears in `requestWillBeSentExtraInfo`. Meanwhile "session cookies" is asserted whenever any saved cookie exists (`main.js:471`), including analytics cookies.

13. **Smaller DOM bugs.** `*[data-paywall]` is selected (`domscan.js:152`) but its value is never added to the matched signature (`domscan.js:156`), so elements marked only that way never match. The line-clamp branch is a no-op (`domscan.js:174`).

14. **HTTP cache is not cleared.** `clearStorageData()` (`main.js:248`) leaves the in-memory partition's HTTP cache, so later scans in the same app run reuse responses cached under the old session. Add `ses.clearCache()`.

15. **Smoke test.**
    - It copies `RS_SEED_STATE` over the user's real session file (`main.js:656-659`).
    - It uses the real userData directory and has no global watchdog.
    - It relies on `process.exitCode` plus `app.quit()`; use `app.exit(code)` (unverified whether Electron honours exitCode).

## B. Blind spots (ranked)

1. **Raw headers and cookies actually sent** (S).
   - Use `Network.requestWillBeSentExtraInfo` (raw headers, `associatedCookies` with `blockedReasons`) and `responseReceivedExtraInfo` (Set-Cookie, `blockedCookies`). These events can arrive before or after the base event, and not every request gets one.
   - Today you cannot see restored cookies being blocked, or meter cookies the server sets.
   - Also capture an allowlist of header values (cache-control, vary, ACAO/ACAC, CSP, server, x-cache); only header names are kept now (`main.js:299,310`).

2. **Out-of-process iframes and workers** (M).
   - With site isolation, Stripe Elements, Piano checkout and ad frames run as separate targets, and their requests never reach the page session.
   - Call `Target.setAutoAttach({autoAttach:true, waitForDebuggerOnStart:true, flatten:true})` recursively. On each `attachedToTarget`, send `Network.enable` with that `sessionId` (Electron's `message` event passes it as the 4th argument), then `Runtime.runIfWaitingForDebugger`.
   - Service and shared workers may need their own attach (unverified).
   - Cheap cross-check: listener-only `session.webRequest.onCompleted` / `onErrorOccurred` / `onBeforeRedirect` see every request in the session, so the report can show "CDP coverage x/y".

3. **Guest network data is thrown away** (`main.js:508`), and the passes are unequal (`main.js:359`: 4 s vs 12 s) (S). This hides the main differential, such as guest `/api/entitlements` 403 vs auth 200. Keep the guest requests, diff by method+path+status, and give both passes the same timing.

4. **Delayed paywall modals** (M).
   - There is one DOM snapshot, taken right after settle.
   - Inject a MutationObserver via `Page.addScriptToEvaluateOnNewDocument` that timestamps: indicator nodes, overlays, `overflow:hidden` on html/body, and `dialog.showModal`.
   - Give both passes a fixed dwell (about 15 s).
   - Verify `visibilityState` and requestAnimationFrame in a `show:false` window (unverified); metered paywalls often require a visible page.

5. **Client-side-only gating: content in the DOM but hidden** (M).
   - Compare `textContent` with `innerText`.
   - Evaluate the JSON-LD `hasPart.cssSelector`: text length plus computed display, visibility, opacity, max-height+overflow, line-clamp, mask-image, clip-path.
   - Read hydration payloads (`__NEXT_DATA__`, `self.__next_f`, `__NUXT__`, `__APOLLO_STATE__`, `__INITIAL_STATE__`, `__PRELOADED_STATE__`): key paths matching access/entitle/premium/meter/isFree, and article-body length. Names and lengths only.
   - JSON-LD `@graph` (Yoast-style) is missed today (`domscan.js:125-145`).

6. **Shadow DOM and iframe documents** (M).
   - `querySelectorAll` does not enter shadow roots, so walk `shadowRoot` recursively. Scan each frame via `mainFrame.framesInSubtree` → `frame.executeJavaScript`, or take one `DOMSnapshot.captureSnapshot` with computed styles (it pierces shadow DOM and is cheaper).
   - The 6000-node cap (`domscan.js:155`) biases against paywall modals, which are usually appended last.
   - Overlay detection (`domscan.js:168`) should also cover `dialog`, iframes, custom elements, z-index below 1000, and bottom sheets under 40% height.

7. **Script inventory** (M). `Debugger.enable` + `scriptParsed` provides `sourceMapURL` (from the comment, the SourceMap header or a `data:` URL), hash and length for inline, eval'd and worker scripts. `Debugger.getScriptSource` returns full source with no 30-script cap. Also handle index maps (`sections`), stream large maps, and fetch CSS maps.

8. **WebSocket and EventSource traffic** (S). Use `Network.webSocketCreated`, `webSocketWillSendHandshakeRequest`, `webSocketHandshakeResponseReceived`, `webSocketFrameSent`, `webSocketFrameReceived`, `webSocketClosed` and `eventSourceMessageReceived`. Record keys only and secret-scan the payloads.

9. **Failures and caching** (S).
   - `loadingFailed` details are discarded (`main.js:329`): `errorText`, `canceled`, `blockedReason`, `corsErrorStatus`.
   - Also record `requestServedFromCache`, `fromServiceWorker`, `fromPrefetchCache`, and `Audits.issueAdded` (SameSite and CORS issues).

10. **Navigation** (S). Add `Page.frameNavigated` (JS redirects, meta refresh), `navigatedWithinDocument` (pushState to /subscribe), `windowOpen`, and `javascriptDialogOpening`; an open dialog blocks the DOM scan until its 12 s timeout.

11. **Request bodies** (S).
    - When `hasPostData` is true but `postData` is missing (over 64 KB, blob, multipart), call `Network.getRequestPostData`.
    - Record the GraphQL `operationName`. Today every operation collapses into one `/graphql params=[operationName,variables,query]` (probed).
    - Secret-scan postData values, `request.urlFragment` and header values.

12. **Cookie and storage state** (M).
    - Call `Storage.getCookies` at the end of each pass (includes HttpOnly cookies and attributes) and diff guest vs auth. Also list IndexedDB, CacheStorage and service-worker registrations.
    - At login, storage is captured only for the final top-level origin (`main.js:138-145`). That misses the SSO origin, iframes, and IndexedDB tokens: Firebase Auth keeps tokens in IndexedDB, so the auth pass runs logged out.

13. **Console and exceptions** (S). `Runtime.consoleAPICalled`, `Runtime.exceptionThrown` and `Log.entryAdded` would show what paywall SDKs log about meter and experience state.

14. **Page metadata** (S). canonical, amphtml, meta robots and `X-Robots-Tag`, `article:content_tier`, Google Subscribe with Google markup (`swg.js`, `isPartOf.productID`), amp-subscriptions config, noscript, the main document's CSP, and RSS alternates.

15. **Unload beacons** (S). The window is destroyed after detaching (`main.js:382-383`), so pagehide "article viewed" meter beacons are lost. Navigate to `about:blank` while still attached.

16. **Missing secret patterns** (S–M).
    - Not matched today: ASIA keys (STS/Cognito); camelCase names `secretAccessKey`, `stripeSecretKey` (probed; `\b` fails mid-word); JSON-escaped `\"apiKey\":\"…\"` (probed); unquoted `KEY=value`; ENCRYPTED PEM; `alg:none` JWTs; base64- or percent-encoded values.
    - Provider keys to add: `whsec_`, Shopify `shpat_`, Square `EAAA`, Adyen, Braintree `access_token$production$`, Twilio `AC` SIDs, Sentry DSN, Contentful/Sanity preview tokens (these can read paywalled drafts), Supabase `service_role` JWT, GCP service-account JSON.
    - The 4 MB / 25 / 40 caps are not disclosed.

17. **Environment** (S). Record the user agent (it contains an "Electron" token that anti-bot and paywall vendors can see), the Electron/Chromium versions, the viewport, and consent state.

## C. Weak heuristics / honesty risks

1. **The paywall regex is unanchored** (`domscan.js:149`). navigate/aggregate/delegate match "gate", remember matches "member", blocked matches "locked" (probed). Almost every page gets indicators, so `report.js:505` infers a "gated/paywalled surface". Match whole class tokens, require two or more signal families, and add text cues such as "subscribe to continue".

2. **The payment map runs on every resource type** (`report.js:71-79,143-150`).
   - product-hero.jpg, quote-serif.woff2 and offerings.chunk.js are labelled pricing.
   - `/search/autocomplete` is labelled callback.
   - `/oauth/token` and PostHog `/capture` are labelled charge.
   - `/api/me` is labelled customer (all probed).
   - The default stage at `report.js:302` labels js.stripe.com/v3 script loads as a "charge".
   - Uncategorized analytics are not filtered, and Zuora, Tinypass checkout, CyberSource and Apple/Google Pay are missing from the provider list.
   - The summary count is inflated as a result.

3. **`regDomain` is not based on the Public Suffix List** (`report.js:17-25`). Other tenants on vercel.app, github.io or cloudfront.net count as first-party, so `fetchSourceMaps` fetches other parties' maps, which breaks the "first-party only" scope rule. IPs collapse (`10.0.1.10` → `1.10`). Embed a trimmed PSL snapshot.

4. **False-positive-prone patterns are labelled CONFIRMED.** `sk-` matches CSS classes (`sk-fading-circle…`, probed); `key-` + an md5 cache key matches Mailgun (probed); Twilio `SK…` is similar.

5. **Overlay CONFIRMED** (`report.js:492`) counts consent walls. The blur check misses `backdrop-filter`.

6. **The content-delta inference** (`report.js:499-504`) is confounded by the 12 s vs 4 s settle, logged-in page furniture, consent banners, and the lack of main-content extraction. A JSON-LD value of `"False"` as a string is ignored by the strict check at `report.js:505`.

7. **Failures are reported as "none".**
   - Debugger attach failure (`main.js:281`) shows only as a progress message.
   - The `Network.enable` result is never checked (`main.js:336`).
   - A DOM-scan timeout produces "No paywall-indicator keywords matched" (`report.js:201`).
   - The navigation `timedOut` flag is dropped (`main.js:228,393`).
   - Storage-seed and cookie-set failures, and the `clearStorageData` race (`main.js:248`), are silent.
   - Fix: add a "Capture coverage" section and print "NOT CAPTURED (reason)" instead of "none".

8. **Truncation is not disclosed.** DOM-scan caps (links, scripts, iframes, forms, storage keys and values, samples 25→12), report caps (15 per stage, 40 hosts, 25×8 scripts, 25 bodies, 20 initiators, 60 cookie names) and the secret caps.

9. **Provenance.** Seeded storage is re-applied on every new document, which can overwrite tokens the page refreshed (`main.js:341-350`). Those seeded keys are then reported as keys the page set (`report.js:452`), and their JWTs show up as findings.

10. **No evidence linkage.** There are no request IDs, body hashes or timestamps, and no JSON or HAR output. The text sample (`report.js:226`) can contain account PII.

11. **API endpoint count** (`report.js:276`) includes resourceType "other" (favicons, CSP reports) and any `/v\d` path, such as a Stripe script.

12. **Main-world execution.** The page can monkeypatch DOM APIs and poison the evidence. Run the structural scan in an isolated world (`Page.createIsolatedWorld`) and use the main world only to read globals.

## D. Test gaps and fixture suite

**Gaps today:**
- No `main.js` logic is tested (nothing is exported).
- The DOM scan is only syntax-checked (`test:149-156`).
- The "all 16 numbered sections" check (`test:134`) passes trivially: `n + ". "` matches inside "11. ", and section 17 is never checked.
- There are no false-positive tests for the regexes, stages or `regDomain`.
- The redaction test checks only the matched value, not neighbouring secrets, post keys or URLs.

**What I'd build:**

1. Move the CDP event reducer, `extractPostKeys`, cookie mapping, auth inference and source-map discovery into a pure `lib/capture.js`. Unit-test it on recorded CDP event JSON: redirect hops, iframe Document events, ExtraInfo arriving early or late, `loadingFailed`, and a never-ending EventSource (assert the settle ends early).

2. A zero-dependency `node:http` fixture server on two hostnames (localhost and 127.0.0.1, which forces cross-site out-of-process iframes). Drive it with `RS_SMOKE_URL` under xvfb with an isolated userData directory, and assert against a JSON evidence file. Fixture routes:

| Fixture | What it serves |
|---|---|
| `/hard` | Guest gets truncated text; auth gets the full article only if both `__Host-sid` and a SameSite=None cookie (sent from an iframe on the other host) arrive. |
| `/soft` | Full text hidden by max-height, line-clamp, mask and display:none; JSON-LD `@graph` with `"False"` and `hasPart`; a 300 KB `__NEXT_DATA__` with the flag at the tail; an RSC `text/x-component` payload. |
| `/delayed` | Modals at 3 s and 8 s, one in shadow DOM and one as a fixed iframe, z-index 999, after 7000 decoy nodes with navigate/remember class names (decoys must not count). |
| `/flow` | 302 on an XHR, `location.replace`, meta refresh, pushState, EventSource, WebSocket, a pagehide beacon, worker and service-worker fetches, `window.open`, `alert`. |
| `/api/entitlements` | 403 with a reason for guest, 200 for auth, a Set-Cookie meter, ACAO with credentials. |
| `/bundle.js` + maps | Fragment-assembled secrets (camelCase, escaped, base64, same-mask pairs, ≤8-char values, letters-only neighbour); several `sourceMappingURL` comments; a SourceMap header; a `data:` map; a 5 MB map; an index map; 35 inline scripts; a script that removes itself. |
| Same-site iframe | Returns 404; the main status must stay 200. |
| Login fixture | IndexedDB token, SSO-origin redirect, and an `alert` during confirm (must not hang). |

   Global assertion: no fixture secret or query value appears anywhere in the output.

3. A property test that injects random secret-shaped tokens into contexts, URLs and post bodies, and asserts none ever appears raw.

Sources (web search only, used for the cookie and OOPIF claims): [Electron cookies](https://www.electronjs.org/docs/api/cookies), [Electron Cookie structure](https://electronjs.org/docs/api/structures/cookie), [Selenium CDP RequestWillBeSentExtraInfo](https://www.selenium.dev/selenium/docs/api/dotnet/webdriver/OpenQA.Selenium.DevTools.V150.Network.RequestWillBeSentExtraInfoEventArgs.html), [Puppeteer PR #6863 (OOPIF)](https://github.com/puppeteer/puppeteer/issues/6863), [devtools-dev: multi-target Network](https://groups.google.com/a/chromium.org/g/devtools-dev/c/Voniqle6HCo).
