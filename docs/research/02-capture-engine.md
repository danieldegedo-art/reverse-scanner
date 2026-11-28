# CDP and Electron capture-completeness research (Electron 28.3.3 / Chromium 120)

**How I checked.** electronjs.org and chromium.googlesource.com are blocked from this session. I used these offline and mirror sources instead:
- `devtools-protocol@0.0.1213968`, `json/browser_protocol.json` and `js_protocol.json`. This is the closest published revision before the M120 branch point (r1217362).
- `electron@28.3.3`, `electron.d.ts`.
- On GitHub: Electron v28.3.3 `shell/browser/api/electron_api_debugger.cc`, `spec/api-debugger-spec.ts` and `docs/api/web-request.md`, plus Chromium 120.0.6099.291 `inspector_network_agent.cc`.

"V" means verified in those sources, "U" means unverified, and EXP marks experimental CDP features. The repo was not modified.

## What the current capture misses
1. **Cross-site iframes are invisible.** Only the root session is attached. Cross-site iframes (Stripe, PayPal, Piano) are separate targets under Chromium's site isolation. Their network events, bodies and DOM never reach the root session, and `executeJavaScript` only scans the main frame.
2. **No raw headers or cookies.** Cookie/Set-Cookie headers, blocked-cookie reasons and CORS errors are not recorded.
3. **No worker traffic.** Service workers and shared workers are not captured.
4. **No WebSocket or EventSource content.**
5. **Bodies are lost** on redirects, when the buffer evicts them, when a frame or target is torn down, and for POST bodies that are binary or over 64KB.
6. **Popups are not tracked**, e.g. the PayPal checkout window.

## Prioritized capabilities

| P | API (exact names) | Evidence added | Electron 28 notes and gotchas | Cost | Ver |
|---|---|---|---|---|---|
| **P0** | `Target.setAutoAttach{autoAttach:true, waitForDebuggerOnStart:true, flatten:true, filter?}` (EXP) → `Target.attachedToTarget{sessionId, targetInfo{type,url,openerId,browserContextId,subtype}, waitingForDebugger}`, `Target.detachedFromTarget`, `Runtime.runIfWaitingForDebugger` | Cross-site iframes, dedicated workers and service workers: their network traffic, bodies, scripts and DOM | (a) The `sessionId` param of `sendCommand(method, params, sessionId)` landed in Electron 10.0.0 and was backported to 8.4.0 / 9.1.0 (bisected from published d.ts: absent in 8.3.4 / 9.0.5). (b) The `'message'` listener is `(event, method, params, sessionId)`; sessionId is `""` for the root. (c) Passing an empty-string sessionId is rejected ("Empty session id is not allowed"), so pass `undefined` for the root. (d) Pending commands reject with "target closed…" on detach. (e) Not recursive: send `setAutoAttach` again inside every child session. (f) A paused child stays frozen until `runIfWaitingForDebugger`, so call it in `finally` with a timeout. (g) requestIds are unique only per session: key requests by `sid:requestId`. (h) Dedicated-worker requests may also show in the parent session, so dedupe (U). | med (one agent per iframe) | V (API) / U (SW auto-attach from page) |
| **P0** | `Target.setDiscoverTargets{discover:true}` → `targetCreated`, `targetInfoChanged`, `targetDestroyed`, `targetCrashed`; `Target.attachToTarget{targetId, flatten:true}` | Shared workers, popups (via `openerId`), crashed targets | The Electron client is not an extension, so `attachToTarget` works (Electron's spec test "creates unique session id for each target"). Discovery is app-wide: it also sees the scanner UI and other partitions, so filter by `browserContextId` / `openerId`. Late attach loses the first requests; the webRequest backstop covers them. | low | V |
| **P0** | `Network.requestWillBeSentExtraInfo` (EXP) `{associatedCookies[{cookie, blockedReasons}], headers (raw wire headers incl. Cookie), connectTiming, clientSecurityState, siteHasCookieInOtherPartition}` and `Network.responseReceivedExtraInfo` (EXP) `{blockedCookies[{cookieLine, cookie?, blockedReasons}], headers (raw, incl. Set-Cookie), statusCode, headersText, cookiePartitionKey, cookiePartitionKeyOpaque, resourceIPAddressSpace}` | Real wire headers, sent and blocked cookies, true 304s, status of CORS-failed requests that never get `responseReceived`, CHIPS partition | Order relative to the base event is not guaranteed and some requests have no ExtraInfo (memory cache, data:, SW-served), so join by key. There can be several per requestId across redirects (`redirectHasExtraInfo`). `cookiePartitionKey` is a **string** in M120 (an object in later versions). Redact values when writing. | low | V |
| **P0** | Body reliability: `Network.enable{maxTotalBufferSize, maxResourceBufferSize (EXP), maxPostDataSize}`, `Network.getResponseBody`, `Network.getRequestPostData`, `request.postDataEntries[].bytes` (EXP) | Bodies across all sessions; binary POST bodies | Default buffers are 100MB total / 10MB per resource **per renderer agent** (verified in the Chromium 120 source). On the 2015 Air set about 24MB / 4MB per session and fetch the body immediately at `loadingFinished` in the **same session**. No body exists for redirects, 204s or preflights, or after the target is gone. `getRequestPostData` returns only a string in M120 (binary is lossy), so use `postDataEntries` (base64) or webRequest `uploadData`. `dataReceived` carries lengths only. **`Network.streamResourceContent` does not exist in this revision**, so streaming responses (SSE, long-poll, grpc-web) give no body until they finish. Keep binary bodies (protobuf, msgpack, grpc-web) as base64 plus sha256 plus content-type, and decode only wire-level field numbers, never guessed schemas. `Network.searchInResponseBody` (EXP) searches a body without transferring it. | low–med | V |
| **P0** | Electron `session.webRequest`: `onSendHeaders`, `onResponseStarted`, `onBeforeRedirect{redirectURL, ip}`, `onCompleted{fromCache, error}`, `onErrorOccurred`, `onBeforeRequest{uploadData[{bytes, file, blobUUID}]}` | Network-layer backstop for the whole partition: requests before an attach completes, popups, SW and shared workers, prefetch, beacons sent at unload, ping, CSP reports | The docs say only the **last attached listener** per event is used. `onBeforeRequest`, `onBeforeSendHeaders` and `onHeadersReceived` block until `callback({})` is called, so prefer the non-blocking events. Registering listeners proxies the URL loader factories (small overhead). No response bodies; memory-cache and SW-served responses do not appear. `webContentsId` may be missing for worker requests. Correlate with CDP by method, URL and time (no shared id). Whether the Cookie header appears in `onSendHeaders` is U. | low–med | V |
| **P0** | `session.netLog.startLogging(path, {captureMode:'default'\|'includeSensitive'\|'everything', maxFileSize})`, `stopLogging()` | Ground truth of the network stack, written straight to disk: DNS, TLS/ALPN, HTTP/2 and QUIC, cache decisions, proxies, every request, raw bytes in `everything` mode | No memory cost in JS. The file is sensitive, so redact before reporting and keep it local. Use `default` mode normally and `everything` only on demand. Whether it is scoped per session is U. | low (default) to high (everything) | V |
| **P1** | `Fetch.enable{patterns:[{urlPattern:'*', resourceType:'XHR'\|'Fetch'\|'Document'\|'Script', requestStage:'Response'}]}` → `Fetch.requestPaused{networkId, responseStatusCode, responseHeaders, redirectedRequestId}` → `Fetch.getResponseBody` → `Fetch.continueResponse` (EXP) or `continueRequest` | Bodies taken in the browser before the page consumes them; survives frame teardown | This is **interception**: every match waits for your reply, so one bug freezes the page. Add a per-request watchdog that continues automatically, and call `Fetch.disable` first on teardown. Enable it per child **before** `runIfWaiting`. Never match EventSource, Media or long-poll (`getResponseBody` waits for the full body and hangs). Redirects have no body; memory-cache hits never pause. If content-length is over the cap, continue without the body. Never use `takeResponseBodyAsStream`: afterwards the request cannot be continued as-is. Changes timing, so make it an opt-in deep mode. Continuing after `getResponseBody` on M120 is U. | med–high | V / U |
| **P1** | WebSocket: `webSocketCreated{url, initiator}`, `webSocketWillSendHandshakeRequest`, `webSocketHandshakeResponseReceived`, `webSocketFrameSent` / `webSocketFrameReceived{response{opcode, mask, payloadData}}`, `webSocketFrameError`, `webSocketClosed` | Real-time entitlement and metering channels | `payloadData` is a whole message: UTF-8 if opcode is 1, otherwise base64. Cap frames per socket and count what is dropped. | low–med | V |
| **P1** | Other transports: `eventSourceMessageReceived{eventName, eventId, data}`; `webTransportCreated` / `ConnectionEstablished` / `Closed` (metadata only); ResourceType `Ping`, `CSPViolationReport`, `Preflight` and initiator type `preflight`; `loadingFailed{blockedReason, corsErrorStatus{corsError, failedParameter}}`; `requestServedFromCache`; `trustTokenOperationDone`, `signedExchangeReceived`, `subresourceWebBundle*` (EXP); `Network.enableReportingApi{enable:true}` → `reportingApiReportAdded` / `Updated{report{type, destination, body}}` (EXP) | SSE content, beacons, CORS failures, reporting endpoints | WebTransport stream and datagram payloads are not exposed. | low | V |
| **P1** | `Debugger.enable{maxScriptsCacheSize}` → `scriptParsed{scriptId, url, executionContextId, hash, sourceMapURL, hasSourceURL, isModule, length, stackTrace (EXP), scriptLanguage, embedderName}`, `scriptFailedToParse`; `Debugger.getScriptSource` → `scriptSource` / `bytecode` | Every script: eval, `new Function`, inline, injected, worker (per session), wasm | Call **`Debugger.setSkipAllPauses{skip:true}` immediately**: anti-DevTools `debugger;` loops would otherwise pause the page. `hash` is V8-internal, not SHA-256, and scriptIds are per run, so key by sha256 of the source. Fetch source lazily: url-less/eval scripts, or scripts the Network layer missed. Bundles that use eval can emit thousands of events. | high | V |
| **P1** | Diagnostics: `Audits.enable` (EXP) → `issueAdded{issue{code: CookieIssue\|MixedContentIssue\|BlockedByResponseIssue\|HeavyAdIssue\|ContentSecurityPolicyIssue\|CorsIssue\|DeprecationIssue\|GenericIssue…, details}}`; `Log.enable` → `entryAdded{source, level, text, url, networkRequestId, workerId}`; Electron `'console-message'` (level, message, line, sourceId) | CSP, CORS, cookie, mixed-content and browser intervention evidence | `Runtime.consoleAPICalled` / `exceptionThrown` need `Runtime.enable`. Bot detectors reportedly detect `Runtime.enable` through console-serialization side effects (community reports, U on M120). Default to `Log` plus Electron console instead. `Runtime.evaluate` and `runIfWaitingForDebugger` work without `Runtime.enable`. | low | V / U |
| **P1** | TLS: `response.securityDetails{protocol, cipher, subjectName, sanList, issuer, validFrom, validTo, signedCertificateTimestampList, certificateTransparencyCompliance, encryptedClientHello}`, `Network.getCertificate{origin}` (EXP) → DER chain; `Security.visibleSecurityStateChanged` (EXP; `securityStateChanged` is deprecated) | Per-endpoint TLS evidence | Read straight from `responseReceived`; nothing to enable. | low | V |
| **P1** | Page: `frameAttached{stack}`, `frameNavigated{frame{securityOrigin, adFrameStatus, crossOriginIsolatedContextType}, type}`, `frameRequestedNavigation`, `navigatedWithinDocument` (pushState), `lifecycleEvent` (needs `Page.setLifecycleEventsEnabled`), `windowOpen{url, windowFeatures, userGesture}`, `javascriptDialogOpening`, `backForwardCacheNotUsed` | SPA navigations, who created which iframe, popup intent | `Page.downloadWillBegin` is deprecated, and `Browser.downloadWillBegin` exists only on the browser target, so use session `'will-download'`. Resolve dialogs with `Page.handleJavaScriptDialog{accept:false}`. | low | V |
| **P2** | Snapshots: `DOMSnapshot.captureSnapshot{computedStyles:[display, visibility, opacity, filter, clip-path, overflow, position, z-index, pointer-events, content-visibility], includeDOMRects, includePaintOrder}`; `DOM.getDocument{depth:-1, pierce:true}`; `Accessibility.getFullAXTree{frameId}` (EXP) | Objective "present but hidden" evidence (blurred, clipped, covered text), shadow DOM, what screen readers expose | Covers same-process frames only: run it **per iframe session**. Output can be tens of MB, so run once at the end, write straight to disk, and cap it. | high | V |
| **P2** | Storage: `DOMStorage.enable` → `domStorageItemAdded` / `Updated` / `Removed` / `ItemsCleared` (EXP); `Storage.getStorageKeyForFrame`; `IndexedDB.requestDatabaseNames` / `requestDatabase` / `requestData`; `CacheStorage.requestCacheNames` / `requestEntries` / `requestCachedResponse`; `Storage.trackIndexedDBForStorageKey` / `trackCacheStorageForStorageKey` → `*ContentUpdated`; `Storage.getCookies` (`Network.getAllCookies` is deprecated); `ServiceWorker.enable` → `workerRegistrationUpdated` / `workerVersionUpdated` / `workerErrorReported`; Electron `session.cookies.on('changed', (e, cookie, cause, removed))`, `session.serviceWorkers.getAllRunning()` | Storage and cookie writes over time with **no page hooks**, including `document.cookie`; meter counters in IndexedDB or Cache; SW scripts and scopes | Electron's `Cookie` type has no `partitionKey`, so use CDP `Storage.getCookies` for that. | low (events) to med (dumps) | V |
| **P2** | Timing hooks: `Page.addScriptToEvaluateOnNewDocument{source, worldName:'rs_obs', runImmediately}` running an **isolated-world** MutationObserver (paywall insertion time, selector, style toggles); read it back with `Page.createIsolatedWorld{frameId, worldName}` + `Runtime.evaluate{contextId, returnByValue}`; `PerformanceTimeline.enable{eventTypes:['layout-shift', 'largest-contentful-paint']}` (EXP) | When and how the paywall appears | **Do not monkey-patch fetch, XHR, history or storage in the main world**: it changes the page's JS and is detectable. CDP already covers those (`navigatedWithinDocument`, DOMStorage, Network `initiator.stack`). That reusing the same world name returns the same context is U. `Runtime.addBinding{executionContextName}` (EXP) may need `Runtime.enable` (U). Listening to `postMessage` from the isolated world is U. | low | V / U |
| **P2** | Visual: `Page.captureScreenshot{format:'jpeg', quality, clip, captureBeyondViewport (EXP)}`, `webContents.capturePage(rect)`; `Page.startScreencast` (EXP) + `screencastFrameAck` | Visual evidence | Prefer 3–4 timed screenshots (DOMContentLoaded, load, settle, paywall mutation). The screencast must ack every frame and is heavy. Hidden-window paint is U, so check for blank images. | med | V |
| **P3** | Separate, labelled passes: `Emulation.setScriptExecutionDisabled{value:true}` (no-JS pass: is the content in the server HTML?), `Network.setCacheDisabled{true}` (cold cache so every request gets a body and ExtraInfo), `Network.setBypassServiceWorker{bypass:true}` (EXP), `Network.emulateNetworkConditions`, `Emulation.setDeviceMetricsOverride` / `setTimezoneOverride` / `setLocaleOverride` / `setUserAgentOverride` | Differential evidence | These change conditions: never mix them into the baseline, and keep the honest UA by default. | low | V |
| **P3** | Electron events: `setWindowOpenHandler(details{url, frameName, features, disposition, referrer, postBody})`, `'did-create-window'`, app `'web-contents-created'` (attach the debugger as early as possible), `'will-navigate'`, `'will-frame-navigate'`, `'did-start-navigation'`, `'did-redirect-navigation'`, `'did-frame-navigate'`, `'did-navigate-in-page'`, `'frame-created'`, `'render-process-gone'`, `'unresponsive'`, `'certificate-error'`, `'login'` (log it, `callback()` with no credentials), `'select-client-certificate'`, `'will-prevent-unload'`, `'will-download'`, `setPermissionRequestHandler` / `setPermissionCheckHandler` (log, then deny), `mainFrame.framesInSubtree` | Popups, auth challenges, crashes (mark the evidence incomplete), permission requests | Allow popups hidden in the same partition: PayPal relies on `opener`/postMessage. Do **not** use `protocol.handle`, `net.request` or `contentTracing`: they generate traffic or are heavy. | low | V |
| **P3** | `CSS.enable` (after `DOM.enable`) → `styleSheetAdded{header{styleSheetId, sourceURL, isInline, isConstructed, ownerNode}}`, `CSS.getStyleSheetText`; `Page.getResourceTree` / `getResourceContent` (EXP); `Preload.enable`; `FedCm.enable` → `dialogShown`; `BackgroundService.startObserving{service:'paymentHandler'…}` | Inline and constructed hiding CSS; resources loaded before Network was enabled; speculation-rules prefetches; federated login | — | med | V |

## Recommended capture engine

**Before navigation, Electron level:**
- `netLog.startLogging` (default mode).
- Non-blocking webRequest listeners.
- `cookies.on('changed')`, `setWindowOpenHandler`, permission handlers, `'will-download'`, the webContents events above.

**Root session (after the existing `about:blank` step), in order:**
1. `dbg.on('message')` and `dbg.on('detach')`, then `attach('1.3')`.
2. `Target.setAutoAttach{autoAttach:true, waitForDebuggerOnStart:true, flatten:true}`.
3. `Target.setDiscoverTargets{discover:true}`.
4. `Network.enable{maxTotalBufferSize:24e6, maxResourceBufferSize:4e6, maxPostDataSize:65536}`, then `Network.enableReportingApi`.
5. `Page.enable`, `Page.setLifecycleEventsEnabled`, then `addScriptToEvaluateOnNewDocument` (storage seed plus the isolated observer).
6. `Audits.enable`, `Log.enable`, `DOMStorage.enable`, `ServiceWorker.enable`.
7. Deep pass only: `Debugger.enable{maxScriptsCacheSize:16e6}` + `setSkipAllPauses`, `DOM.enable` + `CSS.enable`, `Fetch.enable`.
8. Navigate.

**Multiplexing child sessions:**
- Keep a registry: `sessions: Map<sid, {targetId, type, url, parentSid, openerId, state}>`.
- On `Target.attachedToTarget` (it arrives on the parent's sid), run this per type, each step through `cdpSend(..., sid)` with `Promise.allSettled` and a 3s budget:
  - **iframe/page:** `setAutoAttach` (recursive), `Network.enable`, `Page.enable`, lifecycle, Audits, Log, DOMStorage, plus Debugger and Fetch in deep mode.
  - **worker / shared_worker / service_worker:** `Network.enable` (ignore errors), Debugger in deep mode, `setAutoAttach`.
  - **Always** `Runtime.runIfWaitingForDebugger` in `finally`.
- On `detachedFromTarget`, mark the session closed and count its unfinished body fetches as lost.
- Track in-flight requests and network idle across all sessions plus webRequest.

**Teardown:**
1. `Fetch.disable`.
2. Per session: DOMSnapshot, the observer readback, Storage/IndexedDB/Cache dumps.
3. `Storage.getCookies`.
4. Detach, then `stopLogging`.

**Storage: append-only NDJSON plus content-addressed blobs.** Write with `fs.createWriteStream` and respect backpressure. Keep only small indexes in memory (`key → {url, status, mime}`). Never `JSON.stringify` large payloads: write script sources and bodies straight to blob files. Event line shape:

```
{"v":1,"seq":n,"wall":ms,"mono":cdpTs,"pass":"guest|auth|nojs","src":"cdp|webRequest|electron|derived",
 "sid":"…","tt":"page|iframe|worker|service_worker|shared_worker","m":"Network.responseReceivedExtraInfo",
 "key":"sid:requestId","p":{…redacted params…},"blob":{"sha256":"…","len":n,"b64":bool,"trunc":bool,"via":"Network.getResponseBody|Fetch.getResponseBody|Debugger.getScriptSource"}}
```

- **Redaction at write time:** values of Cookie, Set-Cookie, Authorization, `*token*`, `*key*` and bearer strings become `{len, sha256_8}`; names are kept.
- **Caps:** per category (WebSocket frames per socket, script sources, snapshot bytes). Every drop writes an `rs.dropped{reason, count}` line, so the report can state coverage honestly instead of silently missing evidence.

**HAR 1.2, built offline from the NDJSON:**

| HAR field | Source |
|---|---|
| `pages[]` | `frameNavigated` (main frame); `pageTimings` from `domContentEventFired` / `loadEventFired` |
| `startedDateTime` | `wallTime` |
| `request.headers` / `cookies` | ExtraInfo raw headers / `associatedCookies` without `blockedReasons` |
| `request.postData` | `postDataEntries` |
| `response.status` | ExtraInfo `statusCode` |
| `response.headers` | ExtraInfo `headers` |
| `response.httpVersion` | `response.protocol` |
| `content.size` | sum of `dataReceived.dataLength` |
| `content.text` + `encoding` | blob |
| `redirectURL` | Location header |
| `bodySize` | `encodedDataLength` |
| `serverIPAddress` | `remoteIPAddress` |
| `connection` | `connectionId` |
| `timings` | from `response.timing`: dns, connect, ssl, send, wait (`receiveHeadersEnd`), receive (`loadingFinished.timestamp − requestTime − receiveHeadersEnd/1000`) |
| extensions | `_initiator`, `_resourceType`, `_priority`, `_webSocketMessages[{type:'send'\|'receive', time, opcode, data}]`, `_sessionId`, `_targetType`, `_fromServiceWorker`, `_securityDetails` |

**Performance on the 2015 Air:**
- **Low cost:** Network, ExtraInfo, Page, Audits, Log, DOMStorage, webRequest, netLog (default mode).
- **Medium:** auto-attach, Fetch, CSS/DOM, screenshots.
- **High:** Debugger, DOMSnapshot, the AX tree, screencast, netLog in `everything` mode.
- Run the guest/baseline pass with low and medium domains only, and enable the high-cost domains only in the authorized deep pass.

Sources: [npm devtools-protocol](https://www.npmjs.com/package/devtools-protocol), [electron web-request.md v28.3.3](https://github.com/electron/electron/blob/v28.3.3/docs/api/web-request.md), [electron_api_debugger.cc v28.3.3](https://github.com/electron/electron/blob/v28.3.3/shell/browser/api/electron_api_debugger.cc), [api-debugger-spec.ts v28.3.3](https://github.com/electron/electron/blob/v28.3.3/spec/api-debugger-spec.ts), [Chromium 120 inspector_network_agent.cc](https://github.com/chromium/chromium/blob/120.0.6099.291/third_party/blink/renderer/core/inspector/inspector_network_agent.cc), [chrome.debugger docs (flatten / auto-attach is not recursive)](https://developer.chrome.com/docs/extensions/reference/api/debugger).
