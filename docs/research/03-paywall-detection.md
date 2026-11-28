# Passive security-posture checks for reverse-scanner (paywall/payment focus)

Notation: **Evidence → rule (P/W/F) → severity; FP = false-positive caveat.** PP = payment page (card input, PSP iframe/SDK, or checkout call observed). ↑ = raise one severity level on PP or account pages. I checked the CDP field names against `devtools-protocol@0.0.1232444` (≈ Chromium 120, the engine in Electron 28).

## 0. Evidence gaps in the current code (fix these first)
- `requestWillBeSent.headers` has no Cookie header, so the Cookie check in `inferAuthContext` is almost always false. Use `Network.requestWillBeSentExtraInfo{associatedCookies,headers}` and `responseReceivedExtraInfo{headers,blockedCookies[{blockedReasons,cookieLine}],cookiePartitionKey}` to get the raw Cookie and Set-Cookie headers. CDP joins repeated headers with `\n`. Lowercase header names before matching.
- **Bug that distorts cookie evidence:** `applyCookies` passes `domain` for every cookie. Electron 28's typings say the domain "will be normalized with a preceding dot", and `sameSite` defaults to `lax` when not passed. As a result, host-only cookies are restored as domain cookies, `__Host-` cookies fail without any message (`.catch(()=>{})`), and SameSite=None becomes Lax. Fix: save `hostOnly` and `sameSite`, and leave out `domain` when the cookie is host-only. Analyse cookie attributes from the login-partition cookie store or the raw Set-Cookie lines, never from the restored copies.
- Keep the values of an allowlist of security headers (redact Set-Cookie and Authorization). Capture bounded bodies for responses with status ≥400. In the guest pass, keep status, headers and the body sha256 for each endpoint. Run domscan in an isolated world, because main-world results can be spoofed by the page.

## 1. Response security headers
**CSP.** Evidence: `content-security-policy`, `-report-only`, `<meta http-equiv>`, `Network.getSecurityIsolationStatus().csp[{effectiveDirectives,isEnforced,source}]` (experimental), and `Audits.issueAdded` ContentSecurityPolicyIssue `{violatedDirective,isReportOnly,blockedURL}`.
- No enforced CSP on a document → F, Med (↑High on PP).
- Report-Only policy only → W, Low (it monitors but blocks nothing).
- Rules taken from the Google csp-evaluator source:

| Condition | Severity |
|---|---|
| `'unsafe-inline'` in script-src* | High (Info when a nonce or hash makes browsers ignore it) |
| `'unsafe-eval'` | Med |
| `*`, `http:`, `https:` or `data:` in script-src, object-src or base-uri | High |
| object-src missing, script-src missing, or base-uri missing when nonces/hashes are used | High |
| Allowlisted hosts with known JSONP/Angular bypasses | High |
| Allowlist of other hosts, or `'self'` | Med-maybe |
| Nonce shorter than 8 characters, or `http://` sources | Med |
| No reporting directive, or deprecated directives | Info |

- Strict CSP (nonce or hash + `'strict-dynamic'` + `object-src 'none'` + `base-uri 'none'` or `'self'`) → P (ASVS 5.0 3.4.3).
- Same nonce in the auth and guest documents (compare hashes) → F, High: the nonce is static or cached.
- Neither frame-ancestors nor XFO → F, Med (↑High, because purchase or cancel actions can be clickjacked). A meta CSP cannot set frame-ancestors, report-uri or sandbox.
- On PP: no `form-action` → W, Med (injected-form skimming); `connect-src` or `img-src` set to `*` or `https:` → W, Low (exfiltration channel).
- FP: PSPs need specific sources, e.g. Stripe needs `script-src js.stripe.com` and `frame-src js.stripe.com hooks.stripe.com`. Stripe also asks merchants to attest that a CSP is deployed (from search results only).

**HSTS** (only counts on HTTPS responses).
- max-age ≥31536000 → P (ASVS 3.4.1).
- 15768000–31535999 → W, Low (Observatory scores this 0).
- Lower value, invalid header, or missing → F, Med. `max-age=0` → F.
- No includeSubDomains → W, Low.
- preload + includeSubDomains + max-age ≥1y → Info, "preload-eligible".
- In a fresh in-memory partition, a first `http://` hop answered with 307 + `Non-Authoritative-Reason: HSTS` suggests the host is on the static preload list (inference). Score only the target's registrable domain.

**Other headers**
- **XFO:** DENY or SAMEORIGIN → P. ALLOW-FROM → W (modern browsers ignore it). Invalid → F. CSP frame-ancestors supersedes XFO (ASVS 3.4.6).
- **XCTO:** `nosniff` on all responses, especially scripts and JSON. Missing → W, Low (ASVS 3.4.4). Count once per host + MIME type.
- **Referrer-Policy:** check the header, meta tag and per-request `Request.referrerPolicy`. no-referrer, same-origin or strict-origin* → P. Absent → Info (Chromium defaults to strict-origin-when-cross-origin). `unsafe-url`, `no-referrer-when-downgrade` or `origin-when-cross-origin` → W, Med. A third-party request whose `Referer` (from ExtraInfo) carries a tokenised path or query → F, High.
- **Permissions-Policy:** Info. On PP, `payment` should allow self plus PSP origins; FP: `payment=()` breaks Apple Pay and Payment Request. Unrestricted camera, mic or geolocation → Low.
- **COOP:** same-origin or same-origin-allow-popups on documents → P (ASVS 3.4.8, L3). Missing → Low. FP: `same-origin` can break PayPal and 3DS popups.
- **CORP:** same-origin or same-site on authenticated JSON → P. Missing → Low (ASVS 3.5.8). COEP → Info.

**Caching of authenticated or entitlement responses.** In scope when the request carried unblocked `associatedCookies` or an Authorization header, and the response differs between guest and auth or contains PII or entitlement keys.
- `no-store` or `private` → P.
- `public`, `s-maxage>0`, or `max-age>0` without `private` → F, High.
- No Cache-Control → W, Med.
- Shared-cacheable without `Vary: Cookie/Authorization` → F.
- CDN hit evidence (`cf-cache-status: HIT`, `x-cache: Hit`/`TCP_HIT`, `x-vercel-cache`, `age>0`, `cdn-cache-control`, `surrogate-control`) on a personalised or premium response → High, inferred cross-user leak.
- Set-Cookie on a shared-cacheable response → High.
- `fromServiceWorker` / `cacheStorageCacheName` on premium content → Info.
- FP: CDN edge keying is not observable.

**Disclosure headers**
- `server` with a version, `x-powered-by`, `x-aspnet(mvc)-version`, `x-generator`, `x-runtime`, `via`, `x-envoy-*`, or private IPs → Low. The OWASP `headers_remove.json` list covers these.
- `x-debug-token(-link)` or `sourcemap` / `x-sourcemap` → Med. Feed these into the source-map step.

**Lower-priority headers**
- **Clear-Site-Data:** NOT OBSERVED unless the operator logs out by hand during recording. If logout is observed and the header is absent → Low.
- **NEL, Report-To, Reporting-Endpoints:** Info. `Network.enableReportingApi` (experimental) captures reports that are generated.
- **X-XSS-Protection:** Info (deprecated).

## 2. Cookies
Evidence: Set-Cookie lines, `blockedCookies`, `Network.getCookies` → `{size,session,sameSite,partitionKey,sourceScheme,priority}`, Audits CookieIssue, and Electron's `hostOnly`.
- **Classify (INFERRED)** by name and by value shape (JWT, base64 JSON, boolean):
  - session/auth: `sess|sid|auth|token|jwt|remember|refresh|PHPSESSID|JSESSIONID|connect.sid|_session$|next-auth`
  - csrf: `csrf|xsrf`
  - entitlement: `premium|subscri|plan|tier|entitle|member|paid`
  - meter: `meter|views_left|article.*count|free_reads`
  - vendor names such as Piano `__tac`/`xbc` are unverified.
- **No Secure:** auth cookie → High (Observatory −40); other cookies → Med. `sourceScheme: NonSecure` → F.
- **No HttpOnly on an auth cookie** → High (ASVS 3.3.4; Observatory −30). If the cookie name also appears in `document.cookie`, report "auth cookie readable by JS" as High, CONFIRMED.
- **SameSite:**
  - None without Secure → the browser blocks it (`SameSiteNoneInsecure`); Low, broken config.
  - Auth cookie with no SameSite → W, Med (Lax-by-default leaves a 2-minute window for POST).
  - Session cookie with SameSite=None → W, Med. FP: 3DS ACS POST-back and PSP iframes can justify it.
  - CSRF cookie with no SameSite → Med (Observatory −20).
- **Prefixes:** `__Host-` needs Secure, Path=/ and no Domain; `__Secure-` needs Secure. Violations show as `InvalidPrefix` → Low. Session cookie without `__Host-` → Info/Low (ASVS 3.3.3, L2). `__Http` / `__HostHttp` prefixes need Chrome 140+, so Electron 28 does not enforce them → Info.
- **Domain scope:** an auth cookie set on the parent domain (`hostOnly=false`) → Med. Every subdomain, including takeover-prone or third-party-hosted ones, can read or overwrite it.
- **Lifetime:** persistent auth cookie lasting more than 30 days → Low. Session ID unchanged across the manual login (compare pre- and post-login hashes in the login window) → Med (session fixation).
- **Partitioned** → Info. **Size:** name + value >4096 bytes → Low (ASVS 3.3.5).
- **Tamperable client state:** entitlement, meter or plan values in readable cookies or localStorage (unsigned JSON or boolean) → Med, "client state observed; whether the server trusts it is NOT OBSERVED". For JWTs, decode only the claim names; `alg:none` → High. Never modify these values.

## 3. Token storage and auth
- Tokens (JWT shape or key regex) in localStorage, sessionStorage or IndexedDB (e.g. `firebaseLocalStorageDb`) → Med. Refresh token stored there → High.
- Token, JWT, `code` or session ID in the URL query or `Request.urlFragment` → Med. The same URL in a Referer or sent to a third party → High.
- Authorization header (record the scheme only): sent to a host that is neither first-party nor the IdP → High. `Basic` → W.
- **CSRF**, for first-party POST/PUT/PATCH/DELETE requests that use cookie auth. Signals that count as protection:
  - a token header: `x-csrf-token`, `x-xsrf-token`, `x-requested-with`
  - a token body field: `csrf`, `_token`, `authenticity_token`, `__RequestVerificationToken`
  - a JSON content type
  - a Lax or Strict session cookie
  - bearer-only auth

  No signal + a simple content type + SameSite None or missing → Med CANDIDATE. Server-side Origin and Sec-Fetch checks cannot be observed (ASVS 3.5.1–3.5.3).
- **OAuth/OIDC**, from authorize URLs and token-request keys:
  - `response_type` contains `token` → Med (RFC 9700 deprecates the implicit grant).
  - Browser client with no `code_challenge` → Med.
  - `code_challenge_method=plain` → Med (only S256 is secure).
  - No `state` → Med.
  - `id_token` without `nonce` → Med.
  - `redirect_uri` on another origin → Info.
- **Logout:** observable only when the operator logs out by hand in a recorded window (revoke or end_session call, cookies expired, Clear-Site-Data). Otherwise NOT OBSERVED.
- `Runtime.consoleAPICalled` output containing token or client_secret shapes → High.

## 4. CORS
Evidence: `access-control-*`, `vary`, `timing-allow-origin`, resourceType `Preflight`, and Audits CorsIssue `corsErrorStatus`.
- ACAO `*` + ACAC true → Low. Browsers reject it, but it points to reflection logic.
- ACAO `null` + credentials → High.
- ACAO equals our Origin + credentials → Info. Whether arbitrary origins are reflected is NOT TESTED.
- Dynamic ACAO without `Vary: Origin` → Med (cache poisoning).
- ACAO `*` on responses with PII or an auth difference → Med (ASVS 3.4.2).
- `Timing-Allow-Origin: *` on authenticated responses → Low (XS-Leaks).
- FP: we only ever see our own Origin, and PSP APIs use CORS legitimately.

## 5. Transport and TLS
Evidence: `Response.securityDetails{protocol,keyExchange,keyExchangeGroup,cipher,mac,subjectName,sanList,issuer,validFrom,validTo,signedCertificateTimestampList,certificateTransparencyCompliance,serverSignatureAlgorithm,encryptedClientHello}`, plus `securityState`, `protocol` and `remoteIPAddress`.
- TLS 1.2 or 1.3 with an AEAD cipher → P. The negotiated version is not the server's full supported set, and enumerating that set is an active test.
- Certificate expiring within 14 days → W. Expired → F. CT `not-compliant` → W. Record the issuer per host for the diff.
- Mixed content (Audits MixedContentIssue `resolutionStatus`, `Request.mixedContentType`): blocked or auto-upgraded → Low; actually loaded → Med. An `http:` form action on PP → High.
- HTTP→HTTPS: first hop 301 or 308 → P. 302 or 307 → W, Low. First hop to another host → W, Low. No HSTS on the first HTTPS response → W. This needs an `http://` start URL, so make it opt-in.
- Insecure `securityState` → High. Never ignore certificate errors.

## 6. Third-party scripts and payment-page integrity
- **Inventory.** `Debugger.scriptParsed{url,hash,executionContextAuxData.frameId,isModule,length}` also catches injected and eval'd scripts. CDP says the hash is SHA-256, but whether it matches the served bytes is unverified. Also:
  - Compute an SRI-format sha384 over `getResponseBody`.
  - Join `initiator.stack` to get the loader chain (e.g. GTM loaded X).
  - Record the DOM `integrity`, `crossorigin` and `nonce` attributes.
  - Set `Debugger.setSkipAllPauses(true)` so `debugger;` traps in the page don't stall the scan.
- **SRI:** third-party script without it → Low (Med on PP). FP: Stripe.js must be loaded live from js.stripe.com (no bundling or self-hosting); the PayPal SDK, GTM and Segment are dynamic by design.
- **Tag managers** (GTM, Tealium, Adobe Launch, Segment, Ensighten): in the same document as card fields → High; on a PP whose card fields are in PSP iframes → Med.
- **Session replay** (Hotjar, FullStory, Clarity, LogRocket, ContentSquare) on PP or account pages → Med. Masking settings cannot be observed.
- **Listeners.** Call `DOMDebugger.getEventListeners(objectId, depth:-1, pierce:true)` on card, password and email inputs, forms, document and window, and map `scriptId` to a URL.
  - Third-party key, input, change, blur, paste or submit listeners on sensitive inputs → High, INFERRED.
  - Third-party document-level capture listeners → Med.
  - FP: React and Vue delegate events at the root; autotrack and APM tools also add listeners.
- **Other skimming signals.** A form action pointing to a third-party host that is not the PSP → High. Native APIs replaced (`fetch`, `XHR.send`, `form.submit`; check from the isolated world) → Info, because APMs also patch them.
- **What the tool can supply for PCI** (it supports these requirements but does not satisfy them):
  - 6.4.3: the inventory, integrity evidence, and an empty authorization/justification column for the merchant to fill.
  - 11.6.1: a baseline JSON of script hashes and security-impacting headers (CSP, CSP-RO, HSTS, XFO, XCTO, Referrer, Permissions, COOP/CORP), with a diff between scans.
  - Caveats: each scan is one user agent from one location, and skimmers can cloak. Secondary sources say the requirements have been mandatory since 2025-03-31 and checks must run at least weekly or per a 12.3.1 risk analysis. In v4.0.1, SAQ A replaced 6.4.3/11.6.1 with a criterion that the site is "not susceptible to attacks from scripts". Per FAQ 1588 this applies to iframe merchants, not redirect merchants.

## 7. Payment integration
- **PSP detection:** js/checkout/buy/billing.stripe.com, braintreegateway.com, checkoutshopper-*.adyen.com, paypal.com/sdk/js, cdn.checkout.com, js.recurly.com, js.chargebee.com, cdn.paddle.com, web.squarecdn.com, js.authorize.net, pay.google.com, `ApplePaySession`.
- **Where the card fields are.** Scan all inputs, not just `document.forms`: `autocomplete=cc-*`, names matching card/cc/pan/cvc/cvv/exp, `data-stripe`, `data-encrypted-name`. Inferred scope:
  - Fields only in PSP-origin iframes, or a redirect to the PSP → "consistent with SAQ A".
  - The top frame tokenises the card itself (e.g. `card[number]` sent to api.stripe.com/v1/tokens) → "consistent with A-EP".
  - Card keys POSTed to a first-party endpoint → "consistent with SAQ D", High.
  - Always label this as inference: it is not a compliance determination.
- **Client-supplied amount.** Flatten POST bodies to depth ≥3 for first-party checkout and subscription calls and for client-side PSP order creation. Look for keys like amount, unit_amount, price, total, currency, discount, coupon, quantity or trial.
  - Raw numeric amount → Med CANDIDATE, reported as "client-supplied amount observed".
  - price_id or plan_id → Info.
  - Never tested.
- **Stripe client_secret** (`pi_…_secret_…`, `seti_…_secret_…`):
  - In merchant JSON → Info (by design).
  - In storage or cookies, the console, the dataLayer, or third-party requests → High (Stripe: do not store, log, or embed it in URLs).
  - `payment_intent_client_secret` on the return_url is appended by Stripe; flag it only if that page leaks the URL to a third party.
- **Keys.** `pk_test_` on production → Low. Add `whsec_` and Adyen `AQE…` API keys to secrets.js as Critical. Adyen clientKey and Braintree tokenization keys are public by design.
- **Webhook paths and redirect parameters.** Webhook paths found in JS → Info; do not call them. Redirect parameters (success_url, cancel_url, return_url, redirect_uri, next, returnTo, callback) with an absolute off-site value → Low, "open-redirect candidate, not tested" (ASVS 3.7.2).
- **Idempotency-Key, 3DS and billing portal.** An Idempotency-Key header and 3DS hosts (hooks.stripe.com, cardinalcommerce.com) → Info. A leaked billing-portal session URL → Med.
- **Entitlement.**
  - Guest DOM or API already holds the premium content, hidden by an overlay or blur (guest word count ≈ auth) → High: delivery CONFIRMED, gating INFERRED.
  - Same endpoint returns the same status and body hash for guest and auth → "no authorization difference observed".

## 8. Access-control observations
- For each endpoint seen in both passes, compare status, size, sha256 and keys. Identical results on a user-type endpoint → Med, INFERRED. A guest 200 that contains PII → High CANDIDATE.
- Sequential numeric IDs, UUIDv1 or ObjectIds in URLs → Info, "IDOR candidate" (WSTG-ATHZ-04). Exposed `cus_`, user or account IDs → Info.
- PII counts by type in bodies, URLs and storage (email, phone, IBAN, DOB, address keys). PII in URLs → Med. A Luhn-valid PAN in a first-party response → Critical.
- Stack traces or debug pages in 4xx/5xx bodies (Traceback, `at f (x.js:1:2)`, SQLSTATE, ORA-, `DEBUG = True`) → Med.
- Dev builds, `webpack-hmr`, or graphiql/actuator endpoints the app itself called → Med.
- GraphQL `__schema` returned to a query the app itself issued → Low, "introspection enabled (observed)".
- JSONP → Low (ASVS 3.5.6). PII in JavaScript responses → Med (XSSI, 3.5.7).
- API versions and rate-limit headers → Info.

## 9. Well-known resources
Recommendation: an opt-in "Public metadata" toggle, off by default but offered prominently. GET only, from the guest partition (no cookies), on the target origin only, size-capped, and logged in the methodology section. Always use the zero-request sources: `Page.getAppManifest` and files the page itself links to.
- robots.txt: Disallow paths → Info.
- sitemap: count only.
- security.txt (RFC 9116): Contact and Expires are required. Missing → Info; expired → Low.
- openid-configuration / oauth-authorization-server: `token` in `response_types_supported`, or no S256 → Low.
- humans.txt, ads.txt and app-ads.txt, AASA and assetlinks (app deep-link paths), gpc.json → Info.

Probing sensitive paths (/.git/HEAD, /.env, /server-status, backups, /actuator, /.DS_Store) is forced browsing (WSTG-CONF-04/05). Exclude it from observe-only mode.

## 10. Privacy and consent
The guest pass shows the pre-consent state; the auth pass shows whatever the operator chose during login.
- **CMP detection:**
  - OneTrust: cdn.cookielaw.org, `OptanonConsent`
  - Didomi: `window.Didomi`
  - Usercentrics: `UC_UI`
  - Quantcast: cmp.quantcast.com
  - Sourcepoint: privacy-mgmt.com, `_sp_`
  - Cookiebot
  - Also `__tcfapi`, `__gpp`, `euconsent-v2`. Some of these names are unverified.
- **Trackers before consent:** ad or analytics requests in the guest pass with no consent cookie → Med. FP: it depends on jurisdiction, because the scan's location changes how the CMP behaves.
- **Consent Mode:** record the raw `gcs` (G1xy: ad and analytics, 1 = granted) and `gcd` from /g/collect and ads hits. G100 means cookieless pings with consent denied, which is by design. Granted before any interaction → Med. How to decode the `gcd` letters is unverified.
- **GPC/DNT:** a script reading `globalPrivacyControl` → Info. An optional pass could send `Sec-GPC: 1` and diff the third-party requests.
- **Fingerprinting and fraud tools** (FingerprintJS, ThreatMetrix, Sift, Forter, HUMAN, DataDome, m.stripe.network) → Info. These are legitimate on PP.
- **Email or 64-hex values in pixel parameters** (`em`, `ud[em]`, `user_data`) → Med. Report counts only.

## Scoring model
- Each finding has a severity (Critical / High / Med / Low / Info), a confidence and a context. The context rule (↑ on PP, account pages or authenticated responses) raises severity one level.
- Confidence levels:
  - **Confirmed:** a misconfiguration observed directly.
  - **Inferred:** based on a heuristic.
  - **Candidate:** needs active verification, which is never done.
- Deduplicate on (check, host, resource class), not on each response.
- Produce two outputs and never merge them:
  - **(a) Header posture grade, compatible with Mozilla Observatory.** Start at 100. Examples of points:

    | Check | Points |
    |---|---|
    | CSP missing / unsafe-inline / strict | −25 / −20 / +5 to +10 |
    | HSTS missing / under 6 months / preloaded | −20 / −10 / +5 |
    | Session cookie without Secure / without HttpOnly | −40 / −30 |
    | XFO missing / via CSP | −20 / +5 |
    | XCTO | −5 |
    | Referrer-Policy | −5 to +5 |
    | SRI | −50 to +5 |
    | CORS universal access | −50 |

    Bonuses apply only at a score of 90 or more. A+ is 100 or more, F is under 25. These values are the legacy GitHub table; the current MDN v2 values are unverified.
  - **(b) Risk rating.** The highest severity plus counts. Points: Critical 40, High 20, Med 8, Low 3, multiplied by confidence (1 / 0.5 / 0.25), with a cap per category.

## Report layout (Part II after the current §17)
- S0 Posture summary: grade, top findings, page class, NOT-tested list
- S1 TLS
- S2 Headers: a matrix per document and per API host, plus the CSP breakdown
- S3 Authenticated caching
- S4 Cookie table: name, class, Secure, HttpOnly, SameSite, prefix, scope, expiry, size, JS-readable
- S5 Storage and tokens
- S6 Auth flow: OAuth, CSRF signals, rotation, logout
- S7 CORS and isolation
- S8 Script inventory and integrity, diff, PCI support table
- S9 Payment integration
- S10 Guest-vs-auth access diff
- S11 Disclosure
- S12 Privacy
- S13 Browser-reported issues: Audits, CSP violations, Reporting API
- S14 Out of scope / not tested

Format for each finding: ID, title, severity, confidence, evidence (redacted URL, header line, CDP field, requestId), references (ASVS 5.0, WSTG, PCI, Observatory), FP notes, "Not tested: …". Also write a baseline JSON for diffing between scans.

## Must stay out of observe-only mode
Anything below belongs only in a separate ACTIVE module. That module needs a written scope attestation, a confirmation on every run, a full request log, GET/HEAD only, a rate limit, and its own report section.
- Forced browsing and wordlists (/.git, /.env, backups, admin or actuator paths).
- Sending a foreign or `null` Origin to prove CORS reflection. Method tampering (TRACE, PUT).
- `Network.replayXHR`, and `Fetch` interception that changes requests.
- Tampering with price, plan, coupon or IDs. Editing cookies, storage or JWTs (`alg:none`, setting `premium=true`).
- Enumerating IDs (IDOR), probing open redirects, sending GraphQL introspection queries, probing for cache deception or poisoning, host-header injection.
- Clicking buy, subscribe or cancel. Creating PaymentIntents or checkout sessions. Automating logout or token revocation.
- Enumerating TLS versions or ciphers. Ignoring certificate errors. `Page.setBypassCSP`, which distorts the evidence.
- Scanning inside PSP iframes or PSP infrastructure.
- Clickjacking or CSRF proof-of-concept submissions. Brute force.
- Storing raw cookie, token, client_secret or PII values. Store salted hashes instead.

**Verification gaps.** These hosts are blocked in this session's network: developer.mozilla.org, chromedevtools.github.io, docs.stripe.com, docs.adyen.com and PCI SSC pages. I used search results, GitHub (csp-evaluator `security_checks.ts`, OWASP ASVS 5.0 V3, OWASP Secure Headers JSON, legacy Observatory `scoring.md`), and the devtools-protocol and electron@28.3.3 npm packages, which I downloaded to the scratchpad. The following are unverified: the WSTG IDs, the gcd decoding, vendor cookie names, and SAQ tiers other than Stripe's.
