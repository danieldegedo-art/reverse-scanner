# Passive security-posture checks for reverse-scanner (paywall/payment focus)

The checks are below, each with evidence, a pass/warn/fail rule, severity and false-positive caveats. Before any of them can be trusted, the scanner itself needs fixes (section 0): one bug in how the saved session is restored distorts the cookie evidence, and several CDP data sources are missing. The repo was not modified.

**Format:** check: evidence → rule → severity. P/W/F = pass/warn/fail. FP = false-positive caveat. PP = payment page (a card input, a payment-provider (PSP) iframe or SDK, or a checkout call was observed). ↑ = raise one level on payment or account pages. CDP field names were checked against `devtools-protocol@0.0.1232444`, which is about Chromium 120, the engine in Electron 28.

## 0. Fix first: gaps and a bug in the current code
- **Missing Cookie header:** `requestWillBeSent.headers` never contains the Cookie header, so the cookie check in `inferAuthContext` is almost always false.
  - Use `requestWillBeSentExtraInfo{associatedCookies,headers}` and `responseReceivedExtraInfo{headers,blockedCookies[{blockedReasons,cookieLine}],cookiePartitionKey}` instead.
  - CDP joins repeated headers with `\n`. Lowercase header names before matching.
- **Bug: `applyCookies` always passes `domain`.**
  - The Electron 28 typings say the domain "will be normalized with a preceding dot", and that `sameSite` "Default is `lax`".
  - As a result, host-only cookies are restored as domain cookies. `__Host-` cookies fail to restore, and the `.catch(()=>{})` hides the failure. SameSite=None cookies become Lax.
  - Fix: save `hostOnly` and `sameSite`, and leave out `domain` when the cookie is host-only.
  - Read cookie attributes from the login-partition cookie store or the raw Set-Cookie lines, never from the restored copies.
- **Other gaps:**
  - Today only header names are kept. Keep the values of an allowlist of security headers, redacting Set-Cookie and Authorization.
  - Bodies are only captured for status <400. Capture bounded bodies for 4xx/5xx too.
  - In the guest pass, keep status, headers and the body sha256 for each endpoint.
  - domscan runs in the page's main world, where the page can spoof it. Run it in an isolated world.

## 1. Response headers
**CSP.** Evidence: the CSP header, `-report-only`, meta tag; `Network.getSecurityIsolationStatus().csp{effectiveDirectives,isEnforced,source}` (experimental); `Audits` ContentSecurityPolicyIssue `{violatedDirective,isReportOnly,blockedURL}`.
- No enforced CSP on a document → F Med (↑High). Report-Only policy only → W Low.
- Rules from Google's csp-evaluator source:
  - `unsafe-inline` in script-src* → High (Info if a nonce or hash is present).
  - `unsafe-eval` → Med.
  - `*`, `http:`, `https:` or `data:` in script-src, object-src or base-uri → High.
  - object-src or script-src missing, or base-uri missing when a nonce or hash is used → High.
  - Allowlisted hosts with known JSONP or Angular bypasses → High.
  - `'self'` or host allowlist → Med-maybe.
  - Nonce under 8 characters, or `http://` sources → Med.
  - No reporting directive, or deprecated directives → Info.
- Strict CSP (nonce or hash + `strict-dynamic` + `object-src 'none'` + base-uri none or self) → P (ASVS 5.0 3.4.3).
- Same nonce hash in the auth and guest documents → F High (the nonce is static).
- No frame-ancestors and no XFO → F Med (↑High: purchase or cancel buttons can be clickjacked). A meta CSP cannot carry frame-ancestors.
- On PP:
  - No `form-action` → W Med.
  - `connect-src` or `img-src` set to `*` or `https:` → W Low (exfiltration channel).
- FP: PSPs need their own sources, e.g. Stripe needs `script-src js.stripe.com` and `frame-src js.stripe.com hooks.stripe.com`.

**HSTS** (counts on HTTPS responses only).
- max-age ≥31536000 → P (ASVS 3.4.1).
- max-age ≥15768000 but under one year → W Low.
- Lower, invalid or missing → F Med. `max-age=0` → F.
- No includeSubDomains → W Low.
- preload + includeSubDomains + one year → Info, "preload-eligible".
- A 307 with `Non-Authoritative-Reason: HSTS` on the first `http://` hop in a fresh partition suggests static preload (inferred).
- Score the target domain only.

**Other headers**
- **X-Frame-Options:** DENY or SAMEORIGIN → P; ALLOW-FROM → W; invalid → F. CSP frame-ancestors supersedes it (3.4.6).
- **X-Content-Type-Options:** `nosniff` missing → W Low (3.4.4). Count once per host and MIME type.
- **Referrer-Policy:** evidence is the header, meta tag and `Request.referrerPolicy`.
  - strict-origin*, same-origin or no-referrer → P.
  - Absent → Info (Chromium's default applies).
  - `unsafe-url`, `no-referrer-when-downgrade` or `origin-when-cross-origin` → W Med.
  - A third-party `Referer` carrying a path or query with a token → F High.
- **Permissions-Policy:** Info. On PP, `payment` should allow self plus the PSP. FP: `payment=()` breaks Apple Pay.
- **COOP:** same-origin or same-origin-allow-popups → P (3.4.8). FP: same-origin can break PayPal and 3DS popups.
- **CORP / COEP:** CORP missing on authenticated JSON → Low (3.5.8). COEP → Info.

**Caching of authenticated or entitlement responses.** Applies when the request sent cookies or Authorization, and the response differs between guest and auth or contains PII or entitlement keys.
- `no-store` or `private` → P.
- `public`, `s-maxage>0`, or `max-age>0` without `private` → F High.
- No Cache-Control → W Med.
- Shared-cacheable without `Vary: Cookie/Authorization` → F.
- A CDN hit on personalised or premium content → High (inferred cross-user leak). Hit signals: `cf-cache-status`, `x-cache: Hit/TCP_HIT`, `x-vercel-cache`, `age>0`.
- Set-Cookie on a cacheable response → High.
- `fromServiceWorker` on premium content → Info.
- FP: how the CDN keys its cache is not observable.

**Disclosure headers**
- `server` with a version, `x-powered-by`, `x-aspnet-version`, `x-generator`, `via`, `x-envoy-*`, or private IPs → Low (OWASP `headers_remove.json`).
- `x-debug-token-link`, `sourcemap` or `x-sourcemap` → Med. Feed these into the source-map step.

**Clear-Site-Data and others**
- Clear-Site-Data is NOT OBSERVED unless the operator logs out by hand during recording. If logout is observed and the header is absent → Low.
- NEL, Report-To and X-XSS-Protection → Info.

## 2. Cookies
Evidence: Set-Cookie lines, `blockedCookies`, `Network.getCookies{size,session,sameSite,partitionKey,sourceScheme}`, Audits CookieIssue, Electron `hostOnly`.
- **Classify (INFERRED)** by name and value shape (JWT, base64 JSON, boolean):
  - auth: `sess|sid|auth|token|jwt|remember|refresh|PHPSESSID|JSESSIONID|connect.sid|next-auth`
  - csrf: `csrf|xsrf`
  - entitlement: `premium|subscri|plan|tier|entitle|member`
  - meter: `meter|views_left|article.*count`
  - Vendor-specific names are unverified.
- **No Secure:** auth cookie → High (Observatory −40); other cookies → Med. `sourceScheme: NonSecure` → F.
- **No HttpOnly on an auth cookie** → High (3.3.4; Observatory −30). If its name also shows in `document.cookie`, report "auth cookie readable by JS", CONFIRMED.
- **SameSite:**
  - None without Secure is blocked (`SameSiteNoneInsecure`) → Low.
  - Unset on an auth cookie → W Med.
  - None on a session cookie → W Med. FP: 3DS POST-back and PSP iframes can justify it.
  - CSRF cookie without SameSite → Med.
- **Prefixes:**
  - `__Host-` needs Secure, Path=/ and no Domain. `__Secure-` needs Secure. `InvalidPrefix` → Low.
  - Session cookie without `__Host-` → Info (3.3.3).
  - The `__Http` prefixes need Chrome 140+, so Electron 28 does not enforce them.
- **Scope:** auth cookie set on the parent domain (`hostOnly=false`) → Med. Any subdomain can read or overwrite it.
- **Lifetime:** persistent auth cookie lasting more than 30 days → Low.
- **Session fixation:** session ID unchanged across the manual login → Med. Detect this by comparing hashes in the login window.
- **Size:** name + value over 4096 bytes → Low (3.3.5). Partitioned → Info.
- **Tamperable client state:**
  - Entitlement, meter or plan values in readable cookies or localStorage (unsigned JSON or boolean) → Med. Report them as "server trust NOT OBSERVED".
  - For JWTs, decode claim names only. `alg:none` → High.
  - Never modify these values.

## 3. Tokens and auth
- **Token storage:** tokens in localStorage, sessionStorage or IndexedDB → Med. A refresh token there → High.
- **Tokens in URLs:** a token, `code` or session ID in the URL query or `Request.urlFragment` → Med. Leaked via Referer or to a third party → High.
- **Authorization header:** record the scheme only.
  - Sent to a host that is neither first-party nor the identity provider → High.
  - `Basic` → W.
- **CSRF** (first-party state-changing calls that use cookie auth). Signals that count as protection:
  - a token header: `x-csrf-token`, `x-xsrf-token`, `x-requested-with`
  - a token body field: `csrf`, `_token`, `authenticity_token`, `__RequestVerificationToken`
  - a JSON content type, a Lax or Strict session cookie, or bearer-only auth
  - No signal + a simple content type + SameSite None or unset → Med CANDIDATE.
  - Server-side Origin and Sec-Fetch checks cannot be observed (3.5.1–3.5.3).
- **OAuth/OIDC:**
  - `response_type` contains `token` → Med (RFC 9700 deprecates the implicit flow).
  - Browser client without `code_challenge`, or with method `plain` → Med (only S256 is secure).
  - No `state`, or `id_token` without `nonce` → Med.
  - `redirect_uri` on another origin → Info.
- **Logout:** NOT OBSERVED unless the operator logs out by hand while recording. Look for revoke or end_session calls and cookie expiry.
- **Console leakage:** `Runtime.consoleAPICalled` output showing token or client_secret shapes → High.

## 4. CORS
Evidence: `access-control-*`, `vary`, `timing-allow-origin`, `Preflight` requests, Audits CorsIssue `corsErrorStatus`.
- ACAO `*` with credentials → Low. Browsers reject it, but it hints at origin-reflection logic.
- ACAO `null` with credentials → High.
- ACAO equals our Origin, with credentials → Info. Reflection of arbitrary origins is NOT TESTED.
- Dynamic ACAO without `Vary: Origin` → Med.
- ACAO `*` on responses with PII or an auth difference → Med (3.4.2).
- `Timing-Allow-Origin: *` on authenticated responses → Low.
- FP: we only ever see our own Origin.

## 5. Transport and TLS
Evidence: `securityDetails{protocol,keyExchange(Group),cipher,subjectName,sanList,issuer,validFrom,validTo,signedCertificateTimestampList,certificateTransparencyCompliance,encryptedClientHello}`, `securityState`.
- **Protocol:** TLS 1.2 or 1.3 with an AEAD cipher → P. The negotiated version is not the server's full supported set, and enumerating that set is an active test.
- **Certificate:**
  - Expiring within 14 days → W. Expired → F.
  - Certificate Transparency not-compliant → W.
  - Record the issuer per host so scans can be diffed.
- **Mixed content** (`MixedContentIssue.resolutionStatus`, `Request.mixedContentType`):
  - Blocked or auto-upgraded → Low.
  - Actually loaded → Med.
  - An `http:` form action on PP → High.
- **Redirects:**
  - 301 or 308 to https → P.
  - 302 or 307, or a first hop to another host → W Low.
  - No HSTS on the first HTTPS response → W.
  - This needs an `http://` start URL, so make it opt-in.
- Insecure `securityState` → High.

## 6. Third-party scripts and payment-page integrity
- **Inventory:**
  - `Debugger.scriptParsed{url,hash,executionContextAuxData.frameId}` also catches injected and eval'd scripts.
  - CDP says `hash` is SHA-256, but whether it matches the served bytes is unverified. Also compute an SRI-style sha384 over `getResponseBody`.
  - `initiator.stack` gives the loader chain (for example, GTM loaded script X).
  - Record each script tag's `integrity`, `crossorigin` and `nonce` attributes.
  - Call `Debugger.setSkipAllPauses(true)` so `debugger;` traps in the page don't stall the scan.
- **SRI:** a third-party script without SRI → Low (Med on PP). FP: Stripe.js must be loaded live from js.stripe.com, and the PayPal SDK and GTM are dynamic by design.
- **Tag managers** (GTM, Tealium, Adobe Launch, Segment):
  - In the same document as card fields → High.
  - On a payment page whose card fields are in PSP iframes → Med.
- **Session replay** (Hotjar, FullStory, Clarity, LogRocket) on payment or account pages → Med. Masking settings can't be observed.
- **Listeners:** call `DOMDebugger.getEventListeners(objectId, depth:-1, pierce:true)` on card, password and email inputs, forms, document and window. Map each `scriptId` to a URL.
  - Third-party key, input, change, blur, paste or submit listeners on sensitive inputs → High INFERRED.
  - Third-party document-level capture listeners → Med.
  - FP: React and Vue delegate events at the root, and monitoring/autotrack tools add listeners too.
- **Other skimming signals:**
  - A form action pointing to a third party that is not the PSP → High.
  - Patched `fetch` or `XHR.send` → Info.
- **PCI DSS support** (the tool supports these requirements; it does not satisfy them):
  - 6.4.3: the script inventory, integrity evidence, and an empty justification column for the merchant to fill in.
  - 11.6.1: a baseline JSON of script hashes and security-impacting headers, diffed between scans. Headers: CSP, CSP-RO, HSTS, XFO, XCTO, Referrer, Permissions, COOP/CORP.
  - Caveats: each scan is one user agent from one location, and skimmers cloak.
  - Secondary sources say both requirements have been mandatory since 2025-03-31, checked at least weekly or per a 12.3.1 risk analysis.
  - PCI DSS v4.0.1 SAQ A replaced 6.4.3/11.6.1 with a criterion that the site is "not susceptible to attacks from scripts". Per PCI FAQ 1588 this applies to iframe merchants, not redirect merchants.

## 7. Payment integration
- **PSP detection:** \*.stripe.com, braintreegateway.com, checkoutshopper-*.adyen.com, paypal.com/sdk/js, cdn.checkout.com, js.recurly.com, js.chargebee.com, cdn.paddle.com, web.squarecdn.com, `ApplePaySession`.
- **Card fields.** Scan all inputs, not just `document.forms`: `autocomplete=cc-*`, names like card/cc/pan/cvc/cvv/exp, `data-stripe`, `data-encrypted-name`.
  - Fields only inside PSP iframes, or a redirect to the PSP → "consistent with SAQ A".
  - The top frame tokenises the card itself (`card[number]` sent to api.stripe.com) → "consistent with A-EP".
  - Card keys POSTed to a first-party endpoint → "consistent with SAQ D", High.
  - Always label this as inference, never a compliance determination.
- **Client-supplied amount:**
  - Flatten request bodies to depth ≥3 on checkout and subscription calls, and on client-side PSP order creation.
  - A raw amount, unit_amount, price, total, currency, discount, coupon, quantity or trial → Med CANDIDATE.
  - A price_id or plan_id → Info.
  - Never tested.
- **Stripe client_secret** (`pi_…_secret_…`, `seti_…_secret_…`):
  - In merchant JSON → Info (by design).
  - In storage, the console, the dataLayer or third-party calls → High. Stripe says not to store it, log it or put it in URLs.
  - Stripe itself appends it to the return_url. Flag that only if the return page leaks the URL.
- **Keys:**
  - `pk_test_` on production → Low.
  - Add `whsec_` and Adyen `AQE…` API keys to secrets.js as Critical; it doesn't detect them today.
  - Adyen clientKey and Braintree tokenization keys are public by design.
- **Redirect parameters** (success/cancel/return_url, redirect_uri, next, returnTo) with an absolute off-site value → Low, "open-redirect candidate" (3.7.2).
- **Webhooks:** webhook paths found in JS → Info. Do not call them.
- **Idempotency and 3DS:** an Idempotency-Key header and 3DS hosts → Info.
- **Billing portal:** a leaked billing-portal session URL → Med.
- **Entitlement:**
  - The guest receives the full premium content, hidden by an overlay or blur (guest word count about equal to auth) → High. Delivery is CONFIRMED; client-side gating is INFERRED.
  - Same status and body hash for guest and auth → "no authorization difference observed".

## 8. Access control
- **Guest vs auth:**
  - An endpoint seen in both passes with identical status and hash on a user-type path → Med INFERRED.
  - A guest 200 that contains PII → High CANDIDATE.
- **IDs:**
  - Sequential IDs, UUIDv1 or ObjectIds in URLs → Info, "IDOR candidate" (WSTG-ATHZ-04).
  - Exposed `cus_` or account IDs → Info.
- **PII:** count by type only (email, phone, IBAN, DOB, address keys).
  - PII in URLs → Med.
  - A Luhn-valid card number in a first-party response → Critical.
- **Errors and debug:**
  - Stack traces in 4xx/5xx bodies (Traceback, SQLSTATE, `DEBUG = True`) → Med.
  - Dev builds, `webpack-hmr`, or graphiql/actuator paths the app itself called → Med.
- **GraphQL:** an introspection query the app itself issued that returns `__schema` → Low.
- **Script responses:** JSONP → Low (3.5.6). PII in JS responses → Med (XSSI, 3.5.7).

## 9. Well-known resources
**Recommendation:** an opt-in "Public metadata" option, off by default but offered prominently.
- Rules for it: GET only, from the guest partition (no cookies), target origin only, size cap, listed in the methodology notes.
- Always use the sources that need no extra request: `Page.getAppManifest` and files the page links to.

**Checks:**
- robots.txt Disallow list → Info. sitemap → count only.
- security.txt (RFC 9116 requires Contact and Expires): missing → Info; expired → Low.
- openid-configuration: `token` in `response_types_supported`, or no S256 → Low.
- humans.txt, ads.txt, apple-app-site-association / assetlinks.json, gpc.json → Info.

**Sensitive-path probes** (/.git/HEAD, /.env, /server-status, backups, /actuator) are forced browsing (WSTG-CONF-04/05). Exclude them from the observe-only tool.

## 10. Privacy and consent
The guest pass shows the pre-consent state; the auth pass shows whatever the operator chose at login.
- **CMP detection:**
  - OneTrust: cookielaw.org, `OptanonConsent`
  - Usercentrics: `UC_UI`
  - Sourcepoint: `_sp_`
  - Didomi, Quantcast, Cookiebot
  - Also `__tcfapi`, `__gpp`, `euconsent-v2`.
  - Some of these markers are unverified.
- **Trackers before consent:** guest ad or analytics requests with no consent cookie → Med. FP: depends on jurisdiction and the scan's location.
- **Google Consent Mode:** record the raw `gcs` (G1xy, 1 = granted) and `gcd` values.
  - G100 means cookieless pings with consent denied, which is by design.
  - Granted before any interaction → Med.
  - How to decode `gcd` is unverified.
- **GPC:** a script reading `globalPrivacyControl` → Info. An optional pass could send `Sec-GPC: 1` and diff third-party requests.
- **Fraud and fingerprinting scripts** (ThreatMetrix, Sift, m.stripe.network) → Info. They are legitimate on payment pages.
- **PII in pixels:** email or 64-hex values in pixel parameters (`em`, `ud[em]`) → Med. Report counts only.

## Scoring model
- **Finding attributes:** severity × confidence × context. Context raises severity one level on payment pages, account pages and authenticated responses.
- **Confidence levels:**
  - Confirmed: directly observed.
  - Inferred: based on a heuristic.
  - Candidate: needs active testing, which is never done.
- **Deduplication:** count each (check, host, resource class) once, not each response.
- **Two outputs, never merged:**
  - **(a) Header grade compatible with Mozilla Observatory.** Start at 100.
    - CSP: −25 missing, −20 unsafe-inline, +5 to +10 strict.
    - HSTS: −20 missing, −10 under 6 months, +5 preloaded.
    - Session cookie: −40 without Secure, −30 without HttpOnly.
    - XFO: −20 missing, +5 via CSP.
    - XCTO −5. SRI −50 to +5. CORS universal −50.
    - Bonuses apply only at 90 or more. A+ is 100 or more; F is under 25.
    - These values come from the legacy GitHub table. The current MDN v2 values are unverified.
  - **(b) Risk rating.** The highest severity plus counts.
    - Points: Critical 40, High 20, Med 8, Low 3.
    - Multiply by confidence (1 / 0.5 / 0.25) and cap per category.

## Report layout (Part II, after the current §17)
- S0 Summary: grade, top findings, page class, NOT-tested list
- S1 TLS
- S2 Header matrix (per document and per API host) plus CSP breakdown
- S3 Authenticated caching
- S4 Cookie table: name, class, Secure, HttpOnly, SameSite, prefix, scope, expiry, size, JS-readable
- S5 Storage and tokens
- S6 Auth flow: OAuth, CSRF, session rotation, logout
- S7 CORS and isolation
- S8 Script inventory, diff and PCI table
- S9 Payment integration
- S10 Guest-vs-auth diff
- S11 Disclosure
- S12 Privacy
- S13 Browser-reported issues: Audits, CSP violations, Reporting API
- S14 Out of scope

**Fields for each finding:**
- ID, title, severity, confidence.
- Redacted evidence: URL, header line, CDP field, requestId.
- References (ASVS, WSTG, PCI, Observatory), FP notes, "Not tested".

Also emit a baseline JSON so scans can be diffed.

## Must stay out of observe-only mode
These belong only in a separate ACTIVE module. That module needs:
- a written scope attestation and a confirmation on every run
- a full request log
- GET/HEAD only, with a rate limit
- its own report section

**Out of scope:**
- Forced browsing and wordlists (/.git, /.env, backups, admin paths).
- Sending a foreign or `null` Origin to prove CORS reflection. Method tampering.
- `Network.replayXHR`, and `Fetch` interception that changes requests.
- Tampering with price, plan, coupon, IDs, cookies, storage or JWTs.
- IDOR enumeration, open-redirect probes, GraphQL introspection queries, cache deception or poisoning, host-header injection.
- Clicking buy, subscribe or cancel. Creating PaymentIntents. Automating logout or token revocation.
- TLS version or cipher enumeration. Ignoring certificate errors. `Page.setBypassCSP`.
- Anything inside PSP iframes or PSP infrastructure.
- Clickjacking or CSRF proof-of-concept submissions. Brute force.
- Storing raw secret, token or PII values. Store salted hashes instead.

## Verification gaps
- **Blocked:** WebFetch could not reach developer.mozilla.org, chromedevtools.github.io, docs.stripe.com, docs.adyen.com or the PCI SSC sites. Allow them in the session's network settings if you want them re-checked. Claims from those sources rest on search snippets.
- **Read directly:**
  - csp-evaluator `security_checks.ts`
  - OWASP ASVS 5.0 chapter V3
  - OWASP Secure Headers `headers_add.json` / `headers_remove.json`
  - Observatory `scoring.md`
  - the devtools-protocol and electron@28.3.3 npm packages, downloaded to the scratchpad (not the repo)
- **Unverified:** WSTG IDs, `gcd` decoding, vendor cookie names, SAQ tiers for providers other than Stripe.

**Sources:**
- https://github.com/google/csp-evaluator
- https://github.com/OWASP/ASVS (5.0 V3)
- https://github.com/OWASP/www-project-secure-headers
- https://github.com/mozilla/http-observatory/blob/main/httpobs/docs/scoring.md
- https://www.pcisecuritystandards.org/faqs/1588/
- https://docs.stripe.com/security/guide
- https://docs.stripe.com/api/payment_intents/object
- https://www.rfc-editor.org/rfc/rfc9700
- https://hstspreload.org/
- https://groups.google.com/a/chromium.org/g/blink-dev/c/WsXlDO6oO2E
- https://developers.google.com/tag-platform/security/concepts/consent-mode
