# v3 research 04: infrastructure topology, service boundaries and tech-stack fingerprinting

Angle: work out the backend's architecture and where it runs, using only what the browser already sees.
Scratch experiments are in `/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/infra/`:
`edge-decode.js` (header decoder prototype), `compact-aws.js` (IP range compaction and lookup benchmark),
`count.py` (Wappalyzer data statistics) and `src/` (nginx, Apache, Envoy, Kong and Next.js source excerpts).

## 1. TL;DR

1. **Decode infrastructure headers at ingest, not after it.** Today, `cf-ray`, `x-amz-cf-pop`, `x-served-by`, `x-vercel-id`, `fly-request-id`, `ETag`, `x-envoy-*`, `x-kong-*`, `traceparent` and `x-runtime` are all reduced to `[REDACTED:len=N]` before any analyzer sees them. A small decoder should run inside `redactHeaders`. It turns each value into non-sensitive facts (vendor, POP, region, timestamps embedded in IDs, ID shape) and journals those facts instead of the raw value. Nothing else in this report works without it. Effort S/M.
2. **Attribute the hosting provider from IP addresses.** CDP's `remoteIPAddress` is already captured and never analyzed. Match it against vendored, dated, checksummed provider ranges: AWS (with region and service), GCP, Azure, Cloudflare, Fastly, Oracle, DigitalOcean and GitHub, plus a PDDL-licensed subset of hosting ASNs. Measured: AWS IPv4 flattens to 6,295 intervals (63 KB), and 1 M lookups take 94 ms.
3. **Build a tech-stack engine on our own rule format `rs.techrules/1`.** Seed it from the last MIT-licensed Wappalyzer data (npm `wappalyzer@6.10.54`, 3,588 technologies) and add about 300 hand-written infrastructure and back-end rules. Report CONFIRMED only when two independent signal classes agree. Add behavioural signal classes the tools lack: ETag grammar, error-envelope shape, date-format runtime, cookie families and default error pages.
4. **Infer service boundaries.** Give each endpoint a multi-view feature vector, compare endpoints with IDF-weighted Jaccard similarity, then run average-linkage agglomerative clustering (τ = 0.55) with must-link and cannot-link rules. Separate the edge, gateway and origin layers. The output is a "service card", e.g. "S2: Spring Boot behind Envoy, AWS eu-central-1, behind CloudFront FRA".
5. **Keep CDP ResourceTiming (it is deleted at ingest today) and split the response time.** Time to first byte (TTFB) breaks down into edge round-trip, edge work, origin fetch and upstream service time, using `Server-Timing`, `x-envoy-upstream-service-time`, `X-Kong-Upstream-Latency` and `X-Runtime`. Speed-of-light bounds on the origin fetch time then narrow down the origin's cloud region behind a CDN.
6. **Reconstruct releases from data already captured.** Sources: the Next.js `buildId`; ETag and Last-Modified file mtimes (nginx, Apache and serve-static encode them, which is verified); the Sentry `baggage` header's release and environment fields; and churn in hashed asset names. Together these give a deploy timeline and release cadence across the 10 scans kept per host.
7. **Add a public-config decoder for back-end SaaS.** It covers backend-as-a-service (BaaS) platforms, headless CMSs, search, auth, feature flags and observability: Firebase, Supabase, Cognito, Contentful, Sanity, Algolia, Auth0, Clerk, LaunchDarkly, the Sentry DSN and the Datadog site. It yields vendor, region and environment, with an explicit "public by design" label and a masking policy for identifiers.
8. **Fix the false CONFIRMED stack labels.** Every hit on a single DOM selector or a page-reported global is labelled CONFIRMED today. Also, `cdnjs.cloudflare.com` is classified as "Cloudflare" (demonstrated in §2).

## 2. What exists today

**Capture (good raw material, little decoding).**
- `src/collectors/network.js:88-96` keeps `protocol`, `remoteIPAddress`, `securityState` and `securityDetails`. It also keeps the response header names in their original order and casing (`respHeaderNames`, `:89`), and the backstop passes `remoteIPAddress` through too (`:180`).
- It drops several fields that CDP (devtools-protocol 0.0.1218079, matching Chromium 120 / Electron 28) does provide: `connectionId`, `connectionReused`, `responseTime`, `alternateProtocolUsage`, `remotePort`, `encodedDataLength` per response, and `resourceIPAddressSpace` from the ExtraInfo event.
- **`src/redact/ingest.js:140` deletes `response.timing`**, so the ResourceTiming split (dns, connect, ssl, send, receiveHeadersStart and receiveHeadersEnd) is lost. That data is not sensitive. As a result the HAR export fakes its timings: `src/report/formats.js:88` writes `send: 0, wait: time, receive: 0`.
- `ingest.js:24-45` (KEEP_HEADER_VALUES) keeps `server`, `x-powered-by`, `via`, `server-timing`, `age`, `date`, `x-cache`, `cf-cache-status`, `x-vercel-cache`, `x-nextjs-*` and `alt-svc` verbatim. **Everything else is redacted.** Checked with `redactHeaderValue`:
  - `cf-ray` becomes `[REDACTED:len=20]`;
  - `x-amz-cf-pop` becomes `[REDACTED:len=8]`;
  - `x-served-by`, `x-runtime`, `x-envoy-upstream-service-time` and `etag` are redacted the same way.
  So no analyzer can recover a POP, a region or a trace time.
- `ingest.js:138` caps `securityDetails.sanList` at 20 names.
- `Server-Timing` is kept verbatim. That includes Cloudflare's `cfL4` desc, which holds client-connection statistics and a connection id. It is not a backend fact, and it should be reduced to the metric name.

**Analysis.**
- **Bug: disclosure findings print redacted placeholders.** `src/analyzers/posture/headers.js:107-117` lists `x-runtime`, `x-version`, `x-backend-server`, `x-served-by` and `x-envoy-*` as disclosure headers, but ingest has already redacted their values. Running `H.disclosure` on ingested headers returns `{"header":"x-runtime","value":"[REDACTED:len=8]"}`, so the finding title shows a redacted placeholder. The private-IP regex (`:115`) can therefore only ever match the few kept headers, which means `x-backend-server: 10.0.0.5` is missed.
- **Bug: framework detections are labelled CONFIRMED from a single weak signal.** `src/analyzers/summary.js:54` labels every front-end fingerprint CONFIRMED. The list comes from `src/engine/pass.js:578-580`, which merges isolated-world DOM checks (`src/collectors/inpage/domscan.js:130-142`) with page-world globals (`globals-probe.js:9-38`). The probe's own header says the page can lie to it. Each technology rests on one weak signal: React from `#__next`, Svelte from `[class*='svelte-']`, and **"Cloudflare" from any `script[src*="cloudflare"]` (`domscan.js:140`). That rule also fires on every site that merely loads a library from cdnjs.cloudflare.com.** This contradicts v2's own rule that CONFIRMED needs two signal classes (`src/analyzers/paywall-vendors.js:9-10`).
- **Bug: a public JS CDN is classified as "Cloudflare".** In `src/analyzers/derive.js:46`, the pattern `/(^|\.)cloudflare(insights)?\.com$/` sits before the public-CDN rule at `:49`. As a result `classifyThirdParty("cdnjs.cloudflare.com")` returns "Cloudflare" instead of "Public JS CDN" (verified by running it).
- `src/analyzers/js/extractors.js` already extracts a lot:
  - `:115-121`: public env names (`NEXT_PUBLIC_*`, `VITE_*` and so on);
  - `:122`: config globals;
  - `:132-148`: infrastructure hosts, internal hosts and private IPs;
  - `:150-160`: storage buckets;
  - `:217-258`: bundle manifests and the Next.js `buildId` (`:240`).
  It does not extract SDK init objects (Sentry, Datadog, LaunchDarkly, Firebase config), git SHAs, build timestamps or version strings.
- `src/analyzers/secrets/catalog.js` detects public-by-design identifiers as masked "secrets": Stripe pk (`:60`), Cognito pool (`:105`), Supabase publishable key (`:130`), Sentry DSN (`:161`), PostHog (`:172`), Datadog RUM (`:174`), Algolia (`:176`) and Mapbox (`:177`). They never become infrastructure facts such as the region from `o123.ingest.de.sentry.io`, or Cognito's `eu-west-1_…`.
- `src/analyzers/posture/checks.js:158-183` (`tls()`) records issuer, SANs, CT status and ECH for TLS checks only. It is not used for attribution, even though an Amazon RSA/ECDSA issuer (an ACM certificate) or a Google Trust Services WE1 issuer is a provider signal.
- `src/analyzers/paywall-vendors.js` has the right model: signal classes plus "CONFIRMED needs two or more classes". There is no general technology catalog. Only about 20 technologies exist across the DOM scan and the globals probe.
- `vendor-probe.js:14` reads `typeof window[g]`. That invokes accessor properties (getters), so page code can run inside the probe. A probe that reads the 1,685 Wappalyzer `js` paths must use `Object.getOwnPropertyDescriptor` instead.
- `src/model/diff.js:12-76` diffs endpoints, scripts, security headers, cookies and findings. It has no release or infrastructure section. `src/store/history.js:79` keeps 10 scans per host, which is enough for cadence.
- `src/model/finding.js:16`: the confidence enum is confirmed, inferred, unverified or unknown. It has **no `contradicted`**, which the v3 brief requires.
- The opt-in metadata fetch (`src/engine/metadata.js:14-23`) is the only extra-request path. There is nothing for DNS, CT or certificates.
- Test fixtures (`test/fixtures/server.js:78`) listen on 127.0.0.1 only. IP attribution therefore has to be tested with synthetic journals.

## 3. Capabilities to add (ranked by leverage)

### C1. Ingest-time edge and trace decoder (`src/redact/edge-decode.js`). Effort S/M, about 250 lines plus a table.

**What it decodes.**
- Which CDN or PaaS served each response, and through which POPs: edge, shield or function region.
- The gateway or mesh in the path.
- Timestamps embedded in request and trace IDs.
- The ETag family, plus the file mtime it encodes.

It is the basis for C2 through C7. The "magic" is simple: `cf-ray: …-FRA` becomes "Cloudflare Frankfurt", and `x-vercel-id: sfo1::iad1::…` becomes "edge in San Francisco, function in Ashburn".

**Algorithm.**
- `redactHeaders(h)` first calls `decodeEdge(name, value)` for each header in the table below.
- The result is attached as `response.rsEdge` (a new key the collector copies). Then the value is redacted as it is today.
- The journal keeps only the decoded facts, so a replay reproduces them.
- Each decoder is a pure function that applies a strict grammar regex. A value that does not match gives `{shape: "other"}`, never a guess.
- Raw IDs are never kept. What is kept: the shape (`hex16`, `ulid`, `uuid4`, `uuid7`, `w3c`), the timestamp derived from the ID, and `mintSkewMs = idTime − responseTime`.

| header | decode, prototype output | status |
|---|---|---|
| `cf-ray` | `^[0-9a-f]{16}-([A-Z]{3})$` gives the Cloudflare colo, an IATA code, e.g. `230b030023ae2822-SJC` gives SJC. With Argo or Tiered Cache the code is the data centre that connects to the origin. | verified (CF docs repo) |
| `cf-cache-status`, `Server-Timing: cfCacheStatus, cfEdge, cfOrigin, cfWorker` | Cache status; edge time and origin time in ms. | `cfWorker` verified (CF changelog 2026-02-18); the others come from a vendor blog |
| `x-amz-cf-pop`, `x-amz-cf-id`, `x-cache: (Hit\|Miss\|RefreshHit\|Error) from cloudfront` | `([A-Z]{3})(\d+)-([A-Z]\d)`, e.g. `NRT51-C2` gives IATA NRT, facility 51. The meaning of the suffix is undocumented. | IATA prefix documented by AWS; suffix (unverified) |
| `x-served-by`, `x-cache`, `x-cache-hits`, `x-timer` | Fastly. `cache-{pop}{node}-{POP}`, comma-separated. More than one entry means shielding. `x-timer: S<epoch>.<µs>,VS0,VE<ms>` gives the edge start time and the edge duration. | verified (Fastly reference) |
| `x-vercel-id`, `x-vercel-cache`, `server: Vercel` | `(<region>::)+<id>`: the first region is the edge, the last is the function region. The ID looks like `xxxxx-<13-digit ms epoch>-<hex12>`. | the region list is documented; the ID grammar is from examples (inferred) |
| `fly-request-id`, `fly-region`, `via: 2 fly.io` | `<ULID>-<region>`. The ULID's first 10 Crockford characters are a ms timestamp. The prototype decodes the forum example to 2022-08-01, which is plausible. | from examples (inferred) |
| `x-nf-request-id`, `server: Netlify`, `cache-status: "Netlify Edge"; fwd=miss` | The 26-character ULID decodes to 2024-05-20 for the forum example. The cache status follows RFC 9211. | inferred |
| `x-azure-ref`, `x-fd-healthprobe`, `x-cache` | Front Door. Examples begin `YYYYMMDDTHHMMSSZ-`; Microsoft calls the value opaque. | (unverified) |
| `akamai-grn`, `x-akamai-request-id`, `Server-Timing: cdn-cache; desc=…, edge; dur=…` | Akamai (mPulse). | partial |
| `x-amzn-trace-id` | `Root=1-<8 hex epoch seconds>-<24 hex>`; also `Sampled`, `Parent`, `Self`. | verified (AWS ALB docs; arithmetic checked) |
| `traceparent`, `tracestate` (request or response), `traceresponse` | `00-<32 hex>-<16 hex>-<flags>`. Bit 0 means sampled, bit 1 means random. If the first 8 hex digits fall within ±400 days of now, the ID came from an X-Ray-style generator (OTel AwsXRayIdGenerator), which hints at AWS. `tracestate` holds at most 32 members; keep only the vendor keys (`dd=`, `rojo=` …). | format verified (W3C repo); the X-Ray-style hint is inferred |
| `x-b3-*`, `b3`, `x-datadog-trace-id`, `sentry-trace`, `baggage`, `x-cloud-trace-context`, `request-id`, `x-request-id`, `x-correlation-id` | Note whether each is present and its ID shape. From `baggage`, keep `sentry-environment` (from an allowlist) and `sentry-release` (only if `/^[\w.@+:-]{1,80}$/` matches and `looksSensitiveValue` is false). | Sentry keys from SDK source (inferred) |
| `x-envoy-upstream-service-time`, `server: envoy` / `istio-envoy`, `x-envoy-decorator-operation` | Mesh or gateway. The first header is the upstream time in ms. | verified (Envoy docs) |
| `X-Kong-Upstream-Latency`, `X-Kong-Proxy-Latency`, `X-Kong-Response-Latency`, `X-Kong-Request-Id`, `Via: kong/x.y` | Kong gateway, with its latencies. | verified (Kong constants.lua) |
| `x-amzn-requestid`, `x-amz-apigw-id`, `x-amzn-errortype`, `x-amzn-remapped-*` | API Gateway, Lambda or AppSync. | (unverified) |
| `x-runtime` (Rails/Rack, seconds), `x-response-time`, `x-powered-by`, `x-aspnet-version`, `x-render-origin-server`, `rndr-id` | Origin runtime. Render's `x-render-origin-server: uvicorn` exposes the server behind Cloudflare. | Render: forum only |
| `via: 1.1 vegur` / `1.1 heroku-router` / `2.0 heroku-router` | Heroku legacy router or Router 2.0. | verified (Heroku blog) |
| `via: 1.1 google`, `server: Google Frontend` / `ESF`, `x-goog-*`, `x-guploader-uploadid` | Google LB, Cloud Run, App Engine or GCS. | (unverified) |
| `server: BunnyCDN-XX-NNN`, `cdn-pullzone`, `cdn-requestcountrycode`, `server: keycdn-engine`, `x-edge-location` | Bunny, KeyCDN. | (unverified) |
| `ETag` | See C4. | verified from source |

**Evidence and capture.**
- Raw header values exist only inside ingest.
- On top of what the collector copies today, it should also copy `rsEdge`, `connectionId`, `connectionReused`, `responseTime`, `alternateProtocolUsage` and a reduced `timing` (see C6).

**Output.** `facts.infra.responses[reqId].edge`, plus a per-host summary of vendor, POPs seen, hit ratio and hop chain.

**Confidence.**
- A header that matches its grammar is evidence of one class: the response headers.
- The vendor edge becomes CONFIRMED only when a second class agrees: the IP is in the vendor's published range (C2), or a hostname, CNAME or certificate matches.
- A header alone gives INFERRED, because an origin can echo a `cf-ray` value.
- A POP or region read from a vendor header is CONFIRMED as "what the vendor reported".

**Risks.**
- Formats change. Keep every grammar strict and count non-matching values.
- Trace IDs are correlators that point into the vendor's logs. Never store them.

**Compliance.** No new requests. Fewer raw values at rest than today, because the decoded facts replace them.

### C2. Provider and topology attribution from IP addresses, certificates, hostnames and connections. Effort M: about 400 lines, plus a 300-line `tools/update-vendor.js`.

**What it decodes.** Where each host actually runs:
- "api.example.com → 52.x (AWS EC2, eu-central-1)".
- "static → CloudFront GLOBAL".
- "auth → Auth0 EU".
- "13 hosts share 2 physical connections, so there are 2 ingress points".

**Vendored data (`vendor/ipranges/*.json`).** Each file has `{provider, source, fetched, syncToken/createDate, sha256, v4: base64(Uint32 start, Uint32 end, Uint16 label)[], v6: 4×Uint32 pairs, labels[]}`.

| source | facts | size (measured or estimated) | cadence |
|---|---|---|---|
| AWS `ip-ranges.json` | region, service (CLOUDFRONT, EC2, S3, API_GATEWAY, GLOBALACCELERATOR, …), network border group | 2.76 MB raw: 10,777 v4 and 7,063 v6 prefixes, 43 regions, `createDate 2026-11-29-07-57-05`. **Flattened: 6,295 non-overlapping v4 intervals, 63 KB (45 KB gzipped) plus 21 KB of labels.** | several times a week |
| GCP `cloud.json` (and `goog.json` minus `cloud.json` for Google APIs) | scope (region) and service | small (unverified) | weekly (anecdotal) |
| Azure `ServiceTags_Public_YYYYMMDD.json` | region and system service (AzureFrontDoor.Frontend, AppService, Storage, …) | several MB (unverified); the URL changes every week | weekly (Microsoft) |
| Cloudflare `ips-v4/v6`, Fastly `public-ip-list`, Oracle `public_ip_ranges.json`, DigitalOcean `geo/google.csv`, GitHub `/meta` (Pages, Actions), Bunny edge list | provider (and region where given) | tiny | ad hoc |
| iptoasn.com `ip2asn` (PDDL-1.0 according to its npm mirror) | ASN and AS organisation | about 60 MB full. Vendor only the ranges of about 300 curated hosting, CDN and cloud ASNs (Hetzner 24940, OVH 16276, Akamai 20940/16625, Fly 40509, …; ASN numbers unverified), well under 1 MB. | daily |
| OurAirports `airports.csv` (public domain; about 9k IATA rows) | IATA code to city, country, lat/lon, for POP decoding (Cloudflare, CloudFront, Fastly, Fly and Vercel all use IATA-style codes) | about 150 KB filtered | rarely |
| own `cloud-regions.json` | AWS, GCP and Azure region codes to city and lat/lon (about 140 rows, written by hand) | about 10 KB | by hand |

**Lookup.**
- Merge all provider intervals, then flatten by "most specific prefix wins". On equal length, a specific AWS service beats the generic `AMAZON` label (sweep-line, `compact-aws.js`).
- Look up with a binary search over `start`.
- Benchmark: 1 M random lookups take 94 ms on Node 22, so a 2015 laptop costs nothing per scan.
- IPv6: four Uint32 words per address, or two BigInt halves. Load lazily in the analyzer worker.

**Other classes, joined per host.**
1. **Hostname grammar catalog**, e.g.:
   - AWS: `<id>.execute-api.<region>.amazonaws.com`, `<id>.lambda-url.<region>.on.aws`, `*.<region>.elb.amazonaws.com`, `d*.cloudfront.net`, `*.s3[.-]<region>.amazonaws.com`, `appsync-api.<region>`, `cognito-idp.<region>`, `*.<region>.awsapprunner.com`, `*.elasticbeanstalk.com`.
   - Google: `SERVICE-PROJECTNUMBER.<region>.run.app` (deterministic Cloud Run URL, verified), `<region>-<project>.cloudfunctions.net`, `<db>.<region>.firebasedatabase.app`.
   - Azure: `*.azurewebsites.net`, `*.azurefd.net`, `*.<region>.azurecontainerapps.io`.
   - PaaS: `*.vercel.app`, `*.netlify.app`, `*.herokuapp.com`, `*.fly.dev`, `*.onrender.com`, `*.pages.dev`, `*.workers.dev`, `*.up.railway.app`.
   - SaaS with a region in the hostname: `<ref>.supabase.co`, `<tenant>.<region>.auth0.com`, `o<org>.ingest.<region>.sentry.io` (verified), `*.<region>.elastic-cloud.com`.
2. **Certificate issuer** (from `securityDetails`): an Amazon RSA/ECDSA issuer means ACM, which only deploys to AWS-managed endpoints. GTS WE1/WR1 usually means Cloudflare or Google-managed. Let's Encrypt R1x/E5-E6 means ACME on a PaaS or self-hosted. "Microsoft Azure … TLS Issuing CA" means Front Door or App Service. (Issuer names are unverified.)
3. **Connection coalescing graph.** Hosts that share a `connectionId` (HTTP/2 coalescing needs the same IP and a certificate that covers both) belong to the same ingress. Union-find over `connectionId` gives the edge groups.

**Output.**
- `facts.infra.hosts[host] = {ips: [/24 prefix or full IP], provider, service, region, asn, edgeGroup, certIssuerClass, hostnameGrammar, datasetDates}`.
- A topology graph: page → edge group → (CDN POP) → provider, service and region.

**Confidence.**
- Provider is CONFIRMED when the IP is in a published range of a dataset no older than 90 days, and a second class (hostname, certificate or vendor header) agrees.
- One class only gives INFERRED. An ASN-only match is always INFERRED.
- If the dataset is older than 90 days, downgrade one level.
- **Proxy or VPN guard.** If Electron's `session.resolveProxy(url)` does not return `DIRECT`, or every host resolves to one IP, `remoteIPAddress` is the proxy's address. Attribution is then UNKNOWN, with the reason stated.
- Responses served from cache or a service worker have no IP, so they are "not observed", not "none".

**Privacy.**
- Server IPs are infrastructure facts, but a tiny self-hosted site may be on a home line.
- Store the full IP only when it falls in a provider range, otherwise only the /24 (v4) or /48 (v6) prefix. The HAR output follows the same rule.

**Licensing.** The cloud range files carry no explicit licence; they are published for customers to consume. Treat them as facts, record source and date, and see §8. iptoasn is PDDL (per its npm mirror; iptoasn.com itself was unreachable from here). OurAirports is public domain, with a possible note on IATA rights (unverified).

### C3. Tech-stack engine with an own rule catalog `rs.techrules/1`. Effort L: about 700 lines plus data.

**What it decodes.** The full stack with versions, including back-end items such as web server, language runtime, framework, CMS, PaaS, CDN, WAF, gateway and analytics, with honest confidence. "Magic" comes from the behavioural classes (C4) that page-scanning tools do not have.

**Data: two layers.**

(a) `vendor/tech/wappalyzer-6.10.54/`.
- On npm, Wappalyzer's licence went GPLv3 (2.x–5.9.32), then **MIT from 5.9.33 (2020-04-19) to 6.10.54**, then GPL-3.0 again from 6.10.55 (2023-02-09). From 7.0 (2023-08) it has no licence and is private.
- The MIT tarball sha256 is `998a9f423760ac45344043e61f7669b1147ee6277a9ae0bd1de1880423b21d06`. It holds 3,588 technologies in 1.5 MB.
- Fields: `scriptSrc` 1,837, `js` 1,685, `implies` 846, `dom` 798, `headers` 472, `meta` 402, `requires` 368, `html` 326, `cookies` 216, `xhr` 80, `dns` 76, `url` 73, `excludes` 38, `certIssuer` 5. `probe` (2) and `robots` (1) are dropped as active.
- Strip `description`, `icon`, `pricing` and `website`, leaving roughly 0.9 MB.
- It is stale: the GPL fork enthec/webappanalyzer has 7,715 technologies today (4,145 new). It covers Supabase, Render, Railway and Hono; the MIT snapshot does not.

(b) `vendor/tech/rs-rules.json`.
- About 300 hand-written rules, written from primary documentation, focused on back-end and infrastructure: C1's header table, C4's catalogs and current frameworks.
- **Do not copy** webappanalyzer or HTTPArchive/wappalyzer data (both GPL-3.0). projectdiscovery/wappalyzergo is MIT code, but its data is pulled from those two GPL repositories, so it is GPL-derived too.

**Format.**
```json
{"schema":"rs.techrules/1","source":{"id":"rs","date":"2026-11-29"},"techs":{
 "Express":{"cats":["web-framework"],"implies":["Node.js"],"excludes":[],"requires":[],
  "signals":[{"class":"A","on":"header","name":"x-powered-by","re":"^Express(?:$|,)","conf":90},
             {"class":"B","on":"cookie","name":"^connect\\.sid$","conf":70},
             {"class":"F","on":"etag","re":"^W/\"[0-9a-f]{1,8}-[A-Za-z0-9+/]{27}\"$","conf":40},
             {"class":"F","on":"error-html","sig":"express-cannot-get","conf":80}]}}}
```
Wappalyzer's `"re\\;version:\\1\\;confidence:50"` syntax converts losslessly. Its ternary `\\1?a:b` version syntax is supported.

**Independent signal classes.**
- A: server-set response headers.
- B: cookie names.
- C: URL and asset structure (`scriptSrc`, `url`, `xhr`, `/_next/`, `/wp-content/`).
- D: page-world globals (page-reported).
- E: DOM, HTML and meta.
- F: behavioural (ETag, error envelope, date format, default error pages).
- G: infrastructure (IP range, certificate issuer, CNAME).
- H: static JS content (banners, retire.js, source-map package names).

**Scoring.**
- For each tech and class, c_k = the maximum `conf` among matched signals in class k, divided by 100.
- P = 1 − ∏_k(1 − c_k).
- **CONFIRMED** when at least 2 classes each have c ≥ 0.5, or one class carries an `authoritative: true` signal (published IP range, vendor header with a verified grammar plus IP).
- **INFERRED** when P ≥ 0.5. Anything weaker is listed as a "candidate" under UNKNOWN.
- `implies` adds the implied tech as INFERRED at P × 0.9. An implication alone never makes anything CONFIRMED.
- `excludes`: if both techs pass, both become **CONTRADICTED**, unless one has at least 2 classes and the other only 1. In that case keep the stronger one, demote the other, and record the conflict. A typical cause is a proxy that rewrites `X-Powered-By`.
- `requires` and `requiresCategory` suppress a tech when its prerequisite is absent.
- Version: take the capture from the highest-confidence signal. If versions disagree, list them all. Never invent a version from an `implies`.

**Execution.**
- Classes A, B, C and G run over the collector output.
- E runs in the isolated-world DOM scan, with the selector list built from the catalog (cap 1,500 selectors, 150 ms).
- D runs in a new main-world probe that walks paths with `Object.getOwnPropertyDescriptor` and reads only data properties (no getters, depth ≤ 4, cap 2,000 paths). It returns only booleans and strings that match `/^v?\d[\w.-]{0,20}$/`.
- HTML patterns run in the body worker over the main document, in 512 KB windows.
- All regexes compile once in the analyzer worker. Each input is capped (headers at 2 KB, URLs at 2 KB), with a per-class time budget that records a coverage item when exceeded.
- Classes that could not be observed in a pass, such as D when the probe failed, produce "NOT DETERMINED for N js-only technologies" instead of silence.

**Output.**
- `facts.stack[] = {tech, version, cats, confidence, P, classes: {A: [evidence refs], …}, impliedBy, contradicts}`.
- One `info` finding per technology.
- Replace `summary.js:54` with this engine, which also fixes the CONFIRMED and cdnjs bugs.

**Risks.** ReDoS in third-party regexes (mitigated by the caps and a per-regex timing test in CI). Staleness, so the report states the date of each dataset.

### C4. Behavioural server fingerprints (signal class F). Effort M, about 350 lines. These run in the body worker or at ingest and store signature IDs only.

1. **ETag grammar.** Verified from source; the prototype decodes every example below.
   - nginx: `"%xT-%xO"`, i.e. hex Last-Modified seconds, then hex length (`ngx_http_core_module.c:1773`).
   - Apache 2.4: `[W/]"[inode-]size-mtime"` in hex, with mtime in µs. The default is `FileETag MTime Size` (`ETAG_BACKWARD`), and mod_deflate can append `-gzip` (`AddSuffix`).
   - Node `etag@1.8.1`: an entity tag `"<hex len>-<27-char base64 sha1>"`; a stat tag `"<hex size>-<hex mtime ms>"`. Express defaults to weak (`W/`).
   - Next.js: `"<fnv1a52 base36><len base36>"`.
   - Also: S3 and GCS use a 32-hex MD5, and S3 multipart uses `md5-N`; Azure Blob uses `"0x8D…"` (both unverified).

   **The mtime decodes to file deploy time.** For example `"5f1a2b3c-1a2b"` decodes to 2020-07-24T00:28:44Z and 6,699 bytes. That feeds C7.
2. **Error-envelope catalog.** Key-set signatures of JSON bodies on status ≥ 400, from `respSampleKeys` plus depth-2 keys:
   - Spring Boot `{timestamp,status,error,path}`.
   - RFC 9457 `application/problem+json {type,title,status,detail,instance}`.
   - ASP.NET Core ProblemDetails `{type,title,status,traceId}`; the `traceId` uses the W3C format.
   - FastAPI `{detail}` / `{detail:[{loc,msg,type}]}`.
   - DRF `{detail}`; Laravel `{message,errors}`; NestJS `{statusCode,message,error}`; Fastify `{statusCode,error,message,code}`.
   - PostgREST/Supabase `{code,details,hint,message}`, where `code` is a PGRST code or a Postgres SQLSTATE. That reveals Postgres.
   - GraphQL `{errors:[{message,locations,path,extensions:{code}}]}`.
   - Google APIs `{error:{code,message,status}}`; Strapi v4 `{data:null,error:{status,name,message,details}}`; S3, GCS and Azure XML `<Error><Code>`.
   - Default HTML: Express `Cannot GET`, nginx `<center>nginx</center>`, Apache "The requested URL was not found on this server", Tomcat "HTTP Status 404 –", IIS "HTTP Error 404.0", Go "404 page not found", the Vercel `x-vercel-error` header.

   Only errors **the page itself triggered** count. There is never a probe for a 404 page. The signature list is mostly unverified, so each needs a fixture test.
3. **Date-format runtime fingerprint.** For ISO-8601 strings in JSON bodies, keep a histogram over fractional-digit count and zone style:
   - 3 digits + `Z`: JavaScript `toISOString`, Java Instant in ms, or Rails.
   - 6 digits + `+00:00`: Python `isoformat`.
   - 7 digits: .NET.
   - Variable trimmed 9 digits + `Z`: Go `RFC3339Nano`.
   - Epoch milliseconds: Java or JavaScript.

   This is a weak signal (conf 30–50), but it is per endpoint, so it separates a Python service from a Node BFF (unverified heuristics; test with fixtures).
4. **Cookie families** (names only; names are already kept):
   - Sessions: `JSESSIONID` (servlet), `PHPSESSID`, `laravel_session` + `XSRF-TOKEN`, `_<app>_session` (Rails), `connect.sid` (Express), `ASP.NET_SessionId` / `.AspNetCore.*`, `csrftoken` + `sessionid` (Django), `next-auth.*` / `authjs.*`, `sb-<ref>-auth-token`, `__session` (Firebase Hosting or Clerk).
   - Load balancers: `AWSALB` / `AWSALBCORS` / `AWSALBTG` (ALB), `AWSELB`, `BIGipServer*` (F5), `NSC_*` (Citrix), `SERVERID` (HAProxy), `ROUTEID` (Apache), `ARRAffinity` (Azure App Service), `GCLB`, `__cflb`.
   - Bot management and WAF: `__cf_bm`, `cf_clearance`, `_abck` / `bm_sz` / `ak_bmsc` (Akamai), `incap_ses_*` / `visid_incap_*` (Imperva), `datadome`, `_px*`, `TS01*` (F5 ASM).

   All of these names are unverified individually. At ingest, decode only shapes: the BIG-IP form `^\d+\.\d+\.0000$` encodes the member IP little-endian. Emit "internal address class 10/8 disclosed" plus a count of distinct members, never the address. The Tomcat jvmRoute suffix count gives the number of nodes.
5. **Header order and casing.** The ordered tuple of non-universal header names, plus the casing on HTTP/1.1. This is a weak clustering feature only.
6. **Alt-Svc and protocol.** An h3-capable edge, and `alternateProtocolUsage`.

**Confidence.** One F signal gives INFERRED at most. It contributes to CONFIRMED through C3.

### C5. Service-boundary inference and layer separation. Effort L, about 600 lines, run in a worker.

**What it decodes.** "The site talks to 4 back-end services through 1 gateway", with a card for each:
> **S2 `api.example.com/v2/{orders,carts}`** (14 endpoints). Runtime: Java / Spring Boot, INFERRED (Spring error envelope ×3, `JSESSIONID`, 3-digit `Z` dates). Behind Envoy, CONFIRMED (`x-envoy-upstream-service-time` on 14/14). Edge: CloudFront FRA, CONFIRMED (POP header and AWS CLOUDFRONT range). Origin: AWS, likely eu-central-1, INFERRED (C6 RTT bound 0.9 ms; X-Ray trace header).

**Unit.** An endpoint is `method + host + path template`, using diff.js `template()` and agent 01's templates. Backstop-only requests carry no headers, so they get only the features they have.

**Feature views** (each is a token set):
- V1: host, and the registrable domain at half weight.
- V2: path prefixes (`/api`, `/api/v2`, `/api/v2/orders`).
- V3: response header names, minus universal ones (date, content-type, content-length, cache-control, vary, …).
- V4: the header-order hash, plus casing on HTTP/1.1.
- V5: normalised `server`, `via`, `x-powered-by` and gateway or mesh tokens from C1.
- V6: error-envelope signature IDs (C4).
- V7: ID formats in paths and bodies (uuid4, uuid7, ULID, ObjectId, numeric, snowflake; from agent 03).
- V8: JSON key convention bucket (camel, snake, Pascal, mixed) and null style.
- V9: latency bucket `round(log2(serverTimeMs))`, plus `Server-Timing` metric names.
- V10: names, `Path` and `Domain` of cookies that endpoint sets.
- V11: CORS class (ACAO `*`, echo or fixed; ACAC; allowed-headers set).
- V12: tracing: response trace headers, plus request-side propagation headers the page attached. The RUM `allowedTracingUrls` list reveals which hosts share an APM backend.
- V13: edge: CDN vendor, POP, provider and region (C2), and the `connectionId` edge group.
- V14: ETag family, and the content-type charset style.

**Similarity.**
- idf(t) = ln((N+1)/(df(t)+1)) + 1.
- J_v(a,b) = Σ_{t∈A∩B} idf(t) / Σ_{t∈A∪B} idf(t).
- sim(a,b) = Σ_v w_v·J_v / Σ_v w_v·[view v observed on both a and b]. **A view missing on either side drops out of the denominator**, because missing data is not evidence of difference.
- Weights: V1 2, V2 2, V3 1.5, V4 0.5, V5 2, V6 3, V7 1, V8 1, V9 0.5, V10 1.5, V11 1, V12 1.5, V13 1, V14 1.5. These are initial values, to be tuned on fixtures (§7).

**Algorithm.**
1. Must-link pre-merge: same host, same first path segment, same V3 hash and same V5 tokens. This cuts N.
2. Cannot-link pairs: contradicting origin signals with at least 2 samples each (different `x-powered-by` family, different error-envelope family, different date-runtime class with at least 5 samples each).
3. Average-linkage agglomerative clustering on 1 − sim, with a priority queue, O(N² log N). At the cap N = 1,000 that is 0.5 M pairs, well under a second in a worker. Stop when the best merge has sim < τ = 0.55. Never merge across a cannot-link pair.
4. Cluster stability: rerun with τ ± 0.1 and V-weight jitter of ±25%. Clusters that survive 80% of the reruns are "stable". The others are shown as "boundary uncertain".

**Layer separation.**
- Tokens that are present on at least 80% of endpoints in at least 2 clusters that are otherwise dissimilar (cluster-mean sim < 0.4) go to a **shared layer**: edge, if the token is in the CDN catalog; gateway, if it is in the Kong, Envoy, APIM or API Gateway catalog; otherwise "shared intermediary".
- Tokens specific to one cluster are origin-level.

**Gateway and BFF detection.** A host or path prefix counts as a BFF when any of these hold:
- (i) its `Server-Timing` lists at least 2 upstream-named metrics;
- (ii) it is a GraphQL endpoint whose root fields map to at least 2 key namespaces seen on other clusters;
- (iii) it is a Next.js or Nuxt API route (`x-matched-path`, `x-powered-by: Next.js`) that fronts other hosts.

**Output.**
- `facts.infra.services[] = {id, name, endpoints[], layers: {edge, gateway, origin}, runtime: [stack refs], provider, region, stability, evidence}`.
- An HTML diagram (lanes: page → edge → gateway → services → third-party SaaS).
- Membership in a service is INFERRED. The facts attached to a service keep their own confidence.

**Risks.** The CDN can rewrite origin headers, which is why weights favour V6, V10 and V12. A monolith behind path routing looks like one service, which is correct. A low endpoint count gives clusters of one.

**Compliance.** Uses only captured shapes. No new requests.

### C6. Timing decomposition and origin localisation. Effort M, about 350 lines.

**Capture.**
- Keep `response.timing` at ingest, reduced to millisecond deltas rounded to 0.1 ms: `{dns, connect, ssl, send, ttfb = receiveHeadersStart (or receiveHeadersEnd) − sendEnd, hdr}`.
- Keep `responseTime`, `connectionReused` and `connectionId`.
- Write real HAR timings.

**Decomposition, per host and POP.**
- `rttEdge`: the minimum over fresh connections of `connectEnd − connectStart` (TCP, about 1 RTT), or of `sslEnd − sslStart` (TLS 1.3, about 1 RTT).
- `edgeWork = ttfb − rttEdge`.
- From C1's cache status (`cf-cache-status`, `x-cache`, RFC 9211 `cache-status`, `age`), split the population into HIT and MISS.
- `originFetch = min(edgeWork | MISS) − median(edgeWork | HIT)`. Requires at least 3 of each.
- If an upstream processing time is known (`x-envoy-upstream-service-time`, `X-Kong-Upstream-Latency`, `X-Runtime`×1000, `x-response-time`, a `Server-Timing` total, app or db metric, `cfOrigin;dur`), then `rttEO ≈ originFetch − upstream`. Otherwise `originFetch` is only an upper bound.

**Localisation.**
- Light in fibre travels about 200 km/ms, so the bound is `d_max = rttEO/2 × 200 km`. This is a lower-bound technique, as in Constraint-Based Geolocation (Gueye et al. 2006).
- Candidates: all regions in `cloud-regions.json` of the provider attributed in C2 (or of all providers) within `d_max` of the POP's coordinates (OurAirports).
- Exactly one candidate, with the nearest other region beyond 1.5·d_max, gives "origin likely in eu-central-1 (Frankfurt)", INFERRED.
- Several candidates give "origin within N km of FRA: {…}".
- No MISS samples gives NOT DETERMINED, with the reason.
- A Fastly shield POP in `x-served-by` is a second, independent hint, because shields are placed near the origin (inferred).

**Backend phases.**
- Parse `Server-Timing` into a taxonomy: db, sql, pg, mysql, redis, cache, search, render, ssr, app, auth, edge, origin, cdn-cache, total.
- Keep `desc` only if it matches `/^[\w .:-]{1,40}$/` and is not sensitive.
- Reduce Cloudflare's `cfL4` to its metric name at ingest, because the desc is client-connection statistics.
- Show p50 and max per endpoint. This is the most "magic" view: "orders API: db 41 ms, render 9 ms; product API cache-hit 1 ms".

**Clock skew and fleet** (prior art: lbd and Halberd).
- For responses with `age` absent or 0 and a MISS cache status: `skew = Date − responseTime`, at 1-second resolution, grouped by host and edge node or IP.
- At least 2 one-second bins, each with at least 3 samples, at least 2 s apart, means "at least 2 unsynchronised origin clocks", INFERRED.
- Never trust `Date` on a cache hit.

### C7. Release and deploy forensics with cadence. Effort M, about 350 lines (analyzer plus a diff.js section).

**Signals.**
- From captured JS: Next `buildId` (extractors:240), and the Nuxt `builds/latest.json` id and timestamp (existing lazy-chunk opt-in).
- From SDK init literals (new extractor): Sentry `release` and `environment`, Datadog `version`, `env` and `service`.
- From request baggage: `sentry-release` and `sentry-environment`, decoded at ingest.
- Git SHA candidates: 40-hex, or 7–12 hex, within 40 characters of `commit|sha|revision|gitHash|GIT_COMMIT|VERCEL_GIT_COMMIT_SHA|CF_PAGES_COMMIT_SHA|RENDER_GIT_COMMIT|SOURCE_VERSION|CI_COMMIT_SHA|GITHUB_SHA`.
- Build timestamps (an ISO string or epoch near `buildTime|builtAt|BUILD_DATE`).
- Version strings: `version:"x.y.z"` next to `name:`, and versions in `Server` / `X-Powered-By`.
- File mtimes from ETag and Last-Modified on first-party static assets (C4).
- The set of hashed asset filenames.
- The Vercel `?dpl=` skew-protection parameter (unverified).

**Release fingerprint.**
- R = {buildId, release, versions, assetSetDigest = sha256(sorted hashed asset names), mtimeCluster}.
- `mtimeCluster`: at least 60% of first-party static assets share an mtime within 120 s, which indicates an atomic deploy (a CI build or an S3 sync).

**History.**
- For each pair of consecutive scans of a host: a deploy event happens when R changes.
- Its time is `mtimeCluster` if that falls inside the window, otherwise the interval [previous scan, this scan].
- Cadence: the median and IQR of inter-deploy intervals (needs at least 3 events), plus a UTC weekday and hour histogram (aggregated only).
- Also report "framework upgraded" events (Next 13 → 14) and "infrastructure drift" (CDN, provider or CA changed; see M4).

**Confidence.**
- A deploy is CONFIRMED when at least 2 R components changed (e.g. buildId and assetSetDigest). One component gives INFERRED.
- A git SHA is CONFIRMED only when the same value appears in 2 independent places, e.g. a Sentry release and a JS banner.

**Environment names.** Allowlisted enums (production, prod, staging, preview, dev, qa, uat, canary, sandbox, test) from Sentry, Datadog, public env values and hostnames. Vercel preview URLs embed branch and team names, which can hold personal names or ticket IDs, so show them masked (`*-git-****-team.vercel.app`).

### C8. Public-config decoder for third-party back-end services. Effort M: about 400 lines plus a catalog of about 80 entries.

**Catalog entries.** Each entry has `{vendor, kind, where: host|url|js|header|storage, idGrammar, derive, sensitivity}`. All grammars below are unverified unless they are already in v2.

| kind | vendor and identifier | derived facts |
|---|---|---|
| BaaS | Firebase config `{apiKey AIza…, authDomain <p>.firebaseapp.com, projectId, storageBucket, appId 1:<num>:web:<hex>}`; Firestore `…/databases/(default)`; `<p>-default-rtdb.<region>.firebasedatabase.app` | project, RTDB region, products used |
| BaaS | Supabase `<20-char ref>.supabase.co/{rest,auth,storage,realtime,functions}/v1` | PostgREST, so Postgres; **table names from `/rest/v1/<table>`** (feeds agent 03); auth flavour |
| BaaS | Amplify or Cognito: user pool `<region>_<id>`, identity pool `<region>:<uuid>`, AppSync and API Gateway hostnames | AWS region; Cognito-hosted UI domain |
| CMS | Contentful `cdn.contentful.com/spaces/<space>/environments/<env>`; Sanity `<pid>.api.sanity.io/v<date>/data/query/<dataset>`; Prismic `<repo>.cdn.prismic.io`; Storyblok; Hygraph `<region>.cdn.hygraph.com`; Strapi (`x-powered-by`, envelope) | environment or dataset name (enum), content-type names |
| search | Algolia `<APPID>-dsn.algolia.net/1/indexes/<index>/query`, `x-algolia-application-id`; Typesense `/collections/<c>`; Meilisearch `/indexes/<uid>`; Elastic Cloud host | index names and replicas (e.g. `prod_products_price_asc` reveals sort orders and the environment prefix) |
| auth | Auth0 `<tenant>.<region>.auth0.com`, `auth0Client` (base64 SDK name and version); Clerk `pk_(test\|live)_` + base64(frontend API host + `$`), `*.clerk.accounts.dev` (development instance); Okta `*.okta.com` / `*.oktapreview.com` (preview org); Stytch `test.` vs `api.`; WorkOS | IdP, region, **test vs live environment** |
| flags | LaunchDarkly `clientstream` / `app.launchdarkly.com/sdk/evalx/<clientSideId>/contexts/<b64>`; GrowthBook `cdn.growthbook.io/api/features/<key>`; Optimizely datafile; Split; Unleash `/api/frontend`; PostHog `/decide` or `/flags`; Statsig `/v1/initialize` | **flag keys (names only)**. Statsig hashes gate names by default (unverified), so report "names hashed: not recoverable" |
| observability | Sentry DSN `https://<32hex>@o<org>.ingest[.<region>].sentry.io/<project>` (verified); envelope `sentry_client=sentry.javascript.nextjs/8.x`; Datadog `browser-intake-<site>` and `ddtags=env:…,service:…,version:…`; New Relic `bam[.eu01].nr-data.net/1/<key>?a=<appId>`; LogRocket; Bugsnag `releaseStage` | SDK flavour and version (framework!), data region, environment, release |
| payments | Stripe `pk_live_` / `pk_test_` (test mode on production is a finding); Paddle, Chargebee and Recurly site names | live vs test. Account IDs are reportedly derivable from `pk_live_51…` (unverified): **do not derive** |

**Identifier policy (proposed; see §8).**
- P0, always shown: vendor, kind, region, environment enum, SDK name and version, counts.
- P1, public-by-design tenant or project identifiers (Firebase projectId, Algolia appId, Sentry org and project numbers, Contentful space, Supabase ref): masked by default as `abc…(len 20)` plus a scan HMAC. Shown verbatim only with an explicit opt-in "show public config identifiers". Always labelled "public by design: shipped to every visitor".
- P2, keys and tokens (publishable keys, client tokens): never shown verbatim. The secrets engine already masks them, and C8 links to its finding.
- Flag payloads, LaunchDarkly contexts (which contain user attributes), GrowthBook targeting rules and search hits are never stored. Store only key names, value types and counts.

**Confidence.** CONFIRMED when the identifier is seen at least twice in independent places: a JS literal and the request host or URL (or a header), with the same HMAC. One sighting gives INFERRED.

### C9. Low-intrusion lookups (C9a needs no request; C9b and C9c are new opt-ins). Effort S/M each.

**C9a. Certificate chain via `Network.getCertificate(origin)`. Default on, no network.**
- CDP returns the DER certificates of the connection already established (experimental command, present in 0.0.1218079). Parse with Node's built-in `crypto.X509Certificate`; Electron 28 ships Node 18, so no dependency is needed.
- Use: the full SAN list beyond the 20-name cap, keeping only names under the target's registrable domain (plus a count of the others, which shared CDN certificates list in bulk); issuer chain; key type; validity; SCT timestamps from `securityDetails` (which give issuance time and renewal cadence, e.g. a 90-day ACME cadence).
- Cap: 20 origins.

**C9b. DNS opt-in "resolve observed hosts".**
- Queries: CNAME, NS and (if the resolver supports it) HTTPS/SVCB (RFC 9460).
- Scope: only first-party hosts the page already contacted, at most 30 hosts × 3 types, spaced 200 ms apart.
- Resolver: the system resolver via Node `dns.promises.Resolver`, so hostnames are not sent to a third-party DNS-over-HTTPS (DoH) provider. DoH (dns.google, cloudflare-dns.com) is an alternative the user picks explicitly.
- Reveals provider CNAMEs: `cname.vercel-dns.com`, `*.cdn.cloudflare.net`, `*.edgekey.net` / `*.akamaiedge.net`, `*.map.fastly.net`, `*.cloudfront.net`, `*.azurefd.net`, `*.herokudns.com`, `ghs.googlehosted.com` (unverified list).
- Why it is non-intrusive: it sends nothing to the target's web servers, only standard lookups that the browser's own resolution has largely already cached.
- A separate sub-toggle, "apex TXT/MX", reveals SPF includes and SaaS verification tokens. That is reconnaissance-flavoured, so it stays off unless asked for.

**C9c. Certificate Transparency opt-in (crt.sh).**
- One JSON query per registrable domain, capped at 2,000 names. The query goes to crt.sh, not to the target.
- Names are shown only as "listed in CT, NOT contacted" and are **never fed to the crawler**.
- Derived facts: "non-production environments exist" (staging, dev, uat names), and CA history (a CA change suggests a CDN migration).
- Off by default, because it reveals hosts the page never showed. See §8.

## 4. Moonshots

**M1. Locate the origin behind the CDN with speed-of-light bounds and shield POPs.** This is C6's localisation pushed further.
- Combine three things: (a) round-trip bounds between the miss POP and the origin; (b) Fastly's shield POP and Cloudflare's upper-tier colo (Argo or Tiered Cache report the data centre that connects to the origin, per the CF docs); (c) time-bearing IDs minted at the origin (X-Ray root time vs `responseTime`).
- Then intersect the candidate discs over the provider's region list.
- **Verdict:** feasible for CDN-fronted APIs that see both cache hits and misses. Accuracy is about one metro area when POP and origin are close, and only a continent otherwise.
- **Minimum viable version:** C6's single-POP bound plus the shield hint. Ground-truth it on a fixture with injected delays, and on real sites whose region is public (e.g. a `*.execute-api.<region>` host fronted by CloudFront).

**M2. Estimate fleet size by capture–recapture.**
- Node identifiers: Fastly cache node IDs, Tomcat jvmRoute suffixes, BIG-IP pool members (count only), Date-skew clusters, `x-backend-server` hashes.
- Pass 1 and pass 2 give n1, n2 and m (nodes seen in both).
- Chapman estimator: N̂ = (n1+1)(n2+1)/(m+1) − 1, with variance (n1+1)(n2+1)(n1−m)(n2−m)/((m+1)²(m+2)).
- **Verdict:** a real statistic, but it is biased by load-balancer stickiness, so it is a lower bound. Report it as "≥ k observed, ≈ N̂ (INFERRED, stickiness-biased)".
- **Minimum viable version:** distinct-count plus Chapman over the guest pass and the session pass.

**M3. Passive CNAME chains via Electron `netLog`.**
- Chromium's NetLog records host-resolver jobs. With the built-in async DNS client, it may include alias chains. Whether it does on macOS Monterey and Electron 28 is unverified.
- If it does, CNAME chains come for free without C9b's extra queries. Record with `netLog.startLogging(tmp, {captureMode: "default"})`, parse in memory, extract the aliases, and delete the file. It holds full URLs, so it must never persist.
- **Verdict:** a spike is needed (1 day). If aliases are absent, keep C9b.

**M4. Infrastructure drift timeline.**
- Across the history, detect migrations: a CDN switch (vendor header set and IP ranges changed), a cloud move (provider or region changed), a CA change, a framework major upgrade, a gateway introduced, a service split (cluster count +1 with endpoint provenance).
- Use the C5 cluster matching across scans: Hungarian assignment on endpoint-overlap Jaccard.
- Output a dated "architecture changelog" with an evidence diff for each event.
- **Verdict:** feasible after C2, C5 and C7.
- **Minimum viable version:** a provider, CDN and stack diff added to `diff.js`.

**M5. Clock forensics from IDs to order the hops.**
- For each time-bearing identifier (X-Ray root, Vercel ms ID, Fly or Netlify ULID, Fastly `X-Timer` start, `x-azure-ref` prefix), compute `mintSkew = idTime − responseTime`.
- The distributions separate IDs minted at the edge (skew ≈ −rttEdge/2) from IDs minted at the origin (skew includes origin-clock offset plus processing).
- That gives the order of the hops, and which layer generates the trace root.
- **Verdict:** research-grade and noisy, because many IDs have only 1-second resolution. The ms-resolution IDs (Vercel, ULID) are the promising case.

## 5. Prior art

| tool / paper | license | borrow / how ours is better | URL |
|---|---|---|---|
| Wappalyzer (npm ≤ 6.10.54) | MIT (5.9.33–6.10.54); GPL-3.0 from 6.10.55; proprietary from 7.0 | Vendor the MIT data and its rule semantics (implies, excludes, requires, version captures). Ours adds back-end behavioural classes, two-class CONFIRMED, CONTRADICTED and NOT DETERMINED | https://www.npmjs.com/package/wappalyzer |
| enthec/webappanalyzer | GPL-3.0 (data) | Reference for facts only, consulted per rule; never bulk-copied | https://github.com/enthec/webappanalyzer |
| HTTPArchive/wappalyzer | GPL-3.0 | Same as above. Its use in the Web Almanac makes it a possible accuracy benchmark | https://github.com/HTTPArchive/wappalyzer |
| projectdiscovery/wappalyzergo (httpx `-tech-detect`) | MIT code, GPL-derived data | Matcher design. Its data is pulled from the two GPL repos | https://github.com/projectdiscovery/wappalyzergo |
| nuclei-templates (technologies) | MIT | Header and body matchers (they actively probe; we only consume what the page fetched) | https://github.com/projectdiscovery/nuclei-templates |
| WhatWeb | GPL-2.0 | Ideas only (aggression levels; we stay at level 1, passive) | https://github.com/urbanadventurer/WhatWeb |
| BuiltWith, WhatRuns | proprietary | Product UX benchmark; no data | https://builtwith.com |
| openstatus header-analysis | AGPL-3.0 | Facts only: a list of headers worth parsing (x-vercel-id, fly-request-id) | https://github.com/openstatusHQ/openstatus |
| retire.js DB (already vendored) | Apache-2.0 | Model for a pinned, checksummed data pattern | vendor/VENDOR.json |
| iptoasn ip2asn | PDDL-1.0 (per mirror) | Subset of hosting ASNs | https://iptoasn.com |
| DB-IP ASN Lite; IPinfo Lite; MaxMind GeoLite2 | CC-BY-4.0; CC-BY-SA-4.0; EULA | Alternatives (attribution or share-alike terms; GeoLite needs an account) | db-ip.com, ipinfo.io, maxmind.com |
| AWS, GCP and Azure published IP ranges | no explicit licence (customer-facing) | Region and service attribution | https://ip-ranges.amazonaws.com/ip-ranges.json |
| OurAirports | public domain | IATA POP → city table | https://ourairports.com/data/ |
| lbd; Halberd | GPL | Date-header skew to detect load balancers. We do it passively, from the page's own responses | https://github.com/jmbr/halberd |
| Gueye et al., "Constraint-based geolocation of Internet hosts" (2006); Wang et al., NSDI 2011 | paper | RTT → distance constraints (C6, M1) | doi:10.1109/TNET.2006.886332 |
| Mono2Micro (Kalia et al., FSE 2021) | paper | Clusters runtime traces into services; ours works black-box from the client side | https://arxiv.org/abs/2107.09698 |
| Dapper (Sigelman et al. 2010); W3C Trace Context | paper / spec | Semantics of trace propagation | https://github.com/w3c/trace-context |

## 6. Must NOT do

- **No forced error pages or fingerprint probes.** No requesting `/nonexistent` to read a default 404, no OPTIONS or TRACE, no malformed requests to trigger stack traces, no Wappalyzer `probe` or `robots` rules. C4 uses only errors the page produced.
- **Never send captured IDs anywhere.** No vendor-side lookup of trace or request IDs. No validating Sentry DSNs, Firebase keys, Algolia keys or LaunchDarkly IDs against live APIs. Never fetch flag configurations, datafiles or search indexes the page did not fetch itself.
- **Do not feed CT or DNS-discovered hosts** into the crawler, lazy-chunk fetcher or metadata fetcher. Never resolve or connect to hostnames that were not observed (C9b is limited to hosts the page contacted).
- **No active latency measurement.** No ping, traceroute, TCP connect probes or repeated timing requests to the origin or POPs. C6 uses only the page's own requests.
- **No raw values at rest.** No raw `cf-ray`, trace, request or correlation IDs, BIG-IP addresses, LaunchDarkly contexts, flag values or targeting rules, `baggage` free-text, Vercel branch names or ETags that might be per-user tracking tags. Store only decoded classes, times and counts.
- **No GPL or AGPL fingerprint data** in `vendor/` (webappanalyzer, HTTPArchive, wappalyzergo data, openstatus). No vendoring GeoLite2 without accepting its EULA.
- **No "CONFIRMED" from one signal class.** No guessed origin regions without a stated bound. No "no CDN" claims when IPs were hidden by a proxy (the result is UNKNOWN).
- **Do not run main-world getters.** The globals probe reads data properties only.
- **No bot-detection evasion.** WAF and bot-manager cookies are only reported.

## 7. Tests & fixtures

**Unit tests (`test/unit/edge-decode.test.js`).**
- Decode the official examples:
  - `cf-ray 230b030023ae2822-SJC` gives SJC;
  - `X-Amzn-Trace-Id Root=1-5759e988-…` gives 2016-06-09T22:11:20Z, and `0x58406520 = 1480615200`;
  - W3C `00-4bf92f…-00f067aa0ba902b7-01` gives sampled;
  - Fastly `cache-iad-kiad7000025-IAD, cache-fra-etou8220040-FRA` gives shield IAD → FRA;
  - `X-Timer S1503330393.193234,VS0,VE1`;
  - Vercel `sfo1::iad1::4f7bd-1767573844669-…` gives edge sfo1 and function iad1;
  - Fly and Netlify ULIDs.
- ETags generated by the real algorithms in-test (nginx and Apache format strings; `etag@1.8.1` logic re-implemented for the test only): each decodes to its family and exact mtime.
- Non-matching values give `shape: "other"`.
- The redaction leak guard still reports 0 hits.

**Regression tests for the §2 bugs.**
- `classifyThirdParty("cdnjs.cloudflare.com") === "Public JS CDN"`.
- The x-runtime disclosure shows the decoded class, not `[REDACTED`.
- A DOM-only React hit is INFERRED, not CONFIRMED.

**IP attribution.**
- `vendor/ipranges` boundary tests: the first and last address of a /22 inside it, the address just outside, IPv6 cases, 8.8.8.8 not AWS.
- A synthetic journal (`test/fixtures/synthetic-evidence.js`) with injected `remoteIPAddress` values covers: provider CONFIRMED with a matching hostname; ASN-only gives INFERRED; a proxy (all requests on one IP) gives UNKNOWN; a dataset older than 90 days is downgraded.
- A checksum test for each new `VENDOR.json` entry, extending the existing PSL test.

**Tech engine.**
- Express (`X-Powered-By` + `connect.sid`) gives CONFIRMED.
- A Next.js global alone gives INFERRED, page-reported.
- PHP header with Express ETag and cookie gives CONTRADICTED.
- `implies` never yields CONFIRMED.
- Version conflicts are listed.
- Performance: 3,588 technologies over 500 requests in ≤ 300 ms on CI, with a ×3 budget documented for the 2015 MacBook Air.
- ReDoS: every vendored regex stays under 5 ms on 2 KB of adversarial input.

**Fixture site `test/fixtures/sites/infra.js`.** Hosts `api.rsfix.test`, `cat.rsfix.test` and `static.rsfix.test`.
- Service A: Express-like headers, `connect.sid`, a NestJS error envelope, 3-digit `Z` dates, Kong `Via` and latency headers.
- Service B: Spring error envelope, `JSESSIONID.node1` / `.node2`, `x-envoy-upstream-service-time`, 6-digit `+00:00` dates.
- A fake edge layer adds `cf-ray`-like headers, `cf-cache-status` HIT/MISS, `Age`, and `Server-Timing: db;dur=…, cfOrigin;dur=…`, with an artificial origin delay on MISS.
- Static assets carry nginx ETags with one shared mtime.
- A `?deploy=2` switch changes the buildId, asset hashes and mtime between two scans.

**Ground truth and metrics.**
- 2 origin services, 1 gateway (A only), 1 edge layer (both).
- Clustering adjusted Rand index (ARI) ≥ 0.9, with stable clusters at τ ± 0.1.
- Gateway attributed to A only.
- Origin-fetch estimate within ±20% of the injected delay.
- Exactly one deploy event, CONFIRMED (2 components), with the time taken from the mtime cluster.
- `tools/replay.js` reproduces identical `facts.infra` from the journal (determinism).

**Optional real-world calibration.** Measure precision of CONFIRMED stack labels on 50 public sites with known stacks, labelled by hand (user decision: no automation against third-party sites without authorisation).

## 8. User decisions

1. **Tech data.** Vendor the MIT Wappalyzer 6.10.54 data (about 0.9 MB stripped; stale since Feb 2023, covering about 46% of today's fork by count) plus our own rules. **Recommended: yes.** Write current gaps (Supabase, Render, Railway, Hono, …) by hand from vendor docs. Never import GPL data.
2. **IP range data.** The files carry no explicit licence. **Recommended:** vendor the compacted, dated, checksummed copies (about 0.5 MB in total). Add `tools/update-vendor.js`, run by maintainers only and never during a scan. The alternative is a first-run download by the user.
3. **ASN dataset.** **Recommended:** an iptoasn (PDDL) subset of hosting ASNs under 1 MB. Alternatively DB-IP Lite (CC-BY, needs attribution) or none.
4. **Public config identifiers (C8 P1).** **Recommended:** masked plus HMAC by default, with an explicit per-scan opt-in to show them verbatim, labelled "public by design".
5. **Opt-ins.**
   - C9a getCertificate: default on, since it makes no request.
   - C9b DNS via the system resolver: offer it, default off.
   - Apex TXT/MX: default off.
   - C9c CT (crt.sh): default off; it is reconnaissance-adjacent, so do you want it at all?
6. **Schema.**
   - Add `contradicted` to the confidence enum (`finding.js:16`).
   - Keep the reduced `timing`, `responseTime` and `connectionId` in the journal, and add the `rsEdge` and `facts.infra` sections.
   - Bump the schema `rs.bundle/1` → `/2` with a migration in `diff.js`.
7. **Server IP storage.** **Recommended:** the full IP when it is provider-attributed, otherwise a /24 or /48. This also applies to HAR `serverIPAddress`, which today always holds the full IP.
8. **Release-cadence histograms** (weekday and hour of deploys) indirectly profile a team's working hours. **Recommended:** on, aggregated only, never per person.

## 9. Verification log

**Verified in this session (primary source, or code run locally).**
- Repository bugs, verified by running the code:
  - `classifyThirdParty("cdnjs.cloudflare.com")` returns "Cloudflare".
  - `redactHeaderValue` redacts `cf-ray`, `x-amz-cf-pop`, `x-served-by`, `x-runtime`, `x-envoy-upstream-service-time` and `etag`, while `server-timing` stays verbatim.
  - `H.disclosure` on ingested headers emits `[REDACTED:len=8]` values.
- Repository facts, verified by reading the code: the deletion of `timing` (`ingest.js:140`), the 20-name SAN cap (`ingest.js:138`), the fake HAR timings (`formats.js:88`), the CONFIRMED frameworks label (`summary.js:54`), the confidence enum (`finding.js:16`) and the `domscan.js:140` "Cloudflare" selector.
- CDP for Chromium 120 (npm `devtools-protocol@0.0.1218079`):
  - `Response` has `timing`, `connectionId`, `connectionReused`, `responseTime`, `alternateProtocolUsage` and `remotePort`;
  - `ResourceTiming` includes `receiveHeadersStart`;
  - `SecurityDetails` has `sanList`, `issuer` and SCTs;
  - `Network.getCertificate(origin)` exists (experimental);
  - ExtraInfo carries `resourceIPAddressSpace`.
- W3C trace-context, from the `w3c/trace-context` repo: version 00 grammar (32-hex trace ID, 16-hex parent ID, flags; bit 1 random), `tracestate` at most 32 members, propagation of at least 512 characters.
- W3C Server-Timing (`w3c/server-timing` gh-pages): the ABNF and the `dur` / `desc` parameters. MDN confirms the `Timing-Allow-Origin` exposure rule.
- Cloudflare `Cf-Ray` (`cloudflare/cloudflare-docs` http-headers.mdx): example `230b030023ae2822-SJC`, three-letter data-centre code, Argo / Tiered Cache rewrite note.
- AWS `X-Amzn-Trace-Id`: `Root=1-<8 hex epoch seconds>-<24 hex>` (ALB request-tracing docs via search). The arithmetic 1480615200 = 0x58406520 was checked locally.
- AWS `ip-ranges.json`: downloaded and measured (2,759,214 B; 10,777 v4 and 7,063 v6 prefixes; 43 regions; createDate 2026-11-29). The compaction and lookup benchmark ran locally.
- ETag source code: nginx `ngx_http_core_module.c:1773` `"%xT-%xO"`; Apache 2.4 `http_etag.c` (inode, size and mtime, µs) and `http_core.h` `ETAG_BACKWARD = MTIME|SIZE`; mod_deflate `AddSuffix`; npm `etag@1.8.1` formats; Next.js `etag.ts` fnv1a52 base36; Express `app.set('etag','weak')`.
- Gateways: Envoy router docs define `x-envoy-upstream-service-time`; Kong `constants.lua` lists Proxy, Response and Upstream latency, `X-Kong-Request-Id` and `Via`.
- Licences:
  - Wappalyzer licence history from npm metadata; the 6.10.54 tarball is MIT (sha256 above), with 3,588 technologies counted.
  - enthec/webappanalyzer is GPL-3.0 with 7,715 technologies; HTTPArchive/wappalyzer is GPL-3.0.
  - wappalyzergo is MIT, and its updater pulls from the two GPL repos (read in its source).
  - nuclei-templates is MIT; WhatWeb is GPL-2.0; openstatus is AGPL-3.0.
- iptoasn: the npm mirror metadata says PDDL-1.0, and the mirror is deprecated for data bugs.
- Fastly `X-Served-By` and `X-Timer` templates, from Fastly's reference pages via search results.
- Heroku `Via` values, from the Heroku blog via search results.
- Cloud Run deterministic URL `SERVICE-PROJECT_NUMBER.REGION.run.app`, from the Cloud Run docs via search results.
- Sentry DSN host `o<n>.ingest[.de].sentry.io`, and that DSNs are not secrets, from Sentry docs via search results.

**Inferred from examples only.**
- The `x-vercel-id` grammar and its ms timestamp (two examples).
- Fly `fly-request-id` and Netlify `x-nf-request-id` as ULIDs: the prototype decodes the forum examples to plausible dates.
- The Azure `x-azure-ref` timestamp prefix (Microsoft calls it opaque).
- The CloudFront POP suffix meaning.
- Render `x-render-origin-server`.

**(unverified)**
- Every C4 error-envelope, cookie-family and date-runtime signature.
- C2 certificate-issuer names, hosting ASN numbers, and the GCP and Azure file sizes.
- Hostname grammars except Cloud Run and Sentry.
- C8 identifier grammars (Firebase, Supabase, Clerk, LaunchDarkly, Statsig hashing, Stripe account derivation, Vercel `?dpl=`).
- Akamai headers beyond `akamai-grn`, `X-Cache` and `cdn-cache`.
- Bunny and KeyCDN headers; Netlify and S3 ETag forms.
- Node `dns` HTTPS-record support in Node 18.
- NetLog DNS aliases (M3).
- OurAirports and IATA redistribution terms.
- Licence terms of the cloud IP range files.

**Unreachable from this sandbox:** docs.aws.amazon.com, developers.cloudflare.com, vercel.com, w3.org, gstatic.com, cloudflare.com, api.fastly.com, crt.sh, iptoasn.com, Oracle and DigitalOcean (each returned ENOTFOUND or connection failure). They were worked around via GitHub raw mirrors of the official docs, npm and search.
