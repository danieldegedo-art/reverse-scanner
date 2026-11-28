## Secret detection and JS static analysis: research findings for reverse-scanner

I made no changes to `/home/user/reverse-scanner`. Rule sources I downloaded are in `/tmp/claude-0/-home-user-reverse-scanner/fd629683-5faa-5956-9634-e2d889bbc7d0/scratchpad/dl/` (gitleaks.toml, trufflehog detectors, Nosey Parker rules, Kingfisher/Betterleaks catalog, GitHub's secret-scanning pattern list, retire.js repository, LinkFinder). I re-checked every regex marked G/T/N/B below against the rule that source ships today.

**Bugs in the current code, which the specs below fix:**
- Dedupe keys on `masked` (first 4 + last 2 + length), so two different secrets with the same head, tail and length collapse into one finding.
- The PGP and `ENCRYPTED PRIVATE KEY` headers are missed, because the PGP header ends in `KEY BLOCK-----`.
- The `openai_key` regex also matches `sk-ant-…`, so every Anthropic key is double-reported as OpenAI.
- JWTs with `alg:none` are missed, because the regex requires a signature of 8+ characters.
- `fetchSourceMaps` takes the *first* `sourceMappingURL` (the spec says the last one wins), skips inline `data:` maps, ignores CSS, and ignores the `SourceMap` header.

---

### 1. Pattern catalog (~135 patterns)

**Legend.**
- Severity: C critical, H high, M medium, L low, I info.
- Public column: P = public by design, P* = depends on configuration or context, - = secret.
- Source column: G gitleaks, T trufflehog, N Nosey Parker, B Betterleaks via Kingfisher. H means GitHub scans for this token type (no public regex). U means unverified (from my knowledge; confirm on a self-generated sample).
- `{B}` = `(?![A-Za-z0-9_-])`.
- `{C:x}` = `(?:x)[\w.-]{0,20}["'\x60]?\s{0,3}(?:=|:|=>|,)\s{0,5}["'\x60]?`, compiled with the `i` flag; the capture group follows it.
- `{UUID}` = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`.

**Porting to Node 18 / Electron 28.** V8 has no inline `(?i)` / `(?-i:)` (gitleaks uses them heavily), no `\z` / `\A`, no POSIX classes, and needs `(?<n>` instead of `(?P<n>`. Rewrite those as the whole-regex `i` flag or explicit `[Aa]`, `$`, `[A-Za-z0-9]`. Lookbehind, named groups and the `d` flag do work.

Each line below reads: `id  severity/public/source  regex  (note)`

```
# Payments / paywall
stripe_sk_live C/-/T,G  \b[rs]k_live_[A-Za-z0-9]{20,247}{B}   (rk_=restricted)
stripe_sk_test M/-/T,G  \b[rs]k_test_[A-Za-z0-9]{20,247}{B}
stripe_pk I/P/T  \bpk_(?:live|test)_[A-Za-z0-9]{20,247}{B}
stripe_whsec C/-/H,U-len  \bwhsec_[A-Za-z0-9+/=]{32,88}{B}
stripe_ephemeral M/-/U  \bek_(?:live|test)_[A-Za-z0-9]{20,}{B}   (own-session if only in XHR)
stripe_client_secret L/P*/T(pi),U(seti)  \b(?:pi|seti)_[A-Za-z0-9]{24}_secret_[A-Za-z0-9]{25}{B}
braintree_access_token C/-/U  access_token\$(?:production|sandbox)\$[0-9a-z]{16}\$[0-9a-f]{32}
braintree_tokenization I/P/U  \b(?:production|sandbox)_[0-9a-z]{8}_[0-9a-z]{16}\b
braintree_private C/-/T  {C:braintree[\w.-]{0,20}(?:private|secret)}([0-9a-f]{32})\b
paypal_client_id I/P/B  {C:paypal[_.-]?(?:client[_.-]?)?id}(A[A-Za-z0-9_-]{78,99}){B}   (also ?client-id= on SDK URL)
paypal_client_secret C/-/B  {C:paypal[_.-]?(?:client[_.-]?)?(?:secret|private)}([A-Za-z0-9_.-]{78,120}){B}
adyen_api_key C/-/U  \bAQE[A-Za-z0-9+/=._-]{90,250}{B}   (require ctx adyen|x-api-key)
adyen_client_key I/P/U  \b(?:live|test)_[A-Z0-9]{32}\b   (ctx clientKey)
adyen_hmac C/-/U  {C:hmac[\w.-]{0,10}key}([0-9A-F]{64})\b
square_access C/-/G,N,T  \b(?:EAAA[A-Za-z0-9_+=-]{60}|sq0atp-[A-Za-z0-9_-]{22,43}){B}
square_oauth_secret C/-/N,T  \b(?:sandbox-)?sq0csp-[A-Za-z0-9_-]{43}{B}
square_app_id I/P/U  \b(?:sandbox-)?sq0idp-[A-Za-z0-9_-]{22}{B}
razorpay_key_id I/P/B,T  \brzp_(?:live|test)_[A-Za-z0-9]{14}{B}
razorpay_secret C/-/B  {C:razorpay[\w.-]{0,12}(?:secret|private)}([A-Za-z0-9]{24}){B}
paddle_api_key C(live)/-/B,H  \bpdl_(?:live|sdbx)_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}{B}   (sdbx U)
paddle_client_token I/P/U  \b(?:live|test)_[a-f0-9]{27}\b   (ctx Paddle.Initialize)
checkout_sk C/-/T,B,H  \bsk_(?:test_|sbox_)?(?:{UUID}|[a-z0-9]{26,28}){B}   (ctx checkout; NAS form U)
checkout_pk I/P/U  \bpk_(?:test_|sbox_)?(?:{UUID}|[a-z0-9]{26,28}){B}
mollie_key C/-/U  \b(?:live|test)_[A-Za-z0-9]{30}{B}   (ctx mollie)
mollie_access C/-/U  \baccess_[A-Za-z0-9]{40}{B}   (ctx mollie)
klarna_api C/-/U  \bklarna_(?:live|test)_api_[A-Za-z0-9_-]{20,}{B}
klarna_client I/P/U  \bklarna_(?:live|test)_client_[A-Za-z0-9_-]{20,}{B}
chargebee_key C/-/U  {C:chargebee[\w.-]{0,20}(?:api|secret|key)}((?:live|test)_[A-Za-z0-9]{24,40}){B}   (publishable key has same shape: key name decides)
recurly_private C/-/U  {C:recurly[\w.-]{0,20}(?:api|private|secret)}([0-9a-f]{32})\b
recurly_public I/P/U  \bewr1-[A-Za-z0-9]{22}\b
gocardless C/-/G,T  \b(?:live|sandbox)_[A-Za-z0-9_=-]{40}{B}   (ctx gocardless)
shopify C/-/G,N,T,H  \bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b
shopify_storefront I/P/U  {C:storefront[\w.-]{0,12}token}([a-f0-9]{32})\b
plaid_access C/-/G,T  \baccess-(?:sandbox|development|production)-{UUID}\b
paystack C/-/U  \bsk_(?:live|test)_[a-f0-9]{40}\b
flutterwave C/-/G  \bFLWSECK(?:_TEST)?-[a-h0-9]{32}-X\b
recharge C/-/T  \bsk(?:_test)?_(?:1|2|3|5|10)x[123]_[0-9a-fA-F]{64}\b
piano_api_token C/-/U  {C:(?:piano|tinypass)[\w.-]{0,12}(?:api[_-]?)?token}([A-Za-z0-9]{40})\b
piano_aid I/P/U  ["']setAid["']\s*,\s*["']([A-Za-z0-9]{10})["']
zephr_secret H/-/U  {C:zephr[\w.-]{0,20}(?:secret|access[_-]?key)}([A-Za-z0-9_-]{24,}){B}
# Cloud
aws_key_id H/-/G,N  \b(?:AKIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z2-7]{16}\b   (C with a secret nearby)
aws_temp_key_id H/-/G,T  \bASIA[A-Z2-7]{16}\b
aws_secret C/-/N,T  {C:aws[\w.-]{0,20}secret[\w.-]{0,12}|SecretAccessKey}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])   (or any 40-char b64 within 400 chars after a key id)
aws_session_token C/-/N  {C:(?:aws[\w.-]{0,8})?session[_-]?token|x-amz-security-token}([A-Za-z0-9/+=%]{100,2000})
aws_presigned L/P*/U  X-Amz-Signature=[0-9a-f]{64}   (report X-Amz-Expires)
aws_appsync M/P*/N  \bda2-[a-z0-9]{26}\b
cognito_pool I/P/U  \b[a-z]{2}-[a-z]+-\d:{UUID}\b
gcp_service_account C/-/B  "type"\s*:\s*"service_account"  +  "private_key"\s*:\s*"-----BEGIN   (within 4 KB)
google_api_key M/P*/G,N  \bAIza[A-Za-z0-9_-]{35}{B}   (I in Maps/Firebase config ctx)
google_oauth_secret C/-/N  \bGOCSPX-[A-Za-z0-9_-]{28}{B}
google_access_token H/-/N  \bya29\.[A-Za-z0-9_-]{20,1024}{B}
google_refresh H/-/U  \b1//0[A-Za-z0-9_-]{40,}{B}
google_client_id I/P/N  \b\d+-[a-z0-9_]{32}\.apps\.googleusercontent\.com\b
fcm_server_key C/-/U,H  \bAAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{134}{B}
firebase_db L/P  https://[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)
azure_conn_string C/-/N  (?:AccountName|SharedAccessKeyName)\s*=\s*[^;"'\s]{2,80};.{0,10}(?:AccountKey|SharedAccessKey)\s*=\s*([A-Za-z0-9/+]{20,100}={0,3})
azure_storage_key C/-/B,T  {C:AccountKey|storage[\w.-]{0,10}key}([A-Za-z0-9+/]{86}==)
azure_sas H/-/T  [?&]sig=[A-Za-z0-9%+/=]{40,120}   (require sv= in same URL; report se/sp)
azure_ad_secret C/-/G  (?<![\w~.-])[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![\w~.-])
azure_appconfig C/-/N  https://[a-z0-9-]+\.azconfig\.io;Id=[^;]{8,30};Secret=[A-Za-z0-9+/]{36,50}=
azure_devops_pat C/-/N  \b[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}\b
azure_redis C/-/T  [\w.-]+\.redis\.cache\.windows\.net:6380,password=[^,]{44}
digitalocean C/-/G,N,T  \bdo[opr]_v1_[a-f0-9]{64}\b
heroku C/-/G,T  \bHRKU-AA[A-Za-z0-9_-]{58}{B}   (legacy = UUID + ctx heroku, G,N)
cloudflare_token C/-/T,B  \bcf[ua]t_[A-Za-z0-9]{40}[a-f0-9]{8}\b
cloudflare_origin_ca C/-/G  \bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b
cloudflare_global C/-/G  {C:cloudflare|x-auth-key}([a-f0-9]{37})\b
alibaba H/-/B  \bLTAI[A-Za-z0-9]{17,21}\b
vercel C/-/B  \bvc[paikr]_[A-Za-z0-9_-]{56}{B}
supabase_secret C/-/B,T  \b(?:sb_secret_[A-Za-z0-9_-]{31}|sbp_[a-z0-9]{40}){B}
supabase_publishable I/P/U  \bsb_publishable_[A-Za-z0-9_-]{20,}{B}   (legacy anon key = JWT, see §4)
# Comms
twilio_api_key H/-/G  \bSK[0-9a-fA-F]{32}\b
twilio_sid L/-/U  \bAC[0-9a-f]{32}\b
twilio_auth C/-/U  {C:twilio[\w.-]{0,12}(?:auth|token|secret)}([0-9a-f]{32})\b
sendgrid C/-/N  \bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b
mailchimp C/-/T,N  \b[0-9a-f]{32}-us\d{1,2}\b
mandrill H/-/T  {C:mandrill}([A-Za-z0-9_-]{22}){B}
postmark C/-/N,B  {C:postmark[\w.-]{0,20}|x-postmark-server-token}({UUID})\b
mailgun H/-/G  \bkey-[0-9a-f]{32}\b
brevo C/-/G,B  \bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b
resend C/-/T  \bre_[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24}\b
slack_token C/-/G  \bxox[abeoprs]-(?:\d+-)?[0-9A-Za-z-]{10,250}\b
slack_webhook H/-/G  https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}
discord_webhook H/-/U  https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,68}
teams_webhook H/-/G  https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[0-9a-f-]{36}@[0-9a-f-]{36}/IncomingWebhook/[a-z0-9]{32}/[0-9a-f-]{36}
telegram_bot H/-/G  \b\d{5,16}:A[A-Za-z0-9_-]{34}\b
# Dev / SaaS
github_classic C/-/G,N,T  \bgh[pousr]_[A-Za-z0-9]{36}\b   (CRC32, §2)
github_fine C/-/G,N  \bgithub_pat_[A-Za-z0-9_]{82}\b
gitlab C/-/G  \b(?:glpat|gldt|glrt|glptt|glft|glsoat|gloas|glimt|glagent|glffct)-[A-Za-z0-9_-]{20,64}\b   (exact lengths per prefix in gitleaks)
gitlab_routable C/-/G,B  \bgl(?:pat|rt)-[A-Za-z0-9_-]{27,300}\.[0-9a-z]{2}\.?[0-9a-z]{7,9}\b
gitlab_runner_reg H/-/G,N  \bGR1348941[A-Za-z0-9_-]{20}\b
npm H/-/G,N  \bnpm_[A-Za-z0-9]{36}\b   (CRC32, §2)
pypi H/-/G  \bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000}
docker H/-/T,B  \bdckr_(?:pat_[A-Za-z0-9_-]{27}|oat_[A-Za-z0-9_-]{32}){B}
atlassian C/-/N,T  \bAT[AC]TT3xFfG[A-Za-z0-9+/=_-]{20,250}=[A-Za-z0-9]{8}\b
linear H/-/G,T  \blin_api_[A-Za-z0-9]{40}\b
notion H/-/G,T  \b(?:ntn_\d{11}[A-Za-z0-9]{35}|secret_[A-Za-z0-9]{43})\b
figma H/-/B,T  \bfig[dp]_[A-Za-z0-9_=-]{38,54}{B}
sentry_token H/-/G  \bsntryu_[a-f0-9]{64}\b|\bsntrys_eyJpYXQiO[A-Za-z0-9+/=_]{40,500}
sentry_dsn I/P/U  https://[0-9a-f]{32}(?::[0-9a-f]{32})?@[a-z0-9.-]*sentry\.io/\d+   (H if legacy :secret@ form)
postman H/-/G  \bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b
databricks C/-/G  \bdapi[a-f0-9]{32}(?:-\d)?\b
vault C/-/G  \bhv[sb]\.[A-Za-z0-9_-]{90,300}\b
terraform C/-/G  \b[a-z0-9]{14}\.atlasv1\.[a-z0-9_=-]{60,70}\b
grafana H/-/G  \b(?:glc_[A-Za-z0-9+/]{32,400}={0,3}|glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})\b
newrelic H(NRJS=I,P)/G  \bNR(?:AK-[A-Z0-9]{27}|JS-[a-f0-9]{19}|II-[A-Za-z0-9_-]{32})\b
doppler C/-/T  \bdp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,44}\b
onepassword C/-/G  \bops_eyJ[A-Za-z0-9+/]{250,}={0,3}
posthog C(phx)/I,P(phc)/T,U  \bph[xc]_[A-Za-z0-9_]{43,48}\b
launchdarkly C/-/T  \b(?:sdk|api)-[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}\b   (24-hex clientSideID = I,P)
datadog_rum I/P/U  \bpub[0-9a-f]{32}\b   (ctx clientToken)
configcat I/P/B  \bconfigcat-sdk-1/[A-Za-z0-9_-]{22}/[A-Za-z0-9_-]{22}
algolia I/P*/T,G  {C:algolia[\w.-]{0,12}(?:api[_-]?)?key|apiKey}([a-f0-9]{32})\b   (search vs admin key not distinguishable offline; H if key name says admin/write)
mapbox I(pk)/C(sk)/N  \b[pst]k\.eyJ[A-Za-z0-9_-]{20,128}\.[A-Za-z0-9_-]{20,30}\b
recaptcha I/P*/U  \b6L[0-9A-Za-z_-]{38}\b   (site and secret keys share this shape: C only if key name says secret)
segment_write I/P/U  analytics\.load\(\s*["']([A-Za-z0-9]{32})["']
segment_api H/-/N,B  \bsgp_[A-Za-z0-9]{64}\b
mixpanel_amplitude I/P/T  {C:mixpanel|amplitude}([a-f0-9]{32})\b   (H if key name secret)
# AI
openai C/-/G,T,B  \bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,74}|[A-Za-z0-9]{20})T3BlbkFJ[A-Za-z0-9_-]{20,74}\b   (T3BlbkFJ = base64 of "OpenAI")
openai_loose H(suspected)/U  \bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{80,200}\b
anthropic C/-/G,T  \bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{93}AA\b
huggingface H/-/G,T  \b(?:hf_|api_org_)[A-Za-z]{34}\b
replicate H/-/T,B  \br8_[A-Za-z0-9_-]{37}\b
llm_misc C/-/B,G  \b(?:gsk_[A-Za-z0-9]{52}|xai-[A-Za-z0-9_-]{70,120}|pplx-[A-Za-z0-9]{48}|sk-or-v1-[0-9a-f]{64})\b
cohere H/-/G  {C:cohere|co_api_key}([A-Za-z0-9]{40})\b
pinecone H/-/T  \bpcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}\b
# DB URIs, keys, code secrets
credential_uri C(H for http)/-/B,N  \b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|ldaps?|smtps?|ftps?|https?)://[^:/@\s'"`]{1,128}:[^/@\s'"`]{1,256}@[A-Za-z0-9.-]{2,253}
jdbc_password C/-/U  jdbc:[a-z0-9]+:[^\s'"]{0,200}[?;&](?:password|pwd)=[^&;\s'"]{3,}
ado_odbc C/-/N  (?:Server|Data Source|Host)=[^;]{1,128};[^"'\n]{0,200}?(?:Password|Pwd)=[^;"'\n]{4,128}
private_key C/-/G  -----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----   (then indexOf END within 16 KB; covers RSA/EC/DSA/OPENSSH/PGP/ENCRYPTED)
private_key_b64 C/-/N  \bLS0tLS1CRUdJTi[A-Za-z0-9+/=]{50,}   (decode, then re-check)
putty_key C/-/U  PuTTY-User-Key-File-[23]:
jwk_private C/-/U  "kty"\s*:\s*"(?:RSA|EC|OKP)"  +  "d"\s*:\s*"[A-Za-z0-9_-]{20,}"   (within 2 KB; public JWKs have no "d")
age_key C/-/G  AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}
jwt var/G,N,T  \beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*   (empty signature allowed)
jwe L/U  \beyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]*){4}
jwt_secret_ctx C/-/N,U  {C:jwt[_-]?secret|signing[_-]?(?:key|secret)|hmac[_-]?(?:key|secret)|token[_-]?secret|session[_-]?secret}([^"'`\s]{8,200})
hmac_literal_arg C/-/U  \b(?:createHmac|Hmac(?:SHA|MD5)\w*|jwt\.sign|jws\.sign|SignJWT|importKey|AES\.encrypt)\s*\(   (+ string-literal argument within 120 chars, found by the tokenizer)
basic_auth_literal H/-/N  ["'`]Basic\s+([A-Za-z0-9+/]{8,}={0,2})["'`]   (decode: report "user present, password length N")
bearer_literal H/-/N  ["'`]Bearer\s+([A-Za-z0-9._~+/-]{20,}=*)["'`]   (only when hard-coded in code)
password_hash M/-/N  \$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}|\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{8,16}\$[./A-Za-z0-9]{43,86}
url_key_param M/-  [?&](?:api[_-]?key|access[_-]?token|token|key|secret|sig|signature|client_secret|password)=([^&#\s"']{12,})   (classify the value against this table)
generic_assignment M,H/-/G  keep current GENERIC_KEY_RE; add gitleaks keywords access|auth|api|credential|creds|key|passw(or)?d|secret|token; gate with §2
```

**Licenses.** gitleaks and secretlint are MIT, Nosey Parker and Kingfisher are Apache-2.0, LinkFinder is MIT, and retire.js is Apache-2.0. Those can be vendored with attribution. Trufflehog is **AGPL-3.0**: reuse its regex facts only, never its code.

---

### 2. Confidence and false-positive model

**Base score (by rule type):**
- 0.95: prefix plus a structural check that passes (GitHub/npm CRC32, OpenAI `T3BlbkFJ` marker, Anthropic `AA` suffix).
- 0.85: unique prefix with fixed length and charset.
- 0.60: provider keyword within 40 characters plus charset and length.
- 0.35: generic assignment.

**Offline checksums:**
- **GitHub (`gh[pousr]_`)** — verified. I ran it in Node against the worked example in the base62-token README: the example passes and a one-character flip fails.
  - Rule: `valid = b62(crc32(tok.slice(4,34)), 6) === tok.slice(34)`.
  - CRC32 is IEEE, computed over the 30 entropy characters only (prefix excluded).
  - Base62 alphabet is `0-9A-Za-z`, most significant digit first, left-padded with `0` to 6 characters.
- **npm (`npm_`)** — the base62-token README says npm tokens use the same scheme. Unverified, so treat a failed check as a downgrade, not a drop.
- **Probably checksums, unverified:** Atlassian `=XXXXXXXX`, Grafana `glsa_…_8hex`, Cloudflare `cfut_…8hex`, GitLab routable suffix. Use them only as a "structure OK" signal.
- **Slack** has no known checksum.
- **What a failed checksum means:** set the score to 0.2 and label it "malformed/fabricated" (info). A checksum never proves a token is live.

**AWS offline enrichment.** For key IDs other than legacy `AKIAI`/`AKIAJ`, decode characters 5–20 as base32, read the first 6 bytes as an integer, apply `(x & 0x7fffffffff80) >> 7`, and you get the 12-digit account ID. Compare it against the public Thinkst canarytoken account list and flag matches as "likely honeytoken". Report the account ID with its middle digits masked.

**Entropy gates.** H = Shannon bits per character over the random part only (strip known prefixes).
- Generic rule: base64/alnum needs length ≥ 16 and H ≥ 3.5 (the gitleaks default). Hex needs length ≥ 32 and H ≥ 3.0, plus at least one letter and one digit.
- Provider-context rules: H ≥ 3.0 (2.8 for hex).
- Any rule: H < 2.5 costs −0.4.
- Also reject when one character is more than 40% of the value, when there is an ascending run of 6 or more (`abcdef`, `123456`), or when the value repeats with a period of 4 or less.

**Placeholders.**
- Value-level regex: `^(x+|\*+|0+|null|undefined|none|true|false|redacted|changeme|placeholder|example|sample|dummy|test|fake)$`.
- Substrings: `EXAMPLE`, `xxxx`, `****`, `your_`, `insert`, `replace`, `todo`, `${`, `{{`, `%s`, `<…>`, `process.env`, `import.meta.env`.
- The value equals the key name.
- The value contains a gitleaks stopword (about 1.4k words, MIT; vendor a trimmed ~10 KB list).

**Known examples.** Keep the allowlist as **SHA-256 hashes**, never literals, so the scanner's own source holds nothing secret-shaped. Cover AWS documentation keys (anything containing `EXAMPLE`), Stripe's published sample test keys, the jwt.io sample token, and Google/Firebase documentation keys.

**Shape exclusions (generic and entropy rules only):**
- Bare UUIDs, unless a provider keyword is in context.
- SRI hashes: `sha(256|384|512)-[A-Za-z0-9+/]{43,86}={0,2}`.
- 32/40/64-character hex next to `hash|sha|md5|commit|rev|etag|integrity|checksum|digest|chunk|build|version`.
- Webpack chunk-hash maps (`\d+:"[0-9a-f]{8,20}"` repeated).
- `data:` URIs, and base64 that decodes to PNG/WOFF/GIF magic bytes.
- CSS-module class hashes, strings containing spaces, ISO dates, semver.
- Minified code: only accept quoted literals, never identifiers.

**Context adjustments** (within 60 characters):
- `example|sample|demo|docs|mock|fixture|placeholder|lorem`: −0.2.
- Key name contains `public|publishable|client|site|anon`: mark as a public-by-design candidate.
- `secret|private|server|admin|live|prod|signing`: +0.1.

**Mode.** Test markers (`_test_`, `sandbox`, `sdbx`, `sbox`, `$sandbox$`, `_TEST-`, `access-sandbox`) cap severity at medium. Public-by-design always means info.

**Origin:**
- If the value's fingerprint also appears in the authenticated session's cookies, Authorization headers or storage, it is the operator's own session credential (info, plus storage-location notes).
- A first-party static bundle or source map gets full severity.
- A third-party vendor script gets the "third-party / out of scope" label, and its public keys are dropped.

**Mapping.** Score ≥ 0.80 is confirmed; 0.50–0.79 is suspected; below 0.50 is suppressed and shown only as "suppressed: N".

**Masking.** Show only the structural non-secret prefix (e.g. `sk_live_`), then `…`, the length and the fingerprint. For values under 20 characters, drop the last-2-characters tail.

---

### 3. Decoding pipeline

The literal tokenizer from §6 drives this. Each decoded artifact records where it came from (e.g. `base64→json-unescape`) and is rescanned with the same rules.

**Stage 1 — always on, cheap:**
- **JS/JSON string unescape** — only for literals containing `\u`, `\x`, `\/` or an octal escape. It covers JSON-escaped strings (`\/` → `/`) and JS escapes (`\x41`).
- **URL decoding** — run `decodeURIComponent` in try/catch on URLs, cookies and storage values that contain `%[0-9A-F]{2}`.
- **HTML entities** — only inside attribute values in HTML bodies (`data-props="{&quot;…"`).

**Stage 2 — gated base64:**
- Candidates are literals matching `[A-Za-z0-9+/_-]{24,65536}={0,2}`.
- Decode a candidate only if any one of these holds:
  - (a) it is the argument of `atob(`, `Buffer.from(…,'base64')` or `JSON.parse(atob(`;
  - (b) it starts with `eyJ` (base64 of `{"`);
  - (c) it contains the base64 form of a high-signal prefix (`LS0tLS1CRUdJTi`, plus precomputed base64 of `sk_live_`, `AKIA`, `ghp_`, `-----BEGIN` at all three alignments, added as prefilter keywords).
- Accept the decoded result only if it is valid UTF-8 and at least 90% printable.

**Stage 3 — de-obfuscation joins:**
- `"lit" + "lit"` chains (up to 8 parts, each up to 200 characters).
- `[…string literals…].join("")`.
- `String.fromCharCode(n, n, …)`, or a numeric array of 8–512 ints in the range 32–126 within 80 characters of `fromCharCode`.
- `"…".split("").reverse().join("")`.
- Template literals with no `${}`.
- Hex-literal decoding only inside `Buffer.from(…,'hex')`.

**Limits:**
- Recursion depth is 2.
- Per source: at most 2 MB of decoded bytes and 5,000 decode operations.
- Fingerprint dedupe removes raw/decoded duplicates.
- A secret recovered through decoding gets the tag `obfuscated-in-client`. Obfuscation does not lower severity.
- Never `eval`. For obfuscator.io-style string arrays (`_0x…` plus rotate/RC4), only report "obfuscator detected".

---

### 4. JWT analyzer (offline)

**Parsing.** Split on `.`, decode each part with `Buffer.from(part, 'base64url')` (supported in Node 18) and `JSON.parse` in try/catch, with each part capped at 16 KB. A 5-part token is JWE: report the header only.

**Fields reported:**
- `alg`, `typ`, `kid` (truncated to 32 characters), `jku`/`x5u`/`jwk` presence, and `iss` (host only).
- `aud` and `exp`/`iat`/`nbf` as ISO dates, plus expired yes/no and lifetime = `exp − iat`.
- Claim names, each with its type and length.
- Values only for a non-PII enum allowlist: `role`, `token_use`, `scope` (truncated), `amr`, `acr`, `plan`/`tier`/`subscription_status`.
- Never `sub`, `email` or names.
- Fingerprint of the token, never the token or its signature.

**Flags:**
- `alg:none` or an empty signature: H.
- No `exp`: "non-expiring".
- Lifetime over 24 h: long-lived. Over 30 days: very long-lived.
- PII claim names present (`email`, `phone_number`, `name`, `given_name`, `family_name`, `address`, `birthdate`, `upn`, `ip`): report "PII claim present: email" with no value.
- Entitlement claims (`role`, `plan`, `premium`, `entitlements`, `groups`, `permissions`): list their names. This matters for paywall gating.
- Supabase (`iss` contains supabase): `role:anon` is info and public; `role:service_role` is critical.

**Provenance:**
- The fingerprint matches a cookie, Authorization header or storage entry from the authenticated pass: "operator's own session token". Report the location; tokens in localStorage are XSS-exfiltratable, so note that and the cookie's HttpOnly status.
- The token is found in a static JS bundle, a source map, or the guest pass: "embedded token" (H; C if it has an admin/service role or no `exp`).
- The same token appearing in both the guest and authenticated passes means it is not user-bound.

**No cracking by default.** Optional and opt-in: check whether a hard-coded HMAC/JWT secret found in the bundle verifies an observed HS256 signature. That proves the signing key is client-side, uses only observed data and makes no network call. Disable it unless explicitly authorized.

---

### 5. Source maps and bundle discovery

**Source maps:**
- **Reference discovery:**
  - JS: use `lastIndexOf("sourceMappingURL=")`, then `[#@]\s*sourceMappingURL=(\S+)`.
  - CSS: the `/*# sourceMappingURL=… */` form (strip `*/`).
  - Headers: the `SourceMap` header, and the deprecated `X-SourceMap`. A header beats the comment. Today only header *names* are captured, so header values need capturing.
- **Inline maps:** always decode `data:application/json;(charset=…;)?base64,` (bounded at 10 MB, no network needed).
- **Index maps:** walk `sections[].map`.
- **No guessing:** never request `<bundle>.js.map` unless something references it. An optional opt-in probe is fine.
- **Scanning:** scan `sourcesContent`. When the map only has `sources`, record the paths and never fetch the original files.
- **Paths:** normalize `webpack://`, `turbopack://`, `/@fs/` and `../node_modules/`. Report:
  - the first-party tree: top-level directories, file count, extensions (TypeScript, framework);
  - monorepo package names (`@corp/…`);
  - developer home paths (`/Users/<u>/`, `C:\Users\<u>\`), with the username masked.
- **Package inventory:**
  - pnpm paths `node_modules/.pnpm/name@ver/` and Yarn `.yarn/cache/name-npm-ver-` give exact versions;
  - plain paths give names only, so combine them with `@license name vX` banners found in `sourcesContent`.
- **Third-party maps:** list the URL only, don't fetch. Allow an operator-declared list of first-party CDN hosts.
- **Bounds:**

| Setting | Recommended |
|---|---|
| Maps per scan | 30 (up from 5) |
| Per map | 15 MB |
| Total map bytes | 75 MB |
| Concurrency | 2 |
| Timeout per map | 15 s |
| Oversized map | Parse `sources` from the first 1 MB only |

**Bundle discovery (parse first, fetch only if opted in):**
- **Webpack:** take the `__webpack_require__.p` public path, and the `.u` / `.miniCssF` chunk-URL functions by regex (`"static/chunks/"+…+{id:"hash"}[e]+".js"`). Extract the name and hash maps and rebuild URLs; if the shape isn't recognized, list chunk IDs only.
- **Next.js:** `/_next/static/<buildId>/_buildManifest.js` (route → chunks, which exposes hidden or admin routes) and `_ssgManifest.js`. The `buildId` comes from `__NEXT_DATA__` or from script paths. App-router chunk paths appear in `self.__next_f.push` payloads.
- **Vite:** `__vitePreload(()=>import("./X-hash.js"),[deps])` and `<link rel=modulepreload>`. `.vite/manifest.json` is rarely public.
- **Nuxt 3:** `/_nuxt/builds/latest.json` and `/_nuxt/builds/meta/<id>.json`, plus `window.__NUXT__.config.public`.
- **Remix / React Router 7:** `window.__remixManifest` or `__reactRouterManifest` give routes with hasLoader/hasAction. Skip `/__manifest?p=`, which is an active query.
- **Angular:** `import("./chunk-*.js")` and `loadChildren` in `main-*.js`; `ngsw.json` gives the full asset list.
- **Generic:** CRA `asset-manifest.json`, the Workbox `__WB_MANIFEST` in a registered `sw.js`, and `*.LICENSE.txt` files referenced by `/*! For license information… */`.

**Recommendation on fetching referenced lazy chunks.** It is acceptable as passive *only* under all of these conditions:
- opt-in, default off, labelled "Fetch referenced lazy chunks";
- same-site (`regDomain` match) or operator-declared CDN hosts;
- URLs literally derived from a manifest or runtime map, with no path guessing;
- GET only, static extensions only (`.js`, `.mjs`, `.css`, manifest `.json`, `.txt`), and cookie-less (if the server returns 401/403, record it and don't retry with auth);
- at most 150 files, 30 MB total and 2 MB each, at most 4 requests per second, concurrency 2, depth 2;
- abort after 3 consecutive 429/5xx responses;
- every fetched URL listed in the report.

---

### 6. Static-analysis extractors

**Core: a single linear tokenizer** (about 150 LOC, a `charCodeAt` loop). It recognizes `'`, `"` and `` ` `` strings (with `${}` depth), `//` and `/* */` comments, and regex literals (a `/` after a punctuator or after `return|typeof|case|in|of`). It emits literals and comments with their offsets, and every extractor below runs on that output. This is the cheap part of the JSLuice approach; JSLuice itself uses tree-sitter in Go.

Each extractor is listed with its report section in brackets:

1. **Endpoints [Endpoints]**
   - Run the LinkFinder (MIT) alternatives on string literals only: absolute URL, `/`, `./` and `../` paths, `dir/file.ext`, REST paths with 3+ characters, and `name.(php|aspx|jsp|json|action|html|js|txt|xml)`.
   - JSLuice-like context from the 40 characters before the literal: `fetch(`, `axios.<m>(`, `.get|post|put|patch|delete(`, `open("M",`, `url:`, `baseURL:`, `endpoint:`.
   - Join `"lit"+expr+"lit"` and template literals into `/api/user/{EXPR}`.
   - Output method, template, host (first- or third-party) and source.
   - Tag `/graphql`, `/v\d+/`, `admin|internal|debug`, and paywall words: `entitle|subscri|paywall|meter|premium|billing|checkout|payment|coupon|promo|trial`.
2. **GraphQL [GraphQL operations]**
   - `gql\``, `graphql(\``, `/* GraphQL */\``: extract `(query|mutation|subscription|fragment)\s+(\w+)` and the root fields.
   - `operationName:"…"`; persisted queries via `sha256Hash:"[0-9a-f]{64}"` together with `persistedQuery`; Relay `operationKind` / `cacheID` / `id`; and `__schema` (introspection).
   - Flag entitlement mutations (`unlock`, `grant`, `redeem`).
3. **Client routes [Routes]**
   - `path:\s*["']`, `<Route path=`, Vue and Angular `{path:…, component|loadChildren}`, and the Next.js build manifest.
   - API-constant objects: three or more path-like values.
4. **Config and env [Public config]**
   - Assignments to `window.__(ENV|CONFIG|APP_CONFIG|RUNTIME_CONFIG|INITIAL_STATE|APOLLO_STATE|PRELOADED_STATE)__`, `__NEXT_DATA__`, `__NUXT__`.
   - Keys matching `(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|GATSBY|EXPO_PUBLIC|VUE_APP)_[A-Z0-9_]+`, and Vite `{BASE_URL:"…",MODE:"…",DEV:…}`.
   - Report key names; show values only for booleans and URLs.
   - H when a *public* env key name contains `SECRET|PRIVATE|PASSWORD|SERVICE_ROLE|ADMIN`.
5. **Feature flags [Flags]**
   - `useFlag|variation|isEnabled|getFeatureValue|isOn("x"` calls and embedded flag objects.
   - Highlight paywall, meter and limit flags.
6. **Infrastructure [Infra hints]**
   - Hostnames in literals (require a scheme, `//`, or a known TLD from a ~100-entry list).
   - `localhost`, `*.local|internal|corp|lan|svc.cluster.local`, and labels `dev|stg|staging|qa|uat|preprod|sandbox`.
   - RFC1918 addresses, `169.254.169.254`, IPv6 `fc00::/7`.
7. **Storage [Cloud storage]**
   - S3 `([a-z0-9.-]{3,63})\.s3[.-]…amazonaws\.com`, `s3://`, `arn:aws:s3:::`.
   - GCS `storage.googleapis.com/…` and `gs://`; Azure `*.blob.core.windows.net`.
   - Firebase `firebasestorage.googleapis.com/v0/b/`; DigitalOcean Spaces; Cloudflare R2 `*.r2.dev`.
   - Report names only, never probe ACLs.
8. **Emails [Contacts, masked]**
   - Exclude `@2x`, `@media`, `@scope/pkg`, `git@`, `example.com`.
   - Mask the local part.
9. **Comments [Developer comments]**
   - Tokenizer comments matching `TODO|FIXME|HACK|XXX|BUG|SECURITY|password|secret|token|internal|remove before|debug`. These come mostly from `sourcesContent`.
   - Scrub secrets out of the quoted text.
10. **Debug [Debug indicators]**
    - `debug\s*[:=]\s*(true|!0)`, `NODE_ENV:"development"`, React development builds, `Vue.config.devtools=true`, verbose `console.*` density.
11. **Admin routes [Admin surface]**
    - `/(admin|internal|staff|backoffice|superuser|debug|actuator|graphiql|swagger|api-docs|metrics)`.
12. **Client-side gating [Client-side access checks]** — the key one for paywalls.
    - `\.(isPremium|isSubscriber|isPaid|isPro|hasAccess|hasSubscription|isEntitled|articlesRemaining|freeArticles|meter\w*|paywall\w*)\b`.
    - `entitlements?\.(includes|has|some|indexOf)\(`, `(plan|tier|subscription)\.(status|tier|level)\s*[!=]==?`, `role\s*[!=]==?\s*["'](admin|premium|pro)`.
    - Storage counters: `localStorage.getItem("(meter|paywall|articleCount|views)`, and `document.cookie` meter names.
    - Report the expression (scrubbed) and its kind. Evidence only, never a bypass.
13. **Libraries [Third-party libraries and known vulns]**
    - Fingerprint sources: banner comments (`/*! name vX.Y.Z`, `@license`), `VERSION="x.y.z"`, webpack chunk names, and LICENSE.txt files.
    - Match them against retire.js `jsrepository-v4.json` (Apache-2.0, ~650 KB, 78 libraries). Its extractors are `uri`, `filename` and `filecontent` regexes with a `§§version§§` placeholder, plus `hashes` (sha1 of content) and `func`. Each vulnerability entry has `below` / `atOrAbove`, severity, CVE and GHSA.
    - Its regexes are already JS-compatible.
    - Evaluate `func` only as a parsed dotted-property read in the page, never `eval`.
    - Ship a pinned copy, show the database date in the report, and offer a manual "Update DB" action from `raw.githubusercontent.com/RetireJS/retire.js/master/repository/`. Never update automatically during a scan.

---

### 7. Performance plan (40 MB of JS on a 2015 MacBook Air)

- **Avoid 150 full passes.** That would be roughly 6 GB scanned, an estimated 20–40 s.
- **Keyword prefilter, gitleaks-style.** Two combined alternation regexes compiled once: case-sensitive prefixes (`sk_live|whsec_|AKIA|ASIA|ghp_|…`) and an `i` regex for context words (`stripe|paypal|adyen|…`). One pass collects offsets, which are bucketed by rule. Don't lowercase-copy the bodies.
- **Windowed confirmation.** Run each rule's sticky (`y`) regex at the hit offset; context rules use a window of [hit−80, hit+600]. PEM is found by `indexOf("-----END", start)` within 16 KB. Overall cost is O(N) plus O(hits × window).
- **One tokenizer pass** feeds the generic/entropy rules (literals of 8–200 characters), the decoders and every §6 extractor. Estimated 0.5–1.5 s for 40 MB.
- **`worker_threads`.** Use one worker (two at most on 2 cores). Transfer bodies as `ArrayBuffer`s through `transferList` and decode with `TextDecoder` inside the worker. Only masked findings plus fingerprints come back.
- **Chunking.** Process bodies over 4 MB in 1 MB windows with 16 KB overlap; fingerprint dedupe absorbs duplicates from the overlap.
- **Caps:**
  - keep 4 MB per source and 25 findings per rule per source;
  - 2,000 findings total;
  - 3 s per source, after which mark it "partially scanned";
  - a 60 s secret-scan budget, with coverage reported.
- **ReDoS hygiene.** Every quantifier bounded, no nested quantifiers, no `.*` (minified lines are megabytes long). Add a unit test per regex against 1 MB adversarial strings with a 50 ms limit.
- **Skips.** Generic rules skip `data:` URIs and known vendor libraries (by retire hash or vendor CDN host). Prefix rules always run.
- **Deterministic dedupe:**
  - fingerprint = `crypto.createHmac('sha256', scanSalt).update(value).digest('hex').slice(0, 20)` (80 bits, built into Node, no dependencies);
  - `scanSalt = crypto.randomBytes(32)`, held in memory per scan, so short passwords in the report can't be brute-forced back from their fingerprints;
  - for cross-scan correlation, keep a per-install salt in Electron `safeStorage`;
  - one finding per value fingerprint, holding a set of patternIds (the highest-specificity one wins), a mode, and up to 20 occurrences (`{source, keyName, scrubbed context}`);
  - this replaces the `patternId|masked|source` key, so distinct secrets never collapse.

**Network limits.** docs.rs and tooling.apache.org were blocked in this session, so I couldn't check keyhog's checksum code or the ASF token-standard draft. The CRC32 algorithm was checked locally instead. Allowing those hosts would let them be read.

Sources: [gitleaks.toml](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) · [trufflehog detectors](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors) · [Nosey Parker rules](https://github.com/praetorian-inc/noseyparker/tree/main/crates/noseyparker/data/default/builtin/rules) · [Kingfisher/Betterleaks catalog](https://github.com/mongodb/kingfisher) · [secretlint](https://github.com/secretlint/secretlint) · [GitHub secret-scanning patterns data](https://github.com/github/docs/blob/main/src/secret-scanning/data/pattern-docs/fpt/public-docs.yml) · [GitHub token format blog](https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/) · [npm token format](https://github.blog/security/announcing-npms-new-access-token-format/) · [base62-token](https://npmjs.com/package/base62-token) · [retire.js repository](https://github.com/RetireJS/retire.js/tree/master/repository) · [LinkFinder](https://github.com/GerbenJavado/LinkFinder)
