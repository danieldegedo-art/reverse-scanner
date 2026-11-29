"use strict";

// Secret pattern catalog (~135 rules). Regex facts are taken from the
// research in docs/research/04-secrets-static-analysis.md (gitleaks / Nosey
// Parker / Kingfisher / secretlint are MIT or Apache-2.0; trufflehog is AGPL,
// so only its facts are used, never its code).
//
// Rule fields:
//   id      stable id (older ids kept so findings stay comparable across scans)
//   sev     C critical | H high | M medium | L low | I info
//   pub     "-" secret | "P" public by design | "P*" depends on configuration
//   re      regex source with macros {B} {UUID} {C:words} (expanded below)
//   g       capture group holding the value (0 = whole match)
//   kind    prefix | ctx | struct | generic   (base score 0.85 / 0.60 / 0.85 / 0.35)
//   kw      prefilter keywords that must occur near a match (case-sensitive
//           literals); kwi = case-insensitive context words
//   check   structural check: github_crc | npm_crc | openai_marker | anthropic_suffix
//   label   human-readable name
// Every quantifier is bounded (ReDoS: see test/unit/m7-secrets.test.js).

const B = "(?![A-Za-z0-9_-])";
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
// Case-insensitive keyword part without making the value charset
// case-insensitive: letters outside classes/escapes become [xX].
function ci(src) {
  let out = "";
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") { out += src.slice(i, i + 2); i++; continue; }
    if (c === "[" || c === "{") { const j = src.indexOf(c === "[" ? "]" : "}", i + 1); if (j === -1) throw new Error("unbalanced " + c + " in " + src); out += src.slice(i, j + 1); i = j; continue; }
    if (c === "(" && src[i + 1] === "?") { const m = /^\(\?(?:[:=!]|<[=!])/.exec(src.slice(i)); if (m) { out += m[0]; i += m[0].length - 1; continue; } }
    out += /[a-z]/i.test(c) ? "[" + c.toLowerCase() + c.toUpperCase() + "]" : c;
  }
  return out;
}
const C = (x) => "(?:" + ci(x) + ")[\\w.-]{0,20}[\"'`]?\\s{0,3}(?:=|:|=>|,)\\s{0,5}[\"'`]?";
// Macros; {C:...} may itself contain {m,n} quantifiers (brace depth counted).
function expand(re) {
  let out = "", i = 0;
  while (i < re.length) {
    if (re.startsWith("{C:", i)) {
      let d = 1, j = i + 3;
      for (; j < re.length && d; j++) { if (re[j] === "\\") { j++; continue; } if (re[j] === "{") d++; else if (re[j] === "}") d--; }
      out += C(re.slice(i + 3, j - 1)); i = j; continue;
    }
    if (re.startsWith("{B}", i)) { out += B; i += 3; continue; }
    if (re.startsWith("{UUID}", i)) { out += UUID; i += 6; continue; }
    out += re[i++];
  }
  return out;
}

const R = (id, sev, pub, re, o) => Object.assign({ id, sev, pub, re: expand(re), g: 0, kind: "prefix" }, o || {});
const X = (id, sev, pub, re, kwi, o) => R(id, sev, pub, re, Object.assign({ kind: "ctx", g: 1, kwi }, o || {}));

const RULES = [
  // ---- Payments / paywall ------------------------------------------------
  R("stripe_secret_key", "C", "-", "\\b[rs]k_live_[A-Za-z0-9]{20,247}{B}", { kw: ["sk_live_", "rk_live_"], label: "Stripe live secret/restricted key" }),
  R("stripe_secret_test", "M", "-", "\\b[rs]k_test_[A-Za-z0-9]{20,247}{B}", { kw: ["sk_test_", "rk_test_"], label: "Stripe test secret/restricted key" }),
  R("stripe_publishable_key", "I", "P", "\\bpk_(?:live|test)_[A-Za-z0-9]{20,247}{B}", { kw: ["pk_live_", "pk_test_"], label: "Stripe publishable key (public by design)" }),
  R("stripe_whsec", "C", "-", "\\bwhsec_[A-Za-z0-9+/=]{32,88}{B}", { kw: ["whsec_"], label: "Stripe webhook signing secret" }),
  R("stripe_ephemeral", "M", "-", "\\bek_(?:live|test)_[A-Za-z0-9]{20,200}{B}", { kw: ["ek_live_", "ek_test_"], label: "Stripe ephemeral key" }),
  R("stripe_client_secret", "L", "P*", "\\b(?:pi|seti)_[A-Za-z0-9]{24}_secret_[A-Za-z0-9]{25}{B}", { kw: ["_secret_"], label: "Stripe PaymentIntent/SetupIntent client secret" }),
  R("braintree_access_token", "C", "-", "access_token\\$(?:production|sandbox)\\$[0-9a-z]{16}\\$[0-9a-f]{32}", { kw: ["access_token$"], label: "Braintree access token" }),
  R("braintree_tokenization", "I", "P", "\\b(?:production|sandbox)_[0-9a-z]{8}_[0-9a-z]{16}\\b", { kw: ["production_", "sandbox_"], label: "Braintree tokenization key (public)" }),
  X("braintree_private", "C", "-", "{C:braintree[\\w.-]{0,20}(?:private|secret)}([0-9a-f]{32})\\b", ["braintree"], { label: "Braintree private key" }),
  X("paypal_client_id", "I", "P", "{C:paypal[_.-]?(?:client[_.-]?)?id}(A[A-Za-z0-9_-]{78,99}){B}", ["paypal"], { label: "PayPal client ID (public)" }),
  X("paypal_client_secret", "C", "-", "{C:paypal[_.-]?(?:client[_.-]?)?(?:secret|private)}([A-Za-z0-9_.-]{78,120}){B}", ["paypal"], { label: "PayPal client secret" }),
  X("adyen_api_key", "C", "-", "(?:adyen|x-api-key)[\\s\\S]{0,40}?\\b(AQE[A-Za-z0-9+/=._-]{90,250}){B}", ["adyen", "x-api-key"], { label: "Adyen API key" }),
  X("adyen_client_key", "I", "P", "clientKey[\"'`]?\\s{0,3}[:=]\\s{0,5}[\"'`]((?:live|test)_[A-Z0-9]{32})\\b", ["clientkey"], { label: "Adyen client key (public)" }),
  X("adyen_hmac", "C", "-", "{C:hmac[\\w.-]{0,10}key}([0-9A-F]{64})\\b", ["hmac"], { label: "Adyen HMAC key" }),
  R("square_token", "C", "-", "\\b(?:EAAA[A-Za-z0-9_+=-]{60}|sq0atp-[A-Za-z0-9_-]{22,43}){B}", { kw: ["EAAA", "sq0atp-"], label: "Square access token" }),
  R("square_oauth_secret", "C", "-", "\\b(?:sandbox-)?sq0csp-[A-Za-z0-9_-]{43}{B}", { kw: ["sq0csp-"], label: "Square OAuth secret" }),
  R("square_app_id", "I", "P", "\\b(?:sandbox-)?sq0idp-[A-Za-z0-9_-]{22}{B}", { kw: ["sq0idp-"], label: "Square application ID (public)" }),
  R("razorpay_key_id", "I", "P", "\\brzp_(?:live|test)_[A-Za-z0-9]{14}{B}", { kw: ["rzp_live_", "rzp_test_"], label: "Razorpay key ID (public)" }),
  X("razorpay_secret", "C", "-", "{C:razorpay[\\w.-]{0,12}(?:secret|private)}([A-Za-z0-9]{24}){B}", ["razorpay"], { label: "Razorpay key secret" }),
  R("paddle_api_key", "C", "-", "\\bpdl_(?:live|sdbx)_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}{B}", { kw: ["pdl_live_", "pdl_sdbx_"], label: "Paddle API key" }),
  X("paddle_client_token", "I", "P", "Paddle\\.(?:Initialize|Setup)\\([\\s\\S]{0,80}?\\b((?:live|test)_[a-f0-9]{27})\\b", ["paddle"], { label: "Paddle client-side token (public)" }),
  X("checkout_sk", "C", "-", "checkout[\\s\\S]{0,60}?\\b(sk_(?:test_|sbox_)?(?:" + UUID + "|[a-z0-9]{26,28})){B}", ["checkout"], { label: "Checkout.com secret key" }),
  X("checkout_pk", "I", "P", "checkout[\\s\\S]{0,60}?\\b(pk_(?:test_|sbox_)?(?:" + UUID + "|[a-z0-9]{26,28})){B}", ["checkout"], { label: "Checkout.com public key" }),
  X("mollie_key", "C", "-", "mollie[\\s\\S]{0,60}?\\b((?:live|test)_[A-Za-z0-9]{30}){B}", ["mollie"], { label: "Mollie API key" }),
  X("mollie_access", "C", "-", "mollie[\\s\\S]{0,60}?\\b(access_[A-Za-z0-9]{40}){B}", ["mollie"], { label: "Mollie access token" }),
  R("klarna_api", "C", "-", "\\bklarna_(?:live|test)_api_[A-Za-z0-9_-]{20,120}{B}", { kw: ["klarna_live_api_", "klarna_test_api_"], label: "Klarna API key" }),
  R("klarna_client", "I", "P", "\\bklarna_(?:live|test)_client_[A-Za-z0-9_-]{20,120}{B}", { kw: ["klarna_live_client_", "klarna_test_client_"], label: "Klarna client identifier (public)" }),
  X("chargebee_key", "C", "-", "{C:chargebee[\\w.-]{0,20}(?:api|secret|key)}((?:live|test)_[A-Za-z0-9]{24,40}){B}", ["chargebee"], { label: "Chargebee API key" }),
  X("recurly_private", "C", "-", "{C:recurly[\\w.-]{0,20}(?:api|private|secret)}([0-9a-f]{32})\\b", ["recurly"], { label: "Recurly private API key" }),
  R("recurly_public", "I", "P", "\\bewr1-[A-Za-z0-9]{22}\\b", { kw: ["ewr1-"], label: "Recurly public key" }),
  X("gocardless", "C", "-", "gocardless[\\s\\S]{0,60}?\\b((?:live|sandbox)_[A-Za-z0-9_=-]{40}){B}", ["gocardless"], { label: "GoCardless access token" }),
  R("shopify", "C", "-", "\\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\\b", { kw: ["shpat_", "shpca_", "shppa_", "shpss_"], label: "Shopify access token / shared secret" }),
  X("shopify_storefront", "I", "P", "{C:storefront[\\w.-]{0,12}token}([a-f0-9]{32})\\b", ["storefront"], { label: "Shopify Storefront token (public)" }),
  R("plaid_access", "C", "-", "\\baccess-(?:sandbox|development|production)-{UUID}\\b", { kw: ["access-sandbox-", "access-development-", "access-production-"], label: "Plaid access token" }),
  X("paystack", "C", "-", "paystack[\\s\\S]{0,60}?\\b(sk_(?:live|test)_[a-f0-9]{40})\\b", ["paystack"], { label: "Paystack secret key" }),
  R("flutterwave", "C", "-", "\\bFLWSECK(?:_TEST)?-[a-h0-9]{32}-X\\b", { kw: ["FLWSECK"], label: "Flutterwave secret key" }),
  R("recharge", "C", "-", "\\bsk(?:_test)?_(?:1|2|3|5|10)x[123]_[0-9a-fA-F]{64}\\b", { kw: ["x1_", "x2_", "x3_"], label: "Recharge API token" }),
  X("piano_api_token", "C", "-", "{C:(?:piano|tinypass)[\\w.-]{0,12}(?:api[_-]?)?token}([A-Za-z0-9]{40})\\b", ["piano", "tinypass"], { label: "Piano / Tinypass API token" }),
  X("piano_aid", "I", "P", "[\"']setAid[\"']\\s{0,3},\\s{0,3}[\"']([A-Za-z0-9]{10})[\"']", ["setaid"], { label: "Piano application ID (public)" }),
  X("zephr_secret", "H", "-", "{C:zephr[\\w.-]{0,20}(?:secret|access[_-]?key)}([A-Za-z0-9_-]{24,200}){B}", ["zephr"], { label: "Zephr secret / access key" }),
  // ---- Cloud ---------------------------------------------------------------
  R("aws_access_key_id", "H", "-", "\\b(?:AKIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z2-7]{16}\\b", { kw: ["AKIA", "ABIA", "ACCA", "A3T"], label: "AWS access key ID", aws: true }),
  R("aws_temp_key_id", "H", "-", "\\bASIA[A-Z2-7]{16}\\b", { kw: ["ASIA"], label: "AWS temporary access key ID", aws: true }),
  X("aws_secret_access_key_ctx", "C", "-", "{C:aws[\\w.-]{0,20}secret[\\w.-]{0,12}|secretaccesskey}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", ["aws", "secretaccesskey"], { label: "AWS secret access key" }),
  X("aws_session_token", "C", "-", "{C:(?:aws[\\w.-]{0,8})?session[_-]?token|x-amz-security-token}([A-Za-z0-9/+=%]{100,2000})", ["session_token", "sessiontoken", "session-token", "x-amz-security-token"], { label: "AWS session token" }),
  R("aws_presigned", "L", "P*", "X-Amz-Signature=[0-9a-f]{64}", { kw: ["X-Amz-Signature="], label: "AWS pre-signed URL signature" }),
  R("aws_appsync", "M", "P*", "\\bda2-[a-z0-9]{26}\\b", { kw: ["da2-"], label: "AWS AppSync API key" }),
  R("cognito_pool", "I", "P", "\\b[a-z]{2}-[a-z]{3,10}-\\d:{UUID}\\b", { kwi: ["cognito", "identitypool"], label: "Amazon Cognito identity pool ID (public)" }),
  R("gcp_service_account", "C", "-", "\"type\"\\s{0,3}:\\s{0,3}\"service_account\"[\\s\\S]{0,4000}?\"private_key\"\\s{0,3}:\\s{0,3}\"-----BEGIN", { kw: ["service_account"], label: "GCP service-account key file" }),
  R("google_api_key", "M", "P*", "\\bAIza[A-Za-z0-9_-]{35}{B}", { kw: ["AIza"], label: "Google API key (verify key restrictions)" }),
  R("google_oauth_secret", "C", "-", "\\bGOCSPX-[A-Za-z0-9_-]{28}{B}", { kw: ["GOCSPX-"], label: "Google OAuth client secret" }),
  R("google_access_token", "H", "-", "\\bya29\\.[A-Za-z0-9_-]{20,1024}{B}", { kw: ["ya29."], label: "Google OAuth access token" }),
  R("google_refresh", "H", "-", "\\b1//0[A-Za-z0-9_-]{40,400}{B}", { kw: ["1//0"], label: "Google OAuth refresh token" }),
  R("google_client_id", "I", "P", "\\b\\d{6,30}-[a-z0-9_]{32}\\.apps\\.googleusercontent\\.com\\b", { kw: [".apps.googleusercontent.com"], label: "Google OAuth client ID (public)" }),
  R("fcm_server_key", "C", "-", "\\bAAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{134}{B}", { kw: ["APA91b"], label: "Firebase Cloud Messaging server key" }),
  R("firebase_db_url", "L", "P", "https://[a-z0-9-]{1,63}\\.(?:firebaseio\\.com|firebasedatabase\\.app)", { kw: ["firebaseio.com", "firebasedatabase.app"], label: "Firebase Realtime Database URL" }),
  R("azure_conn_string", "C", "-", "(?:AccountName|SharedAccessKeyName)\\s{0,3}=\\s{0,3}[^;\"'\\s]{2,80};[^;\"'\\n]{0,10}(?:AccountKey|SharedAccessKey)\\s{0,3}=\\s{0,3}([A-Za-z0-9/+]{20,100}={0,3})", { kw: ["AccountKey", "SharedAccessKey"], g: 1, label: "Azure storage / Service Bus connection string" }),
  X("azure_storage_key", "C", "-", "{C:accountkey|storage[\\w.-]{0,10}key}([A-Za-z0-9+/]{86}==)", ["accountkey", "storage"], { label: "Azure storage account key" }),
  R("azure_sas", "H", "-", "[?&]sv=[^&\\s\"']{4,20}&[^\\s\"'<>]{0,300}?[?&]?sig=[A-Za-z0-9%+/=]{40,120}", { kw: ["sig="], label: "Azure SAS token URL" }),
  R("azure_ad_secret", "C", "-", "(?<![\\w~.-])[A-Za-z0-9_~.]{3}\\dQ~[A-Za-z0-9_~.-]{31,34}(?![\\w~.-])", { kw: ["Q~"], label: "Azure AD client secret" }),
  R("azure_appconfig", "C", "-", "https://[a-z0-9-]{1,63}\\.azconfig\\.io;Id=[^;]{8,30};Secret=[A-Za-z0-9+/]{36,50}=", { kw: [".azconfig.io"], label: "Azure App Configuration connection string" }),
  R("azure_devops_pat", "C", "-", "\\b[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}\\b", { kw: ["AZDO"], label: "Azure DevOps PAT" }),
  R("azure_redis", "C", "-", "\\.redis\\.cache\\.windows\\.net:6380,password=([^,]{44})", { kw: [".redis.cache.windows.net"], g: 1, label: "Azure Redis connection string (password)" }),
  R("digitalocean", "C", "-", "\\bdo[opr]_v1_[a-f0-9]{64}\\b", { kw: ["doo_v1_", "dop_v1_", "dor_v1_"], label: "DigitalOcean token" }),
  R("heroku", "C", "-", "\\bHRKU-AA[A-Za-z0-9_-]{58}{B}", { kw: ["HRKU-AA"], label: "Heroku API key" }),
  X("heroku_legacy", "C", "-", "{C:heroku[\\w.-]{0,12}(?:api[_-]?)?key}(" + UUID + ")\\b", ["heroku"], { label: "Heroku API key (legacy UUID)" }),
  R("cloudflare_token", "C", "-", "\\bcf[ua]t_[A-Za-z0-9]{40}[a-f0-9]{8}\\b", { kw: ["cfut_", "cfat_"], label: "Cloudflare API token" }),
  R("cloudflare_origin_ca", "C", "-", "\\bv1\\.0-[a-f0-9]{24}-[a-f0-9]{146}\\b", { kw: ["v1.0-"], label: "Cloudflare Origin CA key" }),
  X("cloudflare_global", "C", "-", "{C:cloudflare|x-auth-key}([a-f0-9]{37})\\b", ["cloudflare", "x-auth-key"], { label: "Cloudflare global API key" }),
  R("alibaba", "H", "-", "\\bLTAI[A-Za-z0-9]{17,21}\\b", { kw: ["LTAI"], label: "Alibaba Cloud AccessKey ID" }),
  R("vercel", "C", "-", "\\bvc[paikr]_[A-Za-z0-9_-]{56}{B}", { kw: ["vcp_", "vca_", "vci_", "vck_", "vcr_"], label: "Vercel token" }),
  R("supabase_secret", "C", "-", "\\b(?:sb_secret_[A-Za-z0-9_-]{31}|sbp_[a-z0-9]{40}){B}", { kw: ["sb_secret_", "sbp_"], label: "Supabase secret / personal access token" }),
  R("supabase_publishable", "I", "P", "\\bsb_publishable_[A-Za-z0-9_-]{20,120}{B}", { kw: ["sb_publishable_"], label: "Supabase publishable key (public)" }),
  // ---- Comms ---------------------------------------------------------------
  R("twilio_api_key", "H", "-", "\\bSK[0-9a-fA-F]{32}\\b", { kw: ["SK"], label: "Twilio API key SID" }),
  R("twilio_sid", "L", "-", "\\bAC[0-9a-f]{32}\\b", { kw: ["AC"], label: "Twilio account SID" }),
  X("twilio_auth", "C", "-", "{C:twilio[\\w.-]{0,12}(?:auth|token|secret)}([0-9a-f]{32})\\b", ["twilio"], { label: "Twilio auth token" }),
  R("sendgrid_key", "C", "-", "\\bSG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b", { kw: ["SG."], label: "SendGrid API key" }),
  R("mailchimp", "C", "-", "\\b[0-9a-f]{32}-us\\d{1,2}\\b", { kw: ["-us"], label: "Mailchimp API key" }),
  X("mandrill", "H", "-", "{C:mandrill}([A-Za-z0-9_-]{22}){B}", ["mandrill"], { label: "Mandrill API key" }),
  X("postmark", "C", "-", "{C:postmark|x-postmark-server-token}(" + UUID + ")\\b", ["postmark"], { label: "Postmark server token" }),
  R("mailgun_key", "H", "-", "\\bkey-[0-9a-f]{32}\\b", { kw: ["key-"], label: "Mailgun API key" }),
  R("brevo", "C", "-", "\\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\\b", { kw: ["xkeysib-"], label: "Brevo (Sendinblue) API key" }),
  R("resend", "C", "-", "\\bre_[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24}\\b", { kw: ["re_"], label: "Resend API key" }),
  R("slack_token", "C", "-", "\\bxox[abeoprs]-(?:\\d{1,20}-)?[0-9A-Za-z-]{10,250}\\b", { kw: ["xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-"], label: "Slack token" }),
  R("slack_webhook", "H", "-", "https://hooks\\.slack\\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}", { kw: ["hooks.slack.com/"], label: "Slack webhook URL" }),
  R("discord_webhook", "H", "-", "https://(?:\\w{1,20}\\.)?discord(?:app)?\\.com/api/webhooks/\\d{17,20}/[A-Za-z0-9_-]{60,68}", { kw: ["/api/webhooks/"], label: "Discord webhook URL" }),
  R("teams_webhook", "H", "-", "https://[a-z0-9]{1,63}\\.webhook\\.office\\.com/webhookb2/[0-9a-f-]{36}@[0-9a-f-]{36}/IncomingWebhook/[a-z0-9]{32}/[0-9a-f-]{36}", { kw: [".webhook.office.com/"], label: "Microsoft Teams webhook URL" }),
  R("telegram_bot", "H", "-", "\\b\\d{5,16}:A[A-Za-z0-9_-]{34}\\b", { kw: [":A"], label: "Telegram bot token" }),
  // ---- Dev / SaaS ----------------------------------------------------------
  R("github_token", "C", "-", "\\bgh[pousr]_[A-Za-z0-9]{36}\\b", { kw: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], check: "github_crc", label: "GitHub token" }),
  R("github_pat_fine", "C", "-", "\\bgithub_pat_[A-Za-z0-9_]{82}\\b", { kw: ["github_pat_"], label: "GitHub fine-grained PAT" }),
  R("gitlab_pat", "C", "-", "\\b(?:glpat|gldt|glrt|glptt|glft|glsoat|gloas|glimt|glagent|glffct)-[A-Za-z0-9_-]{20,64}\\b", { kw: ["glpat-", "gldt-", "glrt-", "glptt-", "glft-", "glsoat-", "gloas-", "glimt-", "glagent-", "glffct-"], label: "GitLab token" }),
  R("gitlab_routable", "C", "-", "\\bgl(?:pat|rt)-[A-Za-z0-9_-]{27,300}\\.[0-9a-z]{2}\\.?[0-9a-z]{7,9}\\b", { kw: ["glpat-", "glrt-"], label: "GitLab routable token" }),
  R("gitlab_runner_reg", "H", "-", "\\bGR1348941[A-Za-z0-9_-]{20}\\b", { kw: ["GR1348941"], label: "GitLab runner registration token" }),
  R("npm_token", "H", "-", "\\bnpm_[A-Za-z0-9]{36}\\b", { kw: ["npm_"], check: "npm_crc", label: "npm access token" }),
  R("pypi", "H", "-", "\\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000}", { kw: ["pypi-AgEIcHlwaS5vcmc"], label: "PyPI upload token" }),
  R("docker", "H", "-", "\\bdckr_(?:pat_[A-Za-z0-9_-]{27}|oat_[A-Za-z0-9_-]{32}){B}", { kw: ["dckr_pat_", "dckr_oat_"], label: "Docker Hub token" }),
  R("atlassian", "C", "-", "\\bAT[AC]TT3xFfG[A-Za-z0-9+/=_-]{20,250}=[A-Za-z0-9]{8}\\b", { kw: ["TT3xFfG"], label: "Atlassian API token" }),
  R("linear", "H", "-", "\\blin_api_[A-Za-z0-9]{40}\\b", { kw: ["lin_api_"], label: "Linear API key" }),
  R("notion", "H", "-", "\\b(?:ntn_\\d{11}[A-Za-z0-9]{35}|secret_[A-Za-z0-9]{43})\\b", { kw: ["ntn_", "secret_"], label: "Notion integration token" }),
  R("figma", "H", "-", "\\bfig[dp]_[A-Za-z0-9_=-]{38,54}{B}", { kw: ["figd_", "figp_"], label: "Figma token" }),
  R("sentry_token", "H", "-", "\\bsntryu_[a-f0-9]{64}\\b|\\bsntrys_eyJpYXQiO[A-Za-z0-9+/=_]{40,500}", { kw: ["sntryu_", "sntrys_"], label: "Sentry auth token" }),
  R("sentry_dsn", "I", "P", "https://[0-9a-f]{32}(?::[0-9a-f]{32})?@[a-z0-9.-]{1,100}sentry\\.io/\\d{1,12}", { kw: ["sentry.io/"], label: "Sentry DSN (public unless it holds a legacy secret)" }),
  R("postman", "H", "-", "\\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\\b", { kw: ["PMAK-"], label: "Postman API key" }),
  R("databricks", "C", "-", "\\bdapi[a-f0-9]{32}(?:-\\d)?\\b", { kw: ["dapi"], label: "Databricks token" }),
  R("vault", "C", "-", "\\bhv[sb]\\.[A-Za-z0-9_-]{90,300}\\b", { kw: ["hvs.", "hvb."], label: "HashiCorp Vault token" }),
  R("terraform", "C", "-", "\\b[a-z0-9]{14}\\.atlasv1\\.[a-z0-9_=-]{60,70}\\b", { kw: [".atlasv1."], label: "Terraform Cloud token" }),
  R("grafana", "H", "-", "\\b(?:glc_[A-Za-z0-9+/]{32,400}={0,3}|glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?![A-Za-z0-9+/=_])", { kw: ["glc_", "glsa_"], label: "Grafana token" }),
  R("newrelic", "H", "-", "\\bNR(?:AK-[A-Z0-9]{27}|II-[A-Za-z0-9_-]{32})\\b", { kw: ["NRAK-", "NRII-"], label: "New Relic API / insert key" }),
  R("newrelic_browser", "I", "P", "\\bNRJS-[a-f0-9]{19}\\b", { kw: ["NRJS-"], label: "New Relic browser key (public)" }),
  R("doppler", "C", "-", "\\bdp\\.(?:pt|st|sa|ct|scim|audit)\\.[A-Za-z0-9]{40,44}\\b", { kw: ["dp.pt.", "dp.st.", "dp.sa.", "dp.ct.", "dp.scim.", "dp.audit."], label: "Doppler token" }),
  R("onepassword", "C", "-", "\\bops_eyJ[A-Za-z0-9+/]{250,4000}={0,3}", { kw: ["ops_eyJ"], label: "1Password service-account token" }),
  R("posthog_personal", "C", "-", "\\bphx_[A-Za-z0-9_]{43,48}\\b", { kw: ["phx_"], label: "PostHog personal API key" }),
  R("posthog_project", "I", "P", "\\bphc_[A-Za-z0-9_]{43,48}\\b", { kw: ["phc_"], label: "PostHog project key (public)" }),
  R("launchdarkly", "C", "-", "\\b(?:sdk|api)-[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}\\b", { kw: ["sdk-", "api-"], label: "LaunchDarkly SDK / API key" }),
  X("datadog_rum", "I", "P", "clientToken[\"'`]?\\s{0,3}[:=]\\s{0,5}[\"'`](pub[0-9a-f]{32})\\b", ["clienttoken"], { label: "Datadog RUM client token (public)" }),
  R("configcat", "I", "P", "configcat-sdk-1/[A-Za-z0-9_-]{22}/[A-Za-z0-9_-]{22}", { kw: ["configcat-sdk-1/"], label: "ConfigCat SDK key (public)" }),
  X("algolia", "I", "P*", "{C:algolia[\\w.-]{0,12}(?:api[_-]?)?key|apikey}([a-f0-9]{32})\\b", ["algolia", "apikey"], { label: "Algolia API key (search key is public; admin key is secret)" }),
  R("mapbox_public", "I", "P", "\\bpk\\.eyJ[A-Za-z0-9_-]{20,128}\\.[A-Za-z0-9_-]{20,30}\\b", { kw: ["pk.eyJ"], label: "Mapbox public token" }),
  R("mapbox_secret", "C", "-", "\\b[st]k\\.eyJ[A-Za-z0-9_-]{20,128}\\.[A-Za-z0-9_-]{20,30}\\b", { kw: ["sk.eyJ", "tk.eyJ"], label: "Mapbox secret / temporary token" }),
  R("recaptcha", "I", "P*", "\\b6L[0-9A-Za-z_-]{38}\\b", { kw: ["6L"], label: "reCAPTCHA key (site key public; secret key has the same shape)" }),
  X("segment_write", "I", "P", "analytics\\.load\\(\\s{0,3}[\"']([A-Za-z0-9]{32})[\"']", ["analytics.load"], { label: "Segment write key (public)" }),
  R("segment_api", "H", "-", "\\bsgp_[A-Za-z0-9]{64}\\b", { kw: ["sgp_"], label: "Segment public API token" }),
  X("mixpanel_amplitude", "I", "P", "{C:mixpanel|amplitude}([a-f0-9]{32})\\b", ["mixpanel", "amplitude"], { label: "Mixpanel / Amplitude project key (public)" }),
  // ---- AI ------------------------------------------------------------------
  R("openai_key", "C", "-", "\\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,200}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})(?![A-Za-z0-9_-])", { kw: ["sk-proj-", "sk-svcacct-", "sk-admin-", "T3BlbkFJ"], check: "openai_marker", label: "OpenAI API key" }),
  R("anthropic_key", "C", "-", "\\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{80,120}(?![A-Za-z0-9_-])", { kw: ["sk-ant-"], check: "anthropic_suffix", label: "Anthropic API key" }),
  R("huggingface", "H", "-", "\\b(?:hf_|api_org_)[A-Za-z]{34}\\b", { kw: ["hf_", "api_org_"], label: "Hugging Face token" }),
  R("replicate", "H", "-", "\\br8_[A-Za-z0-9_-]{37}\\b", { kw: ["r8_"], label: "Replicate API token" }),
  R("llm_misc", "C", "-", "\\b(?:gsk_[A-Za-z0-9]{52}|xai-[A-Za-z0-9_-]{70,120}|pplx-[A-Za-z0-9]{48}|sk-or-v1-[0-9a-f]{64})\\b", { kw: ["gsk_", "xai-", "pplx-", "sk-or-v1-"], label: "LLM provider API key (Groq / xAI / Perplexity / OpenRouter)" }),
  X("cohere", "H", "-", "{C:cohere|co_api_key}([A-Za-z0-9]{40})\\b", ["cohere", "co_api_key"], { label: "Cohere API key" }),
  R("pinecone", "H", "-", "\\bpcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}\\b", { kw: ["pcsk_"], label: "Pinecone API key" }),
  // ---- DB URIs, keys, code secrets ---------------------------------------
  R("basic_auth_url", "C", "-", "\\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?|mssql|ldaps?|smtps?|ftps?|https?)://[^:/@\\s'\"`]{1,128}:[^/@\\s'\"`]{1,256}@[A-Za-z0-9.-]{2,253}", { kw: ["://"], label: "Credentials embedded in a URI (user:password@host)" }),
  R("jdbc_password", "C", "-", "[?;&](?:password|pwd)=(?<=jdbc:[a-z0-9]{1,20}:[^\\s'\"]{0,300}[?;&](?:password|pwd)=)([^&;\\s'\"]{3,128})", { kw: ["password=", "pwd="], g: 1, before: 340, label: "JDBC URL with password" }),
  R("ado_odbc", "C", "-", "(?:Server|Data Source|Host)=[^;]{1,128};[^\"'\\n]{0,200}?(?:Password|Pwd)=[^;\"'\\n]{4,128}", { kw: ["Password=", "Pwd="], label: "ADO/ODBC connection string with password" }),
  R("private_key_block", "C", "-", "-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----", { kw: ["-----BEGIN"], pem: true, label: "Private key block (PEM)" }),
  R("private_key_b64", "C", "-", "\\bLS0tLS1CRUdJTi[A-Za-z0-9+/=]{50,20000}", { kw: ["LS0tLS1CRUdJTi"], b64pem: true, label: "Base64-encoded PEM block" }),
  R("putty_key", "C", "-", "PuTTY-User-Key-File-[23]:", { kw: ["PuTTY-User-Key-File-"], label: "PuTTY private key file" }),
  R("jwk_private", "C", "-", "\"kty\"\\s{0,3}:\\s{0,3}\"(?:RSA|EC|OKP)\"[^{}]{0,2000}?\"d\"\\s{0,3}:\\s{0,3}\"[A-Za-z0-9_-]{20,4000}\"", { kw: ["\"kty\""], label: "Private JSON Web Key (has \"d\")" }),
  R("age_key", "C", "-", "AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}", { kw: ["AGE-SECRET-KEY-1"], label: "age encryption secret key" }),
  R("jwt", "M", "-", "\\beyJ[A-Za-z0-9_-]{8,4000}\\.eyJ[A-Za-z0-9_-]{8,8000}\\.[A-Za-z0-9_-]{0,2000}", { kw: ["eyJ"], jwt: true, label: "JSON Web Token (JWT)" }),
  R("jwe", "L", "-", "\\beyJ[A-Za-z0-9_-]{10,4000}(?:\\.[A-Za-z0-9_-]{0,8000}){4}(?![.A-Za-z0-9_-])", { kw: ["eyJ"], label: "JSON Web Encryption (JWE) token" }),
  X("jwt_secret_ctx", "C", "-", "{C:jwt[_-]?secret|signing[_-]?(?:key|secret)|hmac[_-]?(?:key|secret)|token[_-]?secret|session[_-]?secret}([^\"'`\\s]{8,200})", ["jwt", "signing", "hmac", "token_secret", "tokensecret", "session_secret", "sessionsecret", "token-secret", "session-secret"], { label: "Signing secret (JWT / HMAC / session)" }),
  X("basic_auth_literal", "H", "-", "[\"'`]Basic\\s{1,3}([A-Za-z0-9+/]{8,400}={0,2})[\"'`]", ["basic"], { label: "Hard-coded HTTP Basic credentials", basic: true }),
  X("bearer_literal", "H", "-", "[\"'`]Bearer\\s{1,3}([A-Za-z0-9._~+/-]{20,2000}=*)[\"'`]", ["bearer"], { label: "Hard-coded Bearer token" }),
  R("password_hash", "M", "-", "\\$2[abxy]\\$\\d{2}\\$[./A-Za-z0-9]{53}|\\$[56]\\$(?:rounds=\\d{1,7}\\$)?[./A-Za-z0-9]{8,16}\\$[./A-Za-z0-9]{43,86}", { kw: ["$2a$", "$2b$", "$2x$", "$2y$", "$5$", "$6$"], label: "Password hash (bcrypt / sha-crypt)" }),
  X("url_key_param", "M", "-", "[?&](?:api[_-]?key|access[_-]?token|token|key|secret|sig|signature|client_secret|password)=([^&#\\s\"'<>]{12,400})", ["key=", "token=", "secret=", "sig=", "signature=", "password="], { kind: "ctx", label: "Credential in a URL query parameter" }),
];

module.exports = { RULES, ci, expand };
