"use strict";

// Second signal classes for provider attribution (v3 M7, research 04 C2):
// hostname grammars of managed services and certificate-issuer classes.
// Hostnames are already public (the page contacted them); only the provider,
// service and region are derived. Account / project parts are never kept.
// Grammars are anchored and bounded (labels <= 63 chars).

const L = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const AWS_REGION = "((?:us|eu|ap|sa|ca|me|af|il|mx)(?:-gov)?-[a-z]{4,9}-\\d)";
const GRAMMARS = [
  // AWS
  [new RegExp("^" + L + "\\.execute-api\\." + AWS_REGION + "\\.amazonaws\\.com$"), "aws", "API_GATEWAY", 1],
  [new RegExp("^" + L + "\\.lambda-url\\." + AWS_REGION + "\\.on\\.aws$"), "aws", "LAMBDA", 1],
  [new RegExp("^(?:" + L + "\\.)+" + AWS_REGION + "\\.elb\\.amazonaws\\.com$"), "aws", "ELB", 1],
  [/^d[a-z0-9]{12,14}\.cloudfront\.net$/, "aws", "CLOUDFRONT", null],
  [new RegExp("^(?:" + L + "\\.)?s3[.-]" + AWS_REGION + "\\.amazonaws\\.com$"), "aws", "S3", 1],
  [new RegExp("^(?:" + L + "\\.)?s3\\.amazonaws\\.com$"), "aws", "S3", null],
  [new RegExp("^" + L + "\\.appsync-api\\." + AWS_REGION + "\\.amazonaws\\.com$"), "aws", "APPSYNC", 1],
  [new RegExp("^cognito-(?:idp|identity)\\." + AWS_REGION + "\\.amazonaws\\.com$"), "aws", "COGNITO", 1],
  [new RegExp("^" + L + "\\." + AWS_REGION + "\\.awsapprunner\\.com$"), "aws", "APP_RUNNER", 1],
  [new RegExp("^(?:" + L + "\\.)+" + AWS_REGION + "\\.elasticbeanstalk\\.com$"), "aws", "ELASTIC_BEANSTALK", 1],
  [new RegExp("^(?:" + L + "\\.)+amplifyapp\\.com$"), "aws", "AMPLIFY", null],
  // Google
  [/^[a-z0-9-]{1,63}-\d{6,14}\.([a-z]+-[a-z]+\d{1,2})\.run\.app$/, "gcp", "CLOUD_RUN", 1],
  [/^[a-z0-9-]{1,63}-[a-z0-9]{6,12}-[a-z]{2}\.a\.run\.app$/, "gcp", "CLOUD_RUN", null],
  [/^([a-z]+-[a-z]+\d{1,2})-[a-z0-9-]{1,63}\.cloudfunctions\.net$/, "gcp", "CLOUD_FUNCTIONS", 1],
  [/^[a-z0-9-]{1,63}\.([a-z]+-[a-z]+\d{1,2})\.firebasedatabase\.app$/, "gcp", "FIREBASE_RTDB", 1],
  [/^[a-z0-9-]{1,63}\.(?:firebaseapp\.com|web\.app)$/, "gcp", "FIREBASE_HOSTING", null],
  [/^[a-z0-9-]{1,63}\.appspot\.com$/, "gcp", "APP_ENGINE", null],
  [/^(?:[a-z0-9-]{1,63}\.)?storage\.googleapis\.com$/, "gcp", "CLOUD_STORAGE", null],
  // Azure
  [/^[a-z0-9-]{1,63}\.azurewebsites\.net$/, "azure", "AppService", null],
  [/^[a-z0-9-]{1,63}(?:-[a-z0-9]{6,20})?\.[a-z0-9-]{1,40}\.azurefd\.net$|^[a-z0-9-]{1,63}\.azurefd\.net$/, "azure", "AzureFrontDoor", null],
  [/^[a-z0-9-]{1,63}\.[a-z0-9-]{1,63}\.([a-z]{4,20}\d?)\.azurecontainerapps\.io$/, "azure", "ContainerApps", 1],
  [/^[a-z0-9-]{1,63}\.blob\.core\.windows\.net$/, "azure", "Storage", null],
  [/^[a-z0-9-]{1,63}\.azure-api\.net$/, "azure", "ApiManagement", null],
  [/^[a-z0-9-]{1,63}\.azureedge\.net$/, "azure", "AzureCDN", null],
  // PaaS / edge platforms
  [/^(?:[a-z0-9-]{1,63}\.)+vercel\.app$/, "vercel", "hosting", null],
  [/^(?:[a-z0-9-]{1,63}\.)+netlify\.app$/, "netlify", "hosting", null],
  [/^[a-z0-9-]{1,63}\.herokuapp\.com$/, "heroku", "hosting", null],
  [/^[a-z0-9-]{1,63}\.fly\.dev$/, "fly", "hosting", null],
  [/^[a-z0-9-]{1,63}\.onrender\.com$/, "render", "hosting", null],
  [/^(?:[a-z0-9-]{1,63}\.)+pages\.dev$/, "cloudflare", "PAGES", null],
  [/^(?:[a-z0-9-]{1,63}\.)+workers\.dev$/, "cloudflare", "WORKERS", null],
  [/^[a-z0-9-]{1,63}\.up\.railway\.app$/, "railway", "hosting", null],
  [/^[a-z0-9-]{1,63}\.github\.io$/, "github", "pages", null],
  [/^(?:[a-z0-9-]{1,63}\.)+global\.ssl\.fastly\.net$|^(?:[a-z0-9-]{1,63}\.)+map\.fastly\.net$/, "fastly", "edge", null],
  [/^(?:[a-z0-9-]{1,63}\.)+(?:akamaized|akamaihd|edgekey|edgesuite|akamaiedge)\.net$/, "akamai", "edge", null],
  // SaaS back-ends with a region in the hostname
  [/^[a-z0-9]{20}\.supabase\.co$/, "supabase", "project", null],
  [/^[a-z0-9-]{1,63}\.(eu|au|jp|uk|ca|us)\.auth0\.com$/, "auth0", "tenant", 1],
  [/^o\d{1,10}\.ingest\.([a-z]{2})\.sentry\.io$/, "sentry", "ingest", 1],
];

// host -> { provider, service, region } | null. Never returns host parts.
function matchHostname(host) {
  const h = String(host || "").toLowerCase().replace(/:\d+$/, "");
  if (h.length > 253) return null;
  for (const [re, provider, service, regionGroup] of GRAMMARS) {
    const m = re.exec(h);
    if (m) return { provider, service, region: regionGroup ? m[regionGroup] || null : null };
  }
  return null;
}

// Certificate issuer (securityDetails.issuer) -> provider hint class.
// (Issuer names: research 04 C2, partly unverified; weak signal class G.)
const ISSUERS = [
  [/^Amazon( RSA| ECDSA)?\b|^Amazon$/i, "aws", "ACM (AWS-managed endpoints only)"],
  [/^(WE1|WR1|WE2|WR2|GTS CA \dD\d|GTS CA \d[A-Z]\d|GTS Root)/i, "google-trust-services", "Google Trust Services (Google- or Cloudflare-managed)"],
  [/^Microsoft Azure .*TLS Issuing CA|^Microsoft (RSA|ECC) TLS/i, "azure", "Microsoft Azure TLS (Front Door / App Service)"],
  [/^(R3|R1[0-4]|E[1-9]|E[5-9]|YE\d|YR\d)$|Let's Encrypt/i, "letsencrypt", "Let's Encrypt (ACME; PaaS or self-hosted)"],
  [/^Cloudflare Inc ECC CA|^Cloudflare TLS Issuing/i, "cloudflare", "Cloudflare-managed certificate"],
  [/^GlobalSign Atlas R3 DV TLS CA/i, "globalsign", "GlobalSign Atlas (Fastly-managed TLS among others)"],
  [/^Sectigo|^ZeroSSL/i, "sectigo", "Sectigo / ZeroSSL (ACME or commercial)"],
  [/^DigiCert|^GeoTrust|^Thawte|^RapidSSL/i, "digicert", "DigiCert family (commercial)"],
];
function issuerClass(issuer) {
  const s = String(issuer || "").slice(0, 200);
  for (const [re, cls, label] of ISSUERS) if (re.test(s)) return { cls, label };
  return s ? { cls: "other", label: "other issuer" } : null;
}

// Edge vendor (from headers) -> provider id of its published ranges.
const VENDOR_PROVIDER = { cloudflare: "cloudflare", cloudfront: "aws", "aws-s3": "aws", fastly: "fastly", akamai: "akamai", "google-frontend": "google", "google-cloud-storage": "gcp", "azure-front-door": "azure", "azure-storage": "azure", bunny: "bunny", "github-pages": "github" };
const ISSUER_PROVIDERS = { aws: ["aws"], "google-trust-services": ["google", "gcp", "cloudflare"], azure: ["azure"], cloudflare: ["cloudflare"], globalsign: ["fastly"] };

module.exports = { matchHostname, issuerClass, VENDOR_PROVIDER, ISSUER_PROVIDERS, GRAMMARS };
