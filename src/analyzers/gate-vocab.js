"use strict";

// Gate vocabulary (pure, shared by the body worker and the gate analyzer).
//
// Everything here classifies NAMES (field names, header names, path
// segments) or turns a value into a CLASS from a closed list, in memory, so
// only the class ever leaves the worker. No value is kept.
//
//   fieldClasses("creditsRemaining")   -> ["credit", "counter"]
//   pathClasses("models[].locked")     -> ["model", "verdict"]
//   errorClass("insufficient_credits") -> "credit"
//   ctaClass("Start your free trial")  -> "trial"      (in-page, see domscan)

// Split a field name into lower-case words: camelCase, snake_case, kebab.
function words(name) {
  return String(name || "").replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}
const any = (ws, set) => ws.some((w) => set.has(w));
const S = (...xs) => new Set(xs);

const W = {
  meter: S("meter", "metered", "metering", "pv", "pageviews", "pageview"),
  meterObj: S("views", "view", "articles", "article", "reads", "read", "stories", "story", "clicks"),
  counter: S("left", "remaining", "count", "used", "usage", "limit", "limits", "max", "cap", "allowance", "balance", "quota", "total", "available", "consumed", "spent"),
  credit: S("credit", "credits", "coins", "coin"),
  quota: S("quota", "quotas", "usage", "usages"),
  quotaObj: S("messages", "message", "requests", "request", "generations", "generation", "queries", "query", "runs", "calls", "uploads", "exports", "minutes", "searches", "prompts", "images", "downloads"),
  seat: S("seat", "seats", "license", "licenses", "licence", "licences"),
  seatObj: S("members", "users", "collaborators", "editors"),
  role: S("role", "roles", "permission", "permissions", "perms", "scope", "scopes", "admin", "owner", "editor", "viewer", "privileges", "acl"),
  trial: S("trial", "trialing", "trials"),
  expiry: S("expires", "expired", "expiry", "expiration", "ends", "ended", "lapsed", "renews"),
  plan: S("plan", "plans", "tier", "tiers", "subscription", "subscriptions", "subscribed", "subscriber", "premium", "pro", "paid", "entitlement", "entitlements", "entitled", "membership", "sku", "product", "license_type", "feature", "features", "addon", "addons"),
  model: S("model", "models", "engine", "engines", "llm"),
  verdict: S("access", "allowed", "allow", "allows", "granted", "grant", "locked", "lock", "unlocked", "blocked", "denied", "deny", "permitted", "paywall", "paywalled", "gate", "gated", "decision", "verdict", "eligible", "exceeded", "reached", "restricted", "disabled", "enabled", "show", "visible", "blur", "truncated", "preview"),
  can: S("can", "may"),
  has: S("has"),
  is: S("is"),
  api: S("api", "apikey", "key", "keys", "ratelimit", "rate"),
};

// Classes of one field name. "attribute" = a fact about the viewer (plan,
// role, trial date) the client can decide from; "verdict" = a decision for
// this resource (allowed, locked, canEdit); "counter" = a number that counts
// toward or away from a limit.
function fieldClasses(name) {
  const ws = words(name);
  const out = new Set();
  if (!ws.length) return [];
  if (any(ws, W.meter) || (any(ws, W.meterObj) && (any(ws, W.counter) || ws.includes("free")))) out.add("meter");
  if (any(ws, W.credit) || (ws.includes("tokens") && any(ws, W.counter))) out.add("credit");
  if (any(ws, W.quota) || (any(ws, W.quotaObj) && any(ws, W.counter))) out.add("quota");
  if (any(ws, W.seat) || (any(ws, W.seatObj) && any(ws, W.counter))) out.add("seat");
  if (any(ws, W.role)) out.add("role");
  if (any(ws, W.trial)) out.add("trial");
  if (any(ws, W.expiry) && (ws.includes("subscription") || ws.includes("plan") || ws.includes("access") || ws.includes("trial"))) out.add("trial");
  if (any(ws, W.plan) || (ws[0] === "is" && ws.length === 2 && /^(pro|premium|paid|plus|subscriber|subscribed|member|vip|gold|business|enterprise)$/.test(ws[1]))) out.add("plan");
  if (any(ws, W.model)) out.add("model");
  if (any(ws, W.counter) && (out.has("meter") || out.has("credit") || out.has("quota") || out.has("seat") || ws.includes("remaining") || ws.includes("left"))) out.add("counter");
  if (any(ws, W.verdict) || (ws[0] === "can" && ws.length >= 2) || (ws[0] === "has" && ws.includes("access")) || (ws[0] === "is" && (ws.includes("locked") || ws.includes("allowed") || ws.includes("gated") || ws.includes("blocked") || ws.includes("available") || ws.includes("eligible")))) out.add("verdict");
  if (ws[0] === "can" && ws.length >= 2) out.add("role");
  if (!out.has("verdict") && !out.has("counter") && (out.has("plan") || out.has("role") || out.has("trial"))) out.add("attribute");
  return Array.from(out);
}

// Classes of a key path ("credits.remaining", "models[].locked"): the union
// of its segments' classes (the parent names the thing, the leaf the kind).
function pathClasses(path) {
  const segs = String(path || "").replace(/^\$\.?/, "").split(/\.|\[\]|\{\}/).filter(Boolean).slice(-3);
  const out = new Set();
  for (const s of segs) for (const c of fieldClasses(s)) out.add(c);
  // A plain leaf under a classed parent (credits.remaining) is a counter.
  if (segs.length >= 2 && (out.has("credit") || out.has("quota") || out.has("meter") || out.has("seat"))) {
    const leaf = words(segs[segs.length - 1]);
    if (any(leaf, W.counter)) out.add("counter");
  }
  if (out.has("counter") || out.has("verdict")) out.delete("attribute");
  return Array.from(out);
}

// Feature switches and experiments (GrowthBook, LaunchDarkly, Statsig,
// Optimizely, Unleash, plain "flags" maps) are product configuration, never
// an access decision: their key paths are excluded from decision fields.
const FLAG_SEG = /^(features|feature_?flags|featureflags|flags|flag_?values|experiments|experiment_?config|gates|feature_?gates|dynamic_?configs|layer_?configs|growthbook|gb|statsig|launchdarkly|ld|ld_?flags|optimizely|unleash|toggles|feature_?toggles|split_?io|treatments|variations|remote_?config)$/i;
const FLAG_LEAF = /^(default_?value|defaultvalue|rules|force|coverage|variations|hash_?attribute|value|on|off|enabled|rule_?id|experiment_?key|variation_?id|in_?experiment|tracking_?key|group_?name|secondary_?exposures|explicit_?parameters)$/i;
function isFlagPath(path) {
  const segs = String(path || "").replace(/^\$\.?/, "").split(/\.|\[\]|\{\}/).filter(Boolean);
  if (segs.some((s) => FLAG_SEG.test(s))) return true;
  // features.<name>.defaultValue / gates.<name>.value shapes under any parent.
  return segs.length >= 2 && FLAG_LEAF.test(segs[segs.length - 1]) && /^(feature|gate|flag|experiment|config)s?$/i.test(segs[segs.length - 3] || "");
}

// Interface text (localized copy, message catalogs) names plans and prices
// without deciding anything; it never counts as a decision field either.
const COPY_SEG = /^(served_?copy|copy|copies|strings|i18n|translations?|messages_?catalog|catalog|locales?|intl|l10n|texts|labels|wording|microcopy|content_?strings)$/i;
const isCopyPath = (path) => String(path || "").replace(/^\$\.?/, "").split(/\.|\[\]|\{\}/).filter(Boolean).some((x) => COPY_SEG.test(x));
// Not a decision field: a feature switch, an experiment or interface text.
const isNonDecisionPath = (path) => isFlagPath(path) || isCopyPath(path);
// "plan" only because of a weak word (feature, product, addon): not enough
// on its own to tie an endpoint to the paywall.
const STRONG_PLAN = S("plan", "plans", "tier", "tiers", "subscription", "subscriptions", "subscribed", "subscriber", "premium", "paid", "entitlement", "entitlements", "entitled", "membership", "billing", "billable", "pro", "sku");
function strongGatePath(path) {
  const cl = pathClasses(path);
  if (cl.some((c) => c !== "plan" && c !== "attribute" && c !== "role" && c !== "model" && c !== "verdict")) return true;
  if (!cl.includes("plan")) return false;
  const segs = String(path || "").replace(/^\$\.?/, "").split(/\.|\[\]|\{\}/).filter(Boolean).slice(-3);
  return segs.some((x) => any(words(x), STRONG_PLAN));
}

// Error codes and short error messages -> one class (or null). Applied to
// string values under error-like keys, in memory; only the class is kept.
const ERR_KEY = /^(error|errors|err|code|error_?code|errorcode|reason|type|kind|message|msg|detail|details|title|status|error_?type|error_?description|description)$/i;
const ERR_CLASSES = [
  ["credit", /credit|insufficient[ _-]?(funds|balance|tokens)|out[ _-]?of[ _-]?(tokens|coins)|balance/i],
  ["seat", /\bseats?\b|seat[ _-]|licen[cs]e|member[ _-]?limit|max[ _-]?(members|users)|no[ _-]?seats?/i],
  ["trial", /trial|subscription[ _-]?(expired|ended|lapsed|inactive)|(expired|lapsed|inactive)[ _-]?subscription|past[ _-]?due/i],
  ["model", /\bmodels?\b|model[ _-]/i],
  ["role", /\broles?\b|role[ _-]|permission|insufficient[ _-]?(scope|privilege)|admin[ _-]?(only|required)|owner[ _-]?only|not[ _-]?(an?[ _-]?)?(admin|owner|editor)|read[ _-]?only|forbidden/i],
  ["meter", /meter|article[ _-]?limit|free[ _-]?(articles?|stories|views)/i],
  ["quota", /quota|usage[ _-]?limit|limit[ _-]?(reached|exceeded|hit)|exceeded|daily[ _-]?limit|monthly[ _-]?limit|too[ _-]?many[ _-]?(messages|generations|images|prompts)/i],
  ["rate", /rate[ _-]?limit|throttl|slow[ _-]?down|too[ _-]?many[ _-]?requests/i],
  ["plan", /upgrade|\bplans?\b|plan[ _-]|feature|\btiers?\b|premium|subscri|paywall|entitle|not[ _-]?included|pro[ _-]?(only|required)|paid[ _-]?(only|required)/i],
  ["auth", /log[ _-]?in|sign[ _-]?in|unauthenticated|not[ _-]?logged|session[ _-]?expired|unauthori[sz]ed/i],
];
function errorClass(value) {
  if (typeof value !== "string") return null;
  const v = value.slice(0, 300);
  if (v.length < 3) return null;
  for (const [cls, re] of ERR_CLASSES) if (re.test(v)) return cls;
  return null;
}
const isErrorKey = (k) => ERR_KEY.test(String(k || ""));

// Gate types (the mission's nine) and the field / error classes that point at
// each. Order = specificity (used to break ties).
const GATE_TYPES = [
  { id: "ai-model", name: "AI model-access wall", plain: "some AI models are only for certain plans" },
  { id: "credit", name: "Credit wall", plain: "you need credits to continue" },
  { id: "seat", name: "Seat wall", plain: "the team has no free seat for you" },
  { id: "workspace-role", name: "Workspace-role wall", plain: "your role in the workspace does not allow this" },
  { id: "trial-expiry", name: "Trial-expiry wall", plain: "the free trial has ended" },
  { id: "api-quota", name: "API-quota wall", plain: "the plan's allowance for automated access is used up" },
  { id: "usage-quota", name: "Usage/quota wall", plain: "the plan's usage allowance is used up" },
  { id: "metered-article", name: "Metered article wall", plain: "articles are limited for visitors" },
  { id: "plan-feature", name: "Plan-feature wall", plain: "this feature needs a different plan" },
];
const CLASS_TO_TYPE = { model: "ai-model", credit: "credit", seat: "seat", role: "workspace-role", trial: "trial-expiry", quota: "usage-quota", meter: "metered-article", plan: "plan-feature" };

// Enforcement verdicts (the core answer: where enforcement lives).
const VERDICTS = {
  "ui-only": { name: "UI-only", plain: "Only the page design: the content reaches your browser and the page covers it." },
  "client-entitlement": { name: "Client-side entitlement", plain: "Your browser decides, from information it already holds (a plan flag or a counter)." },
  "server-decision": { name: "Server-issued decision", plain: "The site's server decides and sends its answer; the page then enforces it." },
  "server-denial": { name: "Server-side denial", plain: "The site's server withholds the content itself." },
  "variance": { name: "Variance, not a gate", plain: "Not a paywall: what you see changes with an experiment, region or cache." },
  "risk-control": { name: "Risk control", plain: "Bot protection or rate limiting, not the paywall." },
};

module.exports = { words, fieldClasses, pathClasses, isFlagPath, isCopyPath, isNonDecisionPath, strongGatePath, errorClass, isErrorKey, GATE_TYPES, CLASS_TO_TYPE, VERDICTS, ERR_CLASSES };
