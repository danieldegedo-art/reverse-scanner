"use strict";

// Entity naming helpers (v3 M6): singularization, PascalCase, field stems,
// envelope and alias vocabularies. Pure; identifiers only.

const IRREGULAR = { people: "person", children: "child", men: "man", women: "woman", mice: "mouse", geese: "goose", data: "datum", media: "medium", criteria: "criterion", indices: "index", analyses: "analysis", statuses: "status", addresses: "address", aliases: "alias", buses: "bus", viruses: "virus", campuses: "campus", bonuses: "bonus", censuses: "census", series: "series", news: "news", species: "species" };
const VES = { wolves: "f", leaves: "f", shelves: "f", halves: "f", thieves: "f", loaves: "f", calves: "f", scarves: "f", knives: "fe", lives: "fe", wives: "fe" };
function singular(word) {
  const w = String(word || "");
  const lw = w.toLowerCase();
  if (IRREGULAR[lw]) return IRREGULAR[lw];
  if (/ies$/.test(lw) && lw.length > 4) return w.slice(0, -3) + "y";
  // -ves -> -f / -fe for the common nouns; -oes and -ches loans; z after a
  // vowel ("sizes", "prizes") keeps its e.
  if (VES[lw]) return w.slice(0, -3) + VES[lw];
  if (/^(heroes|potatoes|tomatoes|echoes|vetoes|torpedoes|quizzes)$/.test(lw)) return w.slice(0, lw === "quizzes" ? -3 : -2);
  if (/(cach|nich|avalanch|headach|moustach|quich|cliche?|psych|microfich)es$/.test(lw)) return w.slice(0, -1);
  if (/[aeiou]zes$/.test(lw) && !/zzes$/.test(lw)) return w.slice(0, -1);
  if (/(ss|sh|ch|x|z)es$/.test(lw)) return w.slice(0, -2);
  if (/(ss|us|is)$/.test(lw)) return w;
  if (/s$/.test(lw) && lw.length > 3) return w.slice(0, -1);
  return w;
}
function words(s) {
  return String(s || "").replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").split(/[^A-Za-z0-9]+/).filter(Boolean);
}
// "line_items" -> "LineItem", "payment_intent" -> "PaymentIntent", "Users" -> "User"
function entityName(raw) {
  const ws = words(raw);
  if (!ws.length) return null;
  ws[ws.length - 1] = singular(ws[ws.length - 1]);
  return ws.map((w) => (/^[A-Z0-9]+$/.test(w) && w.length > 1 ? w[0] + w.slice(1).toLowerCase() : w[0].toUpperCase() + w.slice(1))).join("");
}
const canon = (name) => String(entityName(name) || "").toLowerCase();
// Snake-case table-style name: "LineItem" -> "line_item"
const snake = (name) => words(name).map((w) => w.toLowerCase()).join("_");

// Role stem of a reference field: user_id -> user, authorId -> author,
// tag_ids -> tag, org_uuid -> org; null when the name is not a reference name.
function fieldStem(name) {
  const s = String(name || "");
  let m = /^(.+?)_(?:id|ids|uuid|uuids|pk|id_str)$/i.exec(s);
  if (m) return m[1];
  m = /^(.+?)(?:Id|Ids|ID|IDs|Uuid|UUID)$/.exec(s);
  if (m && m[1]) return m[1];
  return null;
}

// Wrapper / paging envelope member names (never entity names).
const ENVELOPE = new Set(["data", "results", "result", "items", "item", "content", "records", "record", "rows", "entries", "list", "edges", "node", "nodes", "hydra:member", "payload", "response", "objects", "docs", "hits", "_embedded", "included", "value", "values", "collection", "page", "body"]);
// Endpoints that return the session user's own account ("/me").
const ALIAS = /^(me|self|viewer|user|account|profile|whoami|current_?user|currentuser|current|session|my|myself)$/i;
// Path segments that are never resource names.
const NON_RESOURCE = /^(api|rest|v\d+(\.\d+)?|graphql|gql|rpc|public|internal|admin|json|data|_next|wp-json|index|list|search|query)$/i;

const GENERIC_RECORDS = /^(records|rows|items|entries|documents|docs|objects)$/i;
const RECORD_CONTAINERS = /^(collections|tables|models|types|resources|schemas|entities)$/i;
// Resource name from an endpoint template: "/api/v1/users/{int}" -> "users".
function resourceOf(template) {
  const segs = String(template || "").split("?")[0].split("/").filter(Boolean);
  for (let i = segs.length - 1; i >= 0; i--) {
    const s = segs[i].replace(/\.json$/, "");
    if (/^\{.*\}$/.test(s) || NON_RESOURCE.test(s)) continue;
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,40}$/.test(s)) return null;
    const param = i < segs.length - 1; // "/users/{id}": one record of users
    // BaaS shapes: the generic word is not the resource, the name before it
    // is - /api/collections/posts/records (PocketBase), /tables/orders/rows.
    if (GENERIC_RECORDS.test(s) && i >= 2 && RECORD_CONTAINERS.test(segs[i - 2]) && /^[A-Za-z][A-Za-z0-9_-]{0,40}$/.test(segs[i - 1])) return { name: segs[i - 1], param, alias: false };
    return { name: s, param, alias: ALIAS.test(s) && !param };
  }
  return null;
}

function namingConvention(keys) {
  let snake = 0, camel = 0, pascal = 0;
  for (const k of keys) {
    if (/^[a-z][a-z0-9]*(_[a-z0-9]+)+$/.test(k)) snake++;
    else if (/^[a-z][a-z0-9]*([A-Z][a-z0-9]*)+$/.test(k)) camel++;
    else if (/^[A-Z][a-z0-9]+([A-Z][a-z0-9]*)+$/.test(k)) pascal++;
  }
  const total = snake + camel + pascal;
  if (total < 6) return null;
  const best = [["snake_case", snake], ["camelCase", camel], ["PascalCase", pascal]].sort((a, b) => b[1] - a[1])[0];
  return best[1] / total >= 0.8 ? { style: best[0], share: Math.round((best[1] / total) * 100) / 100, keys: total } : { style: "mixed", keys: total };
}

module.exports = { singular, entityName, canon, snake, fieldStem, words, resourceOf, namingConvention, ENVELOPE, ALIAS };
