"use strict";

// Next.js App Router request headers, reduced at ingest (v3 M4 C2).
//
//   reduceRouterStateTree(value)  the `next-router-state-tree` header is the
//     URL-encoded router state tree of the page that made the request. Only
//     its STRUCTURE is kept: the file-system route(s) with dynamic segments as
//     {param} ({param__all} catch-all, {param__opt} optional catch-all) and
//     parallel slots as slot_<name>. Dynamic values, search params, URLs and
//     refresh markers are dropped. Output: "rs-tree:/blog/{slug} | /settings".
//   actionId(value)               a `next-action` id is a 40-42 hex digest of a
//     server function (public in the client bundle); anything else is redacted.

const { treeRoutes } = require("./flight");
const { tplString } = require("./common");

function budget(n) { let left = n; return { take(k) { left -= k || 1; if (left < 0) throw new Error("budget"); } }; }

function reduceRouterStateTree(value) {
  const raw = String(value == null ? "" : value);
  let s = raw;
  try { s = decodeURIComponent(raw); } catch (e) {}
  let tree;
  try { tree = JSON.parse(s.slice(0, 64 * 1024)); } catch (e) { return "[REDACTED:len=" + raw.length + "]"; }
  let routes = [];
  try { routes = treeRoutes(tree, budget(50000)).map(tplString); } catch (e) { routes = []; }
  if (!routes.length) return "rs-tree:(no page segment)";
  return ("rs-tree:" + Array.from(new Set(routes)).slice(0, 8).join(" | ")).slice(0, 400);
}

function actionId(value) {
  const v = String(value == null ? "" : value).trim();
  return /^[0-9a-f]{40,42}$/i.test(v) ? v.toLowerCase() : null;
}

module.exports = { reduceRouterStateTree, actionId };
