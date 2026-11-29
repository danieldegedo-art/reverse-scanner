"use strict";

// Source-map inventory: what a map's `sources` (and `sourcesContent`) reveal.
//  - first-party tree: top-level directories, file count, extensions
//  - monorepo package names (@corp/...), frameworks
//  - developer home paths (username masked)
//  - third-party package inventory: exact versions from pnpm / yarn paths,
//    otherwise from @license banners in sourcesContent; known-vulnerable
//    versions via the pinned retire.js database
// Paths only; no source text is returned.

const retire = require("./retire");

function normalize(p) {
  return String(p || "").replace(/^(webpack|turbopack|rollup|vite):\/\/[^/]*\//, "").replace(/^\/@fs\//, "/").replace(/^(\.\.?\/)+/, "").replace(/\?[^/]*$/, "");
}
function pkgOf(p) {
  const pn = /node_modules\/\.pnpm\/((?:@[^/+]+\+)?[^/@]+)@([0-9][^/_]*)/.exec(p);
  if (pn) return { name: pn[1].replace("+", "/"), version: pn[2], via: "pnpm path" };
  const yc = /\.yarn\/cache\/((?:@[^/-]+-)?[^/]+?)-npm-([0-9][^-/]*)-/.exec(p);
  if (yc) return { name: yc[1].replace(/^(@[^-]+)-/, "$1/"), version: yc[2], via: "yarn cache path" };
  const i = p.lastIndexOf("node_modules/");
  if (i === -1) return null;
  const rest = p.slice(i + 13).split("/");
  const name = rest[0].startsWith("@") ? rest[0] + "/" + (rest[1] || "") : rest[0];
  return name ? { name, version: null, via: "node_modules path" } : null;
}
const maskUser = (u) => (u.length <= 2 ? "**" : u[0] + "***" + u[u.length - 1]);

function inventory(sources, contents) {
  const out = { files: 0, firstPartyFiles: 0, topDirs: {}, exts: {}, packages: [], monorepo: [], devPaths: [], frameworks: [], vulnerable: [] };
  const pk = new Map();
  (sources || []).slice(0, 20000).forEach((raw, i) => {
    out.files++;
    const rs = String(raw || "");
    const home = /(?:^|[\/(])(Users|home)\/([^/]{1,40})\//.exec(rs) || /([A-Za-z]:\\Users\\)([^\\]{1,40})\\/.exec(rs);
    if (home) { const m = (home[1].includes("Users\\") ? home[1] : "/" + home[1] + "/") + maskUser(home[2]) + "/"; if (!out.devPaths.includes(m) && out.devPaths.length < 10) out.devPaths.push(m); }
    const p = normalize(rs);
    const pkg = pkgOf(p);
    if (pkg) {
      const prev = pk.get(pkg.name);
      if (!prev || (!prev.version && pkg.version)) pk.set(pkg.name, pkg);
      const c = contents && contents[i];
      if (c && !pk.get(pkg.name).version) {
        const b = /@license\s+[\w.@/-]{1,60}\s+v?(\d{1,3}\.\d{1,3}\.\d{1,4})|\/\*!?\s*[\w.@/ -]{1,60}?\s+v(\d{1,3}\.\d{1,3}\.\d{1,4})/.exec(String(c).slice(0, 2000));
        if (b) pk.set(pkg.name, { name: pkg.name, version: b[1] || b[2], via: "license banner" });
      }
      return;
    }
    out.firstPartyFiles++;
    const seg = p.split("/").filter(Boolean);
    const top = seg.length > 1 ? seg[0] : "(root)";
    out.topDirs[top] = (out.topDirs[top] || 0) + 1;
    const ext = (/\.([a-z0-9]{1,6})$/i.exec(p) || [])[1];
    if (ext) out.exts[ext.toLowerCase()] = (out.exts[ext.toLowerCase()] || 0) + 1;
    const scoped = /(?:^|\/)(@[a-z0-9-]{2,40}\/[a-z0-9._-]{2,60})(?:\/|$)/i.exec(p);
    if (scoped && !out.monorepo.includes(scoped[1]) && out.monorepo.length < 40) out.monorepo.push(scoped[1]);
    const mono = /(?:^|\/)(packages|apps|libs)\/([a-z0-9._-]{2,60})\//i.exec(p);
    if (mono) { const n = mono[1] + "/" + mono[2]; if (!out.monorepo.includes(n) && out.monorepo.length < 40) out.monorepo.push(n); }
  });
  out.packages = Array.from(pk.values()).sort((a, b) => a.name.localeCompare(b.name)).slice(0, 400);
  const fw = { react: "React", "react-dom": "React", next: "Next.js", vue: "Vue", nuxt: "Nuxt", svelte: "Svelte", "@angular/core": "Angular", "@remix-run/react": "Remix", preact: "Preact", "solid-js": "Solid" };
  for (const p of out.packages) if (fw[p.name] && !out.frameworks.includes(fw[p.name])) out.frameworks.push(fw[p.name]);
  if ((out.exts.ts || 0) + (out.exts.tsx || 0) > 0 && !out.frameworks.includes("TypeScript")) out.frameworks.push("TypeScript");
  for (const p of out.packages) if (p.version) for (const v of retire.vulnsFor(p.name, p.version)) out.vulnerable.push(Object.assign({ name: p.name, version: p.version, via: p.via }, v));
  out.vulnerable = out.vulnerable.slice(0, 60);
  out.topDirs = Object.fromEntries(Object.entries(out.topDirs).sort((a, b) => b[1] - a[1]).slice(0, 25));
  return out;
}

module.exports = { inventory, normalize, pkgOf };
