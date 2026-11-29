"use strict";

// Article text blocks with per-block visibility (isolated world).
//
// Picks the article container (JSON-LD hasPart cssSelector -> [itemprop=
// articleBody] -> <article> -> densest text block), splits it into blocks
// (p, li, h2-h6, blockquote, pre) and classifies each block:
//   VISIBLE | HIDDEN_CSS(reason) | CLIPPED | OBSCURED | OFFSCREEN
// The block TEXT is returned to the main process only to be reduced at once
// (word counts and keyed shingle hashes in memory); it is never journaled,
// stored or reported.

const TEXTBLOCKS_SOURCE = `(() => {
  const out = { ok: false, container: null, blocks: [], wordsAll: 0, cssSelectorMatches: [], errors: [] };
  try {
    const norm = (s) => String(s || "").replace(/\\s+/g, " ").trim();
    const words = (s) => (norm(s).match(/[\\p{L}\\p{N}][\\p{L}\\p{N}'-]*/gu) || []).length;
    const pathOf = (el) => { const p = []; let e = el; for (let i = 0; e && e.nodeType === 1 && i < 6; i++, e = e.parentElement) p.unshift(e.tagName.toLowerCase() + (e.id ? "#" + e.id : "") + (e.classList && e.classList.length ? "." + Array.from(e.classList).slice(0, 2).join(".") : "")); return p.join(">"); };
    let container = null, via = null;
    try {
      for (const s of document.querySelectorAll('script[type="application/ld+json"]')) {
        let d; try { d = JSON.parse(s.textContent); } catch (e) { continue; }
        const nodes = [].concat(d && d["@graph"] ? d["@graph"] : d);
        for (const n of nodes) {
          const parts = n && n.hasPart ? [].concat(n.hasPart) : [];
          for (const p of parts) if (p && p.cssSelector) {
            let els = []; try { els = Array.from(document.querySelectorAll(p.cssSelector)); } catch (e) { out.cssSelectorMatches.push({ selector: String(p.cssSelector).slice(0, 200), matches: 0, invalid: true }); continue; }
            out.cssSelectorMatches.push({ selector: String(p.cssSelector).slice(0, 200), matches: els.length, words: els.reduce((a, el) => a + words(el.textContent), 0) });
            if (els[0] && !container) { container = els[0].parentElement && els[0].closest("article") ? els[0].closest("article") : els[0]; via = "jsonld hasPart.cssSelector"; }
          }
        }
      }
    } catch (e) {}
    if (!container) { container = document.querySelector('[itemprop="articleBody"]'); if (container) via = "itemprop=articleBody"; }
    if (!container) { container = document.querySelector("article"); if (container) via = "<article>"; }
    if (!container) {
      let best = null, bestN = 0;
      for (const el of document.querySelectorAll("main, section, div")) { const n = el.querySelectorAll(":scope > p").length; if (n > bestN) { best = el; bestN = n; } }
      if (best && bestN >= 2) { container = best; via = "densest block"; }
    }
    if (!container) { container = document.body; via = "<body>"; }
    out.container = { via, path: pathOf(container) };
    const vw = innerWidth, vh = Math.max(innerHeight, 1);
    const hiddenBy = (el) => {
      if (el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
        for (let e = el; e && e !== document.documentElement; e = e.parentElement) {
          const cs = getComputedStyle(e);
          if (cs.display === "none") return "display:none";
          if (cs.visibility === "hidden" || cs.visibility === "collapse") return "visibility:hidden";
          if (parseFloat(cs.opacity) === 0) return "opacity:0";
          if (cs.contentVisibility === "hidden") return "content-visibility:hidden";
        }
        return "not rendered";
      }
      for (let e = el; e && e !== document.body; e = e.parentElement) {
        if (e.hidden || e.getAttribute("aria-hidden") === "true" || e.inert) return e.hidden ? "[hidden]" : e.inert ? "inert" : "aria-hidden";
        const cs = getComputedStyle(e);
        if (parseFloat(cs.fontSize) === 0) return "font-size:0";
        if (/rgba\\(.*,\\s*0\\)$/.test(cs.color) || cs.color === "transparent") return "transparent text";
        if (cs.filter && cs.filter.indexOf("blur(") !== -1) return "filter:blur";
        if (cs.clipPath && cs.clipPath !== "none") return "clip-path";
        if (cs.webkitLineClamp && cs.webkitLineClamp !== "none") return "line-clamp";
      }
      return null;
    };
    const clippedBy = (el, r) => {
      for (let e = el.parentElement; e && e !== document.body; e = e.parentElement) {
        const cs = getComputedStyle(e);
        if (/(hidden|clip)/.test(cs.overflow + cs.overflowY)) { const pr = e.getBoundingClientRect(); if (r.top >= pr.bottom - 1 || r.bottom <= pr.top + 1) return cs.maxHeight !== "none" ? "max-height+overflow" : "overflow:hidden"; }
      }
      return null;
    };
    const sel = "p, li, h2, h3, h4, h5, h6, blockquote, pre";
    const list = Array.from(container.querySelectorAll(sel)).filter((b) => !b.parentElement.closest(sel)).slice(0, 600);
    for (const b of list) {
      const text = norm(b.textContent);
      const w = words(text);
      if (!w) continue;
      let cls = "VISIBLE", reason = null;
      const hb = hiddenBy(b);
      if (hb) { cls = "HIDDEN_CSS"; reason = hb; }
      else {
        const r = b.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) { cls = "HIDDEN_CSS"; reason = "zero size"; }
        else {
          const cb = clippedBy(b, r);
          if (cb) { cls = "CLIPPED"; reason = cb; }
          else if (r.right < 0 || r.left > vw || r.bottom < -20000) { cls = "OFFSCREEN"; reason = "positioned offscreen"; }
          else {
            // Covered by a fixed/sticky high-z overlay at the block's position?
            const x = Math.min(Math.max(r.left + r.width / 2, 1), vw - 1);
            const y = r.top + Math.min(r.height / 2, 20);
            if (y >= 0 && y <= vh) {
              let top = document.elementFromPoint(x, y);
              // Drill into open shadow roots (modals rendered in web components).
              for (let k = 0; top && top.shadowRoot && k < 5; k++) { const inner = top.shadowRoot.elementFromPoint(x, y); if (!inner || inner === top) break; top = inner; }
              const up = (e) => e.parentElement || (e.getRootNode && e.getRootNode().host) || null;
              if (top && top !== b && !b.contains(top)) {
                for (let e = top; e && e !== document.body; e = up(e)) {
                  const cs = getComputedStyle(e);
                  if ((cs.position === "fixed" || cs.position === "sticky") && (parseInt(cs.zIndex, 10) || 0) >= 1) { cls = "OBSCURED"; reason = "covered by overlay"; break; }
                }
              }
            }
          }
        }
      }
      out.blocks.push({ text, words: w, cls, reason, tag: b.tagName.toLowerCase() });
      out.wordsAll += w;
    }
    out.ok = true;
  } catch (e) { out.errors.push(String(e && e.message || e)); }
  return out;
})()
//# sourceURL=__rs_scanner__/textblocks.js`;

module.exports = { TEXTBLOCKS_SOURCE };
