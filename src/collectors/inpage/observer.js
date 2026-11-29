"use strict";

// Mutation timeline observer, injected into a persistent isolated world
// (OBSERVER_WORLD_ID) as soon as the main frame commits, and read back at the
// end of the pass. It records WHEN and HOW a paywall appears without touching
// the page's own JavaScript (the page cannot see or tamper with this world):
//   add      element inserted with paywall tokens, or a large fixed/sticky
//            high-z overlay
//   attr     class/id/style change that adds paywall tokens / overlay styling
//   lock     scroll lock: overflow:hidden on <html>/<body>
//   dialog   <dialog open> or [aria-modal=true] appears
//   remove   a removed subtree that held >= 200 characters of text
// Only counts, tags, matched tokens and timings are recorded - never text.

const { matchPaywallToken } = require("./paywall-tokens");

const OBSERVER_WORLD_ID = 1002;

const OBSERVER_SOURCE = `(() => {
  if (window.__rsObs) return 1;
  const matchPaywallToken = ${matchPaywallToken.toString()};
  const MAX = 500;
  const obs = window.__rsObs = { t0: Math.round(performance.now()), events: [], dropped: 0, locked: false };
  const now = () => Math.round(performance.now());
  const push = (e) => { if (obs.events.length < MAX) obs.events.push(e); else obs.dropped++; };
  const sig = (el) => { try { const c = el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className; return String(c || "") + " " + (el.id || "") + " " + (el.getAttribute && el.getAttribute("data-testid") || ""); } catch (e) { return ""; } };
  const overlayInfo = (el) => {
    try {
      const cs = getComputedStyle(el);
      if (cs.position !== "fixed" && cs.position !== "sticky") return null;
      const z = parseInt(cs.zIndex, 10) || 0;
      const r = el.getBoundingClientRect();
      const cover = Math.round(100 * Math.max(0, Math.min(r.width, innerWidth)) * Math.max(0, Math.min(r.height, innerHeight)) / Math.max(1, innerWidth * innerHeight));
      return cover >= 30 && z >= 100 ? { cover, z } : null;
    } catch (e) { return null; }
  };
  const inspect = (el, kind) => {
    if (!el || el.nodeType !== 1) return;
    const m = el.hasAttribute && el.hasAttribute("data-paywall") ? "data-paywall" : matchPaywallToken(sig(el));
    const ov = overlayInfo(el);
    const isDialog = el.tagName === "DIALOG" ? el.hasAttribute("open") : el.getAttribute && el.getAttribute("aria-modal") === "true";
    if (m || ov || isDialog) push({ t: now(), kind: isDialog && !m && !ov ? "dialog" : kind, tag: el.tagName.toLowerCase(), match: m || null, cover: ov ? ov.cover : null, z: ov ? ov.z : null });
  };
  const checkLock = () => {
    try {
      const h = getComputedStyle(document.documentElement).overflowY, b = document.body ? getComputedStyle(document.body).overflowY : "";
      const locked = h === "hidden" || b === "hidden";
      if (locked && !obs.locked) push({ t: now(), kind: "lock", tag: h === "hidden" ? "html" : "body" });
      if (!locked && obs.locked) push({ t: now(), kind: "unlock" });
      obs.locked = locked;
    } catch (e) {}
  };
  const mo = new MutationObserver((ms) => {
    for (const m of ms) {
      if (m.type === "childList") {
        for (const n of m.addedNodes) {
          if (n.nodeType !== 1) continue;
          inspect(n, "add");
          if (n.querySelectorAll) { let k = 0; for (const c of n.querySelectorAll("[class],[id],dialog,[aria-modal]")) { if (k++ > 50) break; inspect(c, "add"); } }
        }
        for (const n of m.removedNodes) {
          try { const len = (n.textContent || "").length; if (len >= 200) push({ t: now(), kind: "remove", tag: n.nodeType === 1 ? n.tagName.toLowerCase() : "#text", chars: len }); } catch (e) {}
        }
      } else if (m.type === "attributes") {
        if (m.target === document.documentElement || m.target === document.body) checkLock();
        inspect(m.target, "attr");
      }
    }
  });
  mo.observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "id", "style", "open", "aria-modal", "data-paywall"] });
  setInterval(checkLock, 500);
  return 1;
})()
//# sourceURL=__rs_scanner__/observer.js`;

const OBSERVER_READ_SOURCE = `(() => { const o = window.__rsObs; return o ? { t0: o.t0, events: o.events.slice(0, 500), dropped: o.dropped, locked: o.locked } : null; })()
//# sourceURL=__rs_scanner__/observer-read.js`;

module.exports = { OBSERVER_SOURCE, OBSERVER_READ_SOURCE, OBSERVER_WORLD_ID };
