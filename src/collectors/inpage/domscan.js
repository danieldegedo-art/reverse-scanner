"use strict";

// In-page analysis script.
//
// `DOMSCAN_SOURCE` is a self-contained expression evaluated inside the target
// page via webContents.executeJavaScript(). It must use only browser APIs and
// must return a JSON-serializable object. Everything is wrapped in try/catch so
// a hostile or broken page yields partial (never fabricated) evidence.
//
// It observes; it never submits forms, clicks, or automates authentication.

const { matchPaywallToken } = require("./paywall-tokens");

const DOMSCAN_SOURCE = `(() => {
  const out = { ok: false, errors: [], caps: {} };
  const matchPaywallToken = ${matchPaywallToken.toString()};
  const cap = (arr, n) => arr.slice(0, n);
  const txt = (s) => (s == null ? null : String(s).replace(/\\s+/g, " ").trim().slice(0, 300));
  const safe = (fn, fallback) => { try { return fn(); } catch (e) { out.errors.push(String(e && e.message || e)); return fallback; } };

  out.location = safe(() => ({
    href: location.href, origin: location.origin, host: location.host,
    pathname: location.pathname, protocol: location.protocol
  }), {});
  out.title = safe(() => document.title, null);
  out.referrer = safe(() => document.referrer || null, null);
  out.charset = safe(() => document.characterSet, null);
  out.lastModified = safe(() => document.lastModified, null);
  out.readyState = safe(() => document.readyState, null);

  // --- Meta ---
  out.meta = safe(() => {
    const m = {};
    document.querySelectorAll("meta[name], meta[property]").forEach((el) => {
      const k = el.getAttribute("name") || el.getAttribute("property");
      const v = el.getAttribute("content");
      if (k && v && m[k] === undefined) m[k] = txt(v);
    });
    return m;
  }, {});

  // --- Heading hierarchy ---
  out.headings = safe(() => {
    const counts = {};
    const samples = {};
    for (let i = 1; i <= 6; i++) {
      const tag = "h" + i;
      const els = document.getElementsByTagName(tag);
      counts[tag] = els.length;
      samples[tag] = cap(Array.from(els).map((e) => txt(e.textContent)).filter(Boolean), 5);
    }
    return { counts, samples };
  }, {});

  // --- Links ---
  out.links = safe(() => {
    const host = location.host;
    const anchors = Array.from(document.querySelectorAll("a[href]"));
    let internal = 0, external = 0;
    const externalHosts = {};
    const sample = [];
    anchors.forEach((a) => {
      let u; try { u = new URL(a.href, location.href); } catch (e) { return; }
      if (u.host === host) internal++; else { external++; externalHosts[u.host] = (externalHosts[u.host] || 0) + 1; }
      if (sample.length < 40) sample.push({ href: u.href.slice(0, 200), text: txt(a.textContent), rel: a.getAttribute("rel") || null });
    });
    return { total: anchors.length, internal, external,
      externalHosts: Object.entries(externalHosts).sort((a,b)=>b[1]-a[1]).slice(0,25).map(([h,c])=>({host:h,count:c})),
      sample };
  }, {});

  // --- Scripts ---
  out.scripts = safe(() => {
    const all = Array.from(document.getElementsByTagName("script"));
    const external = [], inline = [];
    all.forEach((s, i) => {
      if (s.src) {
        external.push({ src: s.src.slice(0, 300), type: s.type || "text/javascript",
          module: s.type === "module", async: s.async, defer: s.defer,
          crossorigin: s.getAttribute("crossorigin") || null, integrity: !!s.integrity, nonce: !!s.nonce });
      } else if ((s.textContent || "").trim()) {
        inline.push({ index: i, length: (s.textContent || "").length, type: s.type || "text/javascript" });
      }
    });
    return { total: all.length, externalCount: external.length, inlineCount: inline.length,
      external: cap(external, 80), inline: cap(inline, 60) };
  }, {});

  // --- Stylesheets, images, iframes, forms ---
  out.stylesheets = safe(() => cap(Array.from(document.querySelectorAll('link[rel~="stylesheet"]')).map((l) => (l.href || "").slice(0, 300)), 40), []);
  out.imagesCount = safe(() => document.images.length, 0);
  out.iframes = safe(() => cap(Array.from(document.getElementsByTagName("iframe")).map((f) => ({ src: (f.src || "").slice(0, 300), title: f.getAttribute("title") || null })), 25), []);
  out.forms = safe(() => cap(Array.from(document.forms).map((f) => ({
    action: (f.action || "").slice(0, 300), method: (f.method || "get").toUpperCase(),
    inputs: cap(Array.from(f.elements).map((e) => ({ name: e.name || null, type: (e.type || e.tagName || "").toLowerCase(), autocomplete: (e.getAttribute && e.getAttribute("autocomplete")) || null,
      // Validation constraints from the markup (v3 validation mirror): rule kinds and bounds, never values.
      required: !!e.required, minLength: e.minLength > 0 ? e.minLength : null, maxLength: e.maxLength > 0 && e.maxLength < 524288 ? e.maxLength : null,
      min: e.min && String(e.min).length <= 20 ? String(e.min) : null, max: e.max && String(e.max).length <= 20 ? String(e.max) : null, pattern: !!e.pattern })).filter((e) => e.name), 30)
  })), 20), []);

  // --- Sensitive inputs anywhere in the document (not only inside forms):
  //     card / cvc / expiry / password / e-mail, with their form's action
  //     (security posture + payment integration). Names only, never values.
  out.sensitiveInputs = safe(() => {
    const kindOf = (e) => {
      const ac = String(e.getAttribute("autocomplete") || "").toLowerCase();
      const nm = String((e.name || "") + " " + (e.id || "") + " " + (e.getAttribute("data-stripe") || "") + " " + (e.getAttribute("data-encrypted-name") || "")).toLowerCase();
      if (/^cc-(number|csc|exp)/.test(ac)) return ac === "cc-number" ? "card" : ac === "cc-csc" ? "cvc" : "expiry";
      if (/\\b(cvc|cvv|csc|cvn|security.?code)\\b/.test(nm)) return "cvc";
      if (/(card.?num|cardnumber|\\bcc.?(num|number)\\b|\\bpan\\b|card\\[number\\]|encrypted.?card)/.test(nm)) return "card";
      if (/(exp.?(month|year|date)|expiry|expiration)/.test(nm) && /card|cc|exp/.test(nm)) return "expiry";
      if (e.type === "password") return "password";
      if (e.type === "email" || /^(email|username)$/.test(ac)) return "email";
      return null;
    };
    const out2 = [];
    for (const e of document.querySelectorAll("input, select")) {
      const k = kindOf(e); if (!k) continue;
      const f = e.form;
      out2.push({ kind: k, type: (e.type || "").toLowerCase(), autocomplete: e.getAttribute("autocomplete") || null, name: (e.name || "").slice(0, 60) || null, inForm: !!f, formAction: f ? (f.action || "").slice(0, 300) : null, formMethod: f ? (f.method || "get").toUpperCase() : null });
      if (out2.length >= 40) break;
    }
    return out2;
  }, []);
  out.metaSecurity = safe(() => {
    const csp = document.querySelector('meta[http-equiv="Content-Security-Policy" i]');
    const ref = document.querySelector('meta[name="referrer" i]');
    return { csp: csp ? String(csp.getAttribute("content") || "").slice(0, 4000) : null, referrer: ref ? String(ref.getAttribute("content") || "").slice(0, 60) : null };
  }, {});

  // --- Framework fingerprints visible in the DOM. (Page JS globals are not
  //     visible from this isolated world; see globals-probe.js.)
  out.frameworks = safe(() => {
    const d = [];
    const has = (name, cond) => { try { if (cond) d.push(name); } catch (e) {} };
    has("React", document.querySelector("[data-reactroot],#__next,[data-reactid]"));
    has("Next.js", document.getElementById("__NEXT_DATA__") || document.querySelector('script[src*="/_next/"]'));
    has("Vue", document.querySelector("[data-v-app],#app[data-v-app],[data-server-rendered]"));
    has("Nuxt", document.getElementById("__NUXT_DATA__") || document.querySelector('script[src*="/_nuxt/"]'));
    has("Angular", document.querySelector("[ng-version]"));
    has("Svelte", document.querySelector("[class*='svelte-']"));
    has("WordPress", document.querySelector('meta[name="generator"][content*="WordPress"]') || document.querySelector('link[href*="/wp-content/"],script[src*="/wp-content/"]'));
    // cdnjs.cloudflare.com is a public CDN anyone can use: not a sign the site runs on Cloudflare.
    has("Cloudflare", Array.from(document.querySelectorAll('script[src*="cloudflare"],script[src*="cdn-cgi"]')).some((sc) => { try { const u = new URL(sc.src, location.href); return u.pathname.indexOf("/cdn-cgi/") >= 0 || u.hostname === "cloudflareinsights.com" || u.hostname.slice(-23) === ".cloudflareinsights.com"; } catch (e) { return false; } }));
    return d;
  }, []);

  // --- Authentication UI controls (for the logged-in verdict) ---
  out.authUi = safe(() => {
    const RX = {
      logout: /\\b(log ?out|sign ?out|abmelden|ausloggen|se d[ée]connecter|cerrar sesi[oó]n|uitloggen|esci)\\b/i,
      login: /\\b(log ?in|sign ?in|anmelden|einloggen|se connecter|iniciar sesi[oó]n|inloggen|accedi)\\b/i,
      account: /\\b(my account|account|profile|mein konto|mon compte|mi cuenta|settings)\\b/i,
      subscribe: /\\b(subscribe|abonnieren|s'abonner|suscr[ií]bete|suscribirse|abbonati)\\b/i,
    };
    const HREF = { logout: /log_?out|sign_?out|logoff/i, login: /log_?in|sign_?in/i, account: /account|profile|my-?account/i, subscribe: /subscribe|pricing|plans/i };
    const counts = { logout: 0, login: 0, account: 0, subscribe: 0 }, samples = { logout: [], login: [], account: [], subscribe: [] };
    const els = document.querySelectorAll('a,button,[role="button"],input[type="submit"],input[type="button"]');
    let n = 0;
    for (const el of els) {
      if (n++ > 3000) break;
      const t = txt(el.innerText || el.value || el.getAttribute("aria-label") || "") || "";
      if (t.length > 40) continue;
      const href = el.getAttribute("href") || "";
      for (const k of Object.keys(RX)) {
        if (RX[k].test(t) || (href && HREF[k].test(href))) { counts[k]++; if (samples[k].length < 3) samples[k].push(t.slice(0, 40)); }
      }
    }
    return { counts, samples };
  }, { counts: {}, samples: {} });

  // --- Upgrade path and locked controls (gate mapping). Classes of the
  // calls to action the page offers (subscribe, upgrade, trial, credits,
  // seats, access requests, sales, pricing, register) and the same-site
  // path TEMPLATES they lead to; locked / disabled controls. Counts and
  // templates only: no text, no query, nothing is clicked.
  out.gateUi = safe(() => {
    const CTA = [
      ["credits", /\\b(buy|get|add|top ?up|refill|purchase)\\b[^.]{0,20}\\bcredits?\\b|\\bcredit (pack|bundle)s?\\b/i],
      ["seats", /\\b(add|buy|purchase|request)\\b[^.]{0,12}\\bseats?\\b|\\bmore seats\\b|\\binvite (more )?(members|teammates)\\b/i],
      ["access", /\\brequest (edit |admin )?access\\b|\\bask (an |your )?(admin|owner)\\b|\\bcontact (your )?(workspace |team )?(admin|owner)\\b/i],
      ["trial", /\\b(free trial|start (a |your )?(free )?trial|try (it )?(for )?free|extend (your )?trial)\\b/i],
      ["upgrade", /\\b(upgrade|go pro|get pro|get premium|get plus|unlock|switch plans?|change plans?|renew)\\b/i],
      ["subscribe", /\\b(subscribe|subscription|become a (member|subscriber)|join now|abonnieren|s'abonner|suscr[ií]bete)\\b/i],
      ["sales", /\\b(contact sales|talk to sales|book a demo|get a quote)\\b/i],
      ["pricing", /\\b(pricing|see plans|compare plans|view plans|plans)\\b/i],
      ["register", /\\b(register|sign up|create (an |a free )?account|join for free)\\b/i],
    ];
    const HREF = [["credits", /credits?|top-?up/i], ["seats", /seats?|licen[cs]es?/i], ["trial", /trial/i], ["upgrade", /upgrade|unlock/i], ["subscribe", /subscri|join|membership/i], ["sales", /contact-sales|sales|demo/i], ["pricing", /pricing|plans/i], ["checkout", /checkout|billing|payment|purchase/i], ["register", /register|sign-?up/i]];
    const tmpl = (p) => String(p || "/").split("/").map((seg) => (/^\\d+$/.test(seg) ? "{int}" : /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(seg) ? "{uuid}" : /^[A-Za-z0-9_-]{20,}$/.test(seg) ? "{id}" : seg.length > 40 ? "{seg}" : seg)).join("/").slice(0, 120);
    const counts = {}, links = [];
    const els = document.querySelectorAll('a,button,[role="button"],input[type="submit"],input[type="button"]');
    let n = 0;
    for (const el of els) {
      if (n++ > 3000) break;
      const t = txt(el.innerText || el.value || el.getAttribute("aria-label") || "") || "";
      const href = el.getAttribute && el.getAttribute("href") || "";
      let cls = null;
      if (t.length <= 60) for (const [c, re] of CTA) if (re.test(t)) { cls = c; break; }
      let u = null;
      if (href) { try { u = new URL(href, location.href); } catch (e) { u = null; } }
      const sameSite = u && /^https?:$/.test(u.protocol) && u.hostname.split(".").slice(-2).join(".") === location.hostname.split(".").slice(-2).join(".");
      if (!cls && sameSite) for (const [c, re] of HREF) if (re.test(u.pathname)) { cls = c; break; }
      if (!cls) continue;
      counts[cls] = (counts[cls] || 0) + 1;
      if (sameSite && links.length < 12 && !links.some((l) => l.cls === cls && l.path === tmpl(u.pathname))) links.push({ cls, path: tmpl(u.pathname), host: u.hostname === location.hostname ? null : u.hostname });
    }
    const locked = { disabled: 0, lockMarked: 0, ariaDisabled: 0 };
    const LOCK = /\\b(lock|locked|premium|pro-only|upgrade|paywall|gated|disabled-plan|requires-plan)\\b/i;
    let m = 0;
    for (const el of document.querySelectorAll("button,option,input,select,[role=option],[role=menuitem],[aria-disabled=true],[data-locked],[data-plan],[data-tier]")) {
      if (m++ > 4000) break;
      if (el.disabled) locked.disabled++;
      if (el.getAttribute("aria-disabled") === "true") locked.ariaDisabled++;
      const c = (typeof el.className === "string" ? el.className : "") + " " + (el.getAttribute("data-locked") != null ? "locked" : "") + " " + (el.getAttribute("data-plan") || "") + " " + (el.getAttribute("data-tier") || "");
      if (LOCK.test(c)) locked.lockMarked++;
    }
    return { counts, links, locked };
  }, { counts: {}, links: [], locked: {} });

  // --- JSON-LD (schema.org) -- strong paywall signal via isAccessibleForFree ---
  out.jsonld = safe(() => {
    const blocks = [];
    document.querySelectorAll('script[type="application/ld+json"]').forEach((s) => {
      try {
        const data = JSON.parse(s.textContent);
        const nodes = Array.isArray(data) ? data : [data];
        nodes.forEach((n) => {
          if (!n || typeof n !== "object") return;
          const entry = { type: n["@type"] || null };
          if ("isAccessibleForFree" in n) entry.isAccessibleForFree = n.isAccessibleForFree;
          if (n.hasPart) {
            const parts = Array.isArray(n.hasPart) ? n.hasPart : [n.hasPart];
            entry.hasPart = parts.map((p) => ({ type: p["@type"] || null,
              isAccessibleForFree: p.isAccessibleForFree, cssSelector: p.cssSelector || null })).slice(0, 10);
          }
          if ("isAccessibleForFree" in entry || entry.hasPart) blocks.push(entry);
        });
      } catch (e) {}
    });
    return blocks;
  }, []);

  // --- Prices (v3 M8 price catalog): schema.org offers and visible price
  // cards. Amounts, ISO currency codes and billing intervals only - prices
  // are public catalogue data; no names or other text are taken.
  out.prices = safe(() => {
    const SYM = { "$": "USD", "\\u20ac": "EUR", "\\u00a3": "GBP", "\\u00a5": "JPY", "\\u20b9": "INR", "\\u20a9": "KRW", "R$": "BRL", "C$": "CAD", "A$": "AUD", "CHF": "CHF" };
    const IV = (t) => { t = String(t || "").toLowerCase(); return /\\b(mo|month|monthly|mes|monat|mois)\\b/.test(t) ? "month" : /\\b(yr|year|yearly|annual|annually|jahr|an)\\b/.test(t) ? "year" : /\\b(wk|week|weekly)\\b/.test(t) ? "week" : /\\b(day|daily)\\b/.test(t) ? "day" : null; };
    const num = (x) => { const v = parseFloat(String(x).replace(/[^0-9.,]/g, "").replace(/,(\\d{2})$/, ".$1").replace(/,/g, "")); return Number.isFinite(v) ? v : null; };
    const offers = [];
    const visit = (n, depth) => {
      if (!n || typeof n !== "object" || depth > 6 || offers.length >= 30) return;
      if (Array.isArray(n)) { n.forEach((x) => visit(x, depth + 1)); return; }
      const t = [].concat(n["@type"] || []).join(",");
      if (/Offer/.test(t) && (n.price != null || n.lowPrice != null) && /^[A-Z]{3}$/.test(String(n.priceCurrency || ""))) {
        const ps = n.priceSpecification || {};
        offers.push({ amount: num(n.price != null ? n.price : n.lowPrice), currency: n.priceCurrency, interval: IV(ps.billingDuration || ps.unitCode || ps.referenceQuantity && ps.referenceQuantity.unitCode || n.eligibleDuration && n.eligibleDuration.unitCode), aggregate: /AggregateOffer/.test(t) });
      }
      for (const k of ["offers", "@graph", "itemListElement", "item", "mainEntity", "hasPart"]) if (n[k]) visit(n[k], depth + 1);
    };
    document.querySelectorAll('script[type="application/ld+json"]').forEach((s) => { try { visit(JSON.parse(s.textContent), 0); } catch (e) {} });
    // Visible price cards: "$9.99 / month", "EUR 12 per year".
    const cards = [];
    const re = /(R\\$|C\\$|A\\$|CHF|USD|EUR|GBP|[$\\u20ac\\u00a3\\u00a5\\u20b9\\u20a9])\\s?(\\d{1,5}(?:[.,]\\d{2})?)\\s*(?:\\/|per|a|\\u00e0|pro)?\\s*(mo|month|monthly|yr|year|yearly|annual|wk|week|day)?\\b/gi;
    const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
    let node, seen = 0;
    while ((node = walker.nextNode()) && seen++ < 20000 && cards.length < 30) {
      const text = node.nodeValue; if (!text || text.length > 400 || !/\\d/.test(text)) continue;
      const el = node.parentElement; if (!el || /^(SCRIPT|STYLE|NOSCRIPT)$/.test(el.tagName)) continue;
      re.lastIndex = 0; let m;
      while ((m = re.exec(text)) && cards.length < 30) {
        const cur = SYM[m[1]] || (/^[A-Z]{3}$/.test(m[1].toUpperCase()) ? m[1].toUpperCase() : null);
        const near = m[3] || (el.parentElement ? (el.parentElement.textContent || "").slice(0, 200) : "");
        if (cur) cards.push({ amount: num(m[2]), currency: cur, interval: IV(near) });
      }
    }
    return { offers, cards };
  }, { offers: [], cards: [] });

  // --- Paywall indicators (heuristic DOM scan, whole-token matching) ---
  out.paywall = safe(() => {
    const NODE_CAP = 6000;
    const hits = {};
    const samples = [];
    const nodes = document.querySelectorAll("*[class],*[id],*[data-paywall],*[data-testid]");
    let scanned = 0;
    for (const el of nodes) {
      if (scanned++ >= NODE_CAP) break; // bound work on huge DOMs (disclosed below)
      const cls = el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className;
      const sig = String(cls || "") + " " + (el.id || "") + " " + (el.getAttribute("data-testid") || "");
      let matched = null;
      if (el.hasAttribute("data-paywall")) matched = "data-paywall";
      else { try { matched = matchPaywallToken(sig); } catch (e) { continue; } }
      if (matched) {
        hits[matched] = (hits[matched] || 0) + 1;
        if (samples.length < 25) samples.push({ tag: el.tagName.toLowerCase(),
          id: el.id || null, cls: txt(String(sig)).slice(0, 120), matched });
      }
    }
    out.caps.paywallNodes = { scanned: Math.min(scanned, NODE_CAP), total: nodes.length, capped: nodes.length > NODE_CAP };
    // Overlay / modal detection: large fixed element with high z-index near top.
    let overlay = 0, blurred = 0, clamped = 0;
    try {
      document.querySelectorAll("div,section,aside").forEach((el) => {
        const cs = getComputedStyle(el);
        const z = parseInt(cs.zIndex, 10);
        if ((cs.position === "fixed" || cs.position === "sticky") && z >= 1000 &&
            el.getBoundingClientRect().height > window.innerHeight * 0.4) overlay++;
        if (cs.filter && cs.filter.indexOf("blur(") !== -1) blurred++;
      });
      document.querySelectorAll("p,div,section,article,span").forEach((el) => {
        const lc = getComputedStyle(el).webkitLineClamp;
        if (lc && lc !== "none") clamped++;
      });
    } catch (e) {}
    // Count paywall-provider scripts
    const providerScripts = cap(Array.from(document.getElementsByTagName("script"))
      .map((s) => s.src).filter((src) => src && /(piano\\.io|tinypass|zephr|poool|cdn\\.pico|memberful|pigeonlab|getpoool|axate|leakypaywall)/i.test(src)), 15);
    return { indicatorHits: hits, indicatorSamples: samples,
      overlayElements: overlay, blurredElements: blurred, clampedElements: clamped, providerScripts,
      totalIndicators: Object.values(hits).reduce((a, b) => a + b, 0) };
  }, {});

  // --- Content volume (helps compare auth vs guest states) ---
  out.content = safe(() => {
    const bodyText = (document.body && document.body.innerText) || "";
    return {
      bodyTextLength: bodyText.length,
      bodyHtmlLength: (document.body && document.body.innerHTML ? document.body.innerHTML.length : 0),
      paragraphCount: document.getElementsByTagName("p").length,
      articleCount: document.getElementsByTagName("article").length,
      wordCountApprox: bodyText ? bodyText.split(/\\s+/).filter(Boolean).length : 0
    };
  }, {});

  // --- Storage (names/keys only; values captured separately & redacted) ---
  out.storage = safe(() => {
    const lsKeys = [], ssKeys = [];
    try { for (let i = 0; i < localStorage.length; i++) lsKeys.push(localStorage.key(i)); } catch (e) {}
    try { for (let i = 0; i < sessionStorage.length; i++) ssKeys.push(sessionStorage.key(i)); } catch (e) {}
    const docCookies = [];
    try { (document.cookie || "").split(";").forEach((c) => { const n = c.split("=")[0].trim(); if (n) docCookies.push(n); }); } catch (e) {}
    return { localStorageKeys: cap(lsKeys, 80), sessionStorageKeys: cap(ssKeys, 80), documentCookieNames: cap(docCookies, 80) };
  }, {});

  // --- Collect raw strings for secret scanning: inline scripts + storage values.
  // (External JS/JSON bodies are captured over the network in the main process.)
  out.inlineScripts = safe(() => {
    const MAX_SCRIPTS = 200, MAX_EACH = 2000000, MAX_TOTAL = 20000000;
    const list = []; let total = 0, truncated = 0, dropped = 0, inlineCount = 0;
    Array.from(document.getElementsByTagName("script")).forEach((s, i) => {
      if (s.src) return;
      const c = s.textContent || "";
      if (!c.trim()) return;
      inlineCount++;
      if (list.length >= MAX_SCRIPTS || total >= MAX_TOTAL) { dropped++; return; }
      let content = c;
      if (content.length > MAX_EACH) { content = content.slice(0, MAX_EACH); truncated++; }
      total += content.length;
      list.push({ index: i, length: c.length, content, type: String(s.type || "").slice(0, 60) });
    });
    out.caps.inlineScripts = { inline: inlineCount, captured: list.length, truncated, dropped };
    return list;
  }, []);

  out.storageValues = safe(() => {
    const entries = [];
    const grab = (store, kind) => {
      try { for (let i = 0; i < store.length; i++) {
        const k = store.key(i); const v = store.getItem(k);
        if (v) entries.push({ kind, key: k, value: String(v).slice(0, 50000) });
      } } catch (e) {}
    };
    grab(localStorage, "localStorage");
    grab(sessionStorage, "sessionStorage");
    return cap(entries, 80);
  }, []);

  // --- sourceMappingURL references in inline scripts ---
  out.inlineSourceMaps = safe(() => {
    const maps = [];
    document.querySelectorAll("script:not([src])").forEach((s) => {
      const m = (s.textContent || "").match(/[#@]\\s*sourceMappingURL=([^\\s'"]+)/);
      if (m) maps.push(m[1].slice(0, 300));
    });
    return cap(maps, 20);
  }, []);

  out.ok = !!(out.location && out.location.href);
  return out;
})()
//# sourceURL=__rs_scanner__/domscan.js`;

module.exports = { DOMSCAN_SOURCE };
