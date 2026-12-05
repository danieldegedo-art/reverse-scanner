"use strict";

// Login check (run in the login window when the operator presses Enter):
// counts of visible account controls on the current page, nothing else. No
// text, no values, nothing clicked. Evaluated in an isolated world.
//
//   logout     "Log out" / "Sign out" controls (text, aria-label or href)
//   account    "My account" / "Profile" / "Settings" controls
//   login      "Log in" / "Sign in" controls
//   password   visible password fields (a login form is still on screen)

const LOGIN_CHECK_SOURCE = `(() => {
  const RX = {
    logout: /\\b(log ?out|sign ?out|abmelden|ausloggen|se d[ée]connecter|cerrar sesi[oó]n|uitloggen|esci)\\b/i,
    account: /\\b(my account|account|profile|mein konto|mon compte|mi cuenta|settings|dashboard)\\b/i,
    login: /\\b(log ?in|sign ?in|anmelden|einloggen|se connecter|iniciar sesi[oó]n|inloggen|accedi)\\b/i,
  };
  const HREF = { logout: /log_?out|sign_?out|logoff/i, account: /account|profile|settings|dashboard/i, login: /log_?in|sign_?in/i };
  const visible = (el) => { try { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none"; } catch (e) { return false; } };
  const out = { logout: 0, account: 0, login: 0, password: 0, ok: true };
  let n = 0;
  for (const el of document.querySelectorAll('a,button,[role="button"],[role="menuitem"],input[type="submit"],input[type="button"]')) {
    if (n++ > 4000) break;
    const t = String(el.innerText || el.value || el.getAttribute("aria-label") || el.getAttribute("title") || "").replace(/\\s+/g, " ").trim();
    const href = el.getAttribute("href") || "";
    for (const k of Object.keys(RX)) if ((t.length <= 40 && RX[k].test(t)) || (href && HREF[k].test(href))) { out[k]++; }
  }
  for (const el of document.querySelectorAll('input[type="password"]')) if (visible(el)) out.password++;
  return out;
})()
//# sourceURL=__rs_scanner__/logincheck.js`;

// counts -> { verdict: "logged-in" | "not-sure", reason }
function loginCheckVerdict(c) {
  if (!c || !c.ok) return { verdict: "not-sure", reason: "the page could not be checked" };
  if (c.logout > 0 && !c.password) return { verdict: "logged-in", reason: "a log-out control is on the page" };
  if (c.account > 0 && !c.login && !c.password) return { verdict: "logged-in", reason: "an account control is on the page and no log-in control" };
  if (c.password) return { verdict: "not-sure", reason: "a password field is still on the page" };
  if (c.login) return { verdict: "not-sure", reason: "a log-in control is still on the page" };
  return { verdict: "not-sure", reason: "no log-out or account control was found" };
}

module.exports = { LOGIN_CHECK_SOURCE, loginCheckVerdict };
