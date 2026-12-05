// Test-only operator script (Docker bench): browse OWASP Juice Shop as a
// guest - dismiss the welcome dialog and cookie banner, open products,
// search, change the language. Runs inside the recording window in test
// mode only; it never submits forms that change server state.
(async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const click = (sel) => { const el = document.querySelector(sel); if (el) el.click(); return !!el; };
  for (let i = 0; i < 80 && !document.querySelector("mat-card, .mat-mdc-card"); i++) await sleep(250);
  click("button[aria-label='Close Welcome Banner']"); click("a[aria-label='dismiss cookie message']"); await sleep(400);
  const cards = Array.from(document.querySelectorAll("mat-card .product, .mat-mdc-card .product, mat-card img, .mat-mdc-card img")).slice(0, 4);
  for (const c of cards) { c.click(); await sleep(900); click("button[aria-label='Close Dialog'], mat-dialog-container button"); await sleep(300); }
  location.hash = "#/search?q=apple"; await sleep(1500);
  location.hash = "#/about"; await sleep(1200);
  location.hash = "#/photo-wall"; await sleep(1200);
  location.hash = "#/score-board"; await sleep(1500);
  return cards.length;
})();
