// Test-only operator script (Docker bench): browse Damn Vulnerable GraphQL
// Application pages as a person would (pastes, public pastes, search,
// audit). DVGA renders each page on the server, so the recorder re-runs
// this script on every page; progress lives in sessionStorage. Read-only.
(async () => {
  const pages = ["/public_pastes", "/past_pastes", "/search?keyword=test", "/audit", "/"];
  const k = Number(sessionStorage.getItem("__rs_driver_step") || "0");
  if (k >= pages.length) return "done";
  sessionStorage.setItem("__rs_driver_step", String(k + 1));
  await new Promise((r) => setTimeout(r, 1500));
  location.href = pages[k];
  return "step " + k;
})();
