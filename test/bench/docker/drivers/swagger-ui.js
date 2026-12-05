// Test-only operator script (Docker bench): in Swagger UI (Petstore,
// VAmPI), open each GET operation, press "Try it out", fill the path /
// query parameters with sample values and press "Execute" - as a person
// would. Read-only: GET operations only.
// Runs inside the recording window in test mode only.
(async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const SAMPLE = { petId: "1", orderId: "2", username: "name1", status: "available", tags: "tag1", book_title: "bookTitle77", book: "bookTitle77" };
  for (let i = 0; i < 60 && !document.querySelector(".opblock"); i++) await sleep(250);
  const blocks = Array.from(document.querySelectorAll(".opblock.opblock-get"));
  for (const b of blocks) {
    (b.querySelector(".opblock-summary-control") || b.querySelector(".opblock-summary")).click(); await sleep(400);
    const tryIt = b.querySelector(".try-out__btn"); if (tryIt) { tryIt.click(); await sleep(250); }
    for (const row of b.querySelectorAll("tr[data-param-name]")) {
      const name = row.getAttribute("data-param-name");
      const input = row.querySelector("input, select");
      if (!input || !(name in SAMPLE)) continue;
      const setter = Object.getOwnPropertyDescriptor(input.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype, "value").set;
      setter.call(input, SAMPLE[name]); input.dispatchEvent(new Event("input", { bubbles: true })); input.dispatchEvent(new Event("change", { bubbles: true }));
    }
    await sleep(800); // Swagger UI debounces parameter inputs
    const exec = b.querySelector(".execute"); if (exec) { exec.click(); await sleep(700); }
  }
  return blocks.length;
})();
