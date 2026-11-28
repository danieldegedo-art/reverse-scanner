"use strict";

// Visibility probe. Measures what a page can observe about the scanner's
// window: document.visibilityState, requestAnimationFrame cadence,
// IntersectionObserver delivery and timer behaviour. Some paywall SDKs only
// count/show walls on visible pages, so this decides whether scans should use
// hidden windows or windows shown off-screen. Results are POSTed (by the page
// itself) to /__rs/probe on the fixture server.

const { html } = require("../server");

const PROBE = `
(function () {
  var t0 = performance.now(), raf = 0, io = 0, ticks = 0, visChanges = [];
  function loop() { raf++; requestAnimationFrame(loop); }
  requestAnimationFrame(loop);
  var timer = setInterval(function () { ticks++; }, 100);
  document.addEventListener("visibilitychange", function () { visChanges.push(document.visibilityState); });
  try {
    var target = document.getElementById("below");
    new IntersectionObserver(function (es) { es.forEach(function (e) { if (e.isIntersecting) io++; }); }).observe(target);
  } catch (e) {}
  setTimeout(function () {
    clearInterval(timer);
    var data = {
      visibilityState: document.visibilityState, hidden: document.hidden,
      hasFocus: document.hasFocus(), rafFrames: raf, intervalTicks: ticks,
      intersections: io, visibilityChanges: visChanges,
      elapsedMs: Math.round(performance.now() - t0),
      innerHeight: window.innerHeight, innerWidth: window.innerWidth,
    };
    fetch("/__rs/probe?kind=visibility", { method: "POST", body: JSON.stringify(data), keepalive: true });
  }, 1000);
})();`;

module.exports = {
  hosts: ["probe.rsfix.test"],
  handle(req, res) {
    return html(res, `<!doctype html><html><head><title>Probe</title></head><body>
<p>Visibility probe.</p><div style="height:50px"></div><div id="below">in view</div>
<script>${PROBE}</script></body></html>`);
  },
};
