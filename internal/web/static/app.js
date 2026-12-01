// MDShield web interface: testing-mode countdown and confirmations.
// Loaded as an external file because the Content-Security-Policy forbids
// inline scripts.
(function () {
  "use strict";
  function fmt(s) {
    if (s <= 0) return "0:00";
    var m = Math.floor(s / 60), r = s % 60;
    return m + ":" + (r < 10 ? "0" : "") + r;
  }
  var timers = document.querySelectorAll("[data-deadline]");
  if (timers.length) {
    var tick = function () {
      var now = Math.floor(Date.now() / 1000), done = false;
      timers.forEach(function (el) {
        var left = parseInt(el.getAttribute("data-deadline"), 10) - now;
        el.textContent = fmt(left);
        if (left <= 0) done = true;
      });
      if (done) { setTimeout(function () { location.reload(); }, 3000); return; }
      setTimeout(tick, 1000);
    };
    tick();
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-confirm]");
    if (b && !window.confirm(b.getAttribute("data-confirm"))) e.preventDefault();
  });
  // keep testing-mode confirmations on the page they were made from
  document.querySelectorAll('.strip input[name="back"]').forEach(function (i) {
    i.value = location.pathname + location.search;
  });
})();
