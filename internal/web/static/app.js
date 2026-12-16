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

  // configuration form: sections as tabs, a filter, and a count of changes
  var cf = document.querySelector(".cf");
  if (cf) {
    var secs = cf.querySelectorAll(".cf-sec"), links = cf.querySelectorAll(".cf-nav a");
    var q = document.getElementById("cf-q"), none = cf.querySelector(".cf-none");
    var show = function (name) {
      if (!cf.querySelector('.cf-sec[data-section="' + name + '"]')) name = "all";
      secs.forEach(function (s) { s.hidden = name !== "all" && s.getAttribute("data-section") !== name; });
      links.forEach(function (a) { a.setAttribute("aria-current", a.getAttribute("data-section") === name ? "true" : "false"); });
    };
    var fromHash = function () {
      var h = location.hash.replace(/^#s?-?/, "");
      var bad = cf.querySelector(".cf-row.has-error");
      if (!h && bad) h = bad.closest(".cf-sec").getAttribute("data-section");
      show(h || (secs[0] && secs[0].getAttribute("data-section")) || "all");
    };
    links.forEach(function (a) {
      a.addEventListener("click", function (e) {
        e.preventDefault();
        if (q) q.value = "";
        filter();
        var n = a.getAttribute("data-section");
        history.replaceState(null, "", n === "all" ? "#all" : "#s-" + n);
        show(n);
        window.scrollTo(0, 0);
      });
    });
    var filter = function () {
      if (!q) return;
      var t = q.value.trim().toLowerCase(), any = false;
      if (!t) { cf.querySelectorAll(".cf-row, .cf-group").forEach(function (r) { r.hidden = false; }); none.hidden = true; fromHash(); return; }
      show("all");
      secs.forEach(function (s) {
        var hit = false;
        s.querySelectorAll(".cf-group").forEach(function (g) {
          var gtext = g.querySelector(".cf-help") ? g.querySelector(".cf-help").textContent.toLowerCase() : "";
          var ghit = false;
          g.querySelectorAll(".cf-row").forEach(function (r) {
            var m = r.getAttribute("data-key").toLowerCase().indexOf(t) >= 0 || gtext.indexOf(t) >= 0;
            r.hidden = !m;
            if (m) ghit = true;
          });
          g.hidden = !ghit;
          if (ghit) hit = true;
        });
        s.hidden = !hit;
        if (hit) any = true;
      });
      none.hidden = any;
    };
    if (q) { q.hidden = false; q.addEventListener("input", filter); }
    var value = function (el) { return el.type === "checkbox" ? (el.checked ? "true" : "false") : el.value.replace(/\r\n/g, "\n"); };
    var count = cf.querySelector(".cf-count");
    var dirty = function () {
      var n = 0, per = {};
      cf.querySelectorAll("[data-initial]").forEach(function (el) {
        var d = value(el) !== el.getAttribute("data-initial");
        el.closest(".cf-row").classList.toggle("dirty", d);
        if (d) { n++; var s = el.closest(".cf-sec").getAttribute("data-section"); per[s] = (per[s] || 0) + 1; }
      });
      links.forEach(function (a) {
        var b = a.querySelector(".cf-dirty-n"), k = per[a.getAttribute("data-section")];
        if (b) { b.hidden = !k; b.textContent = k || ""; }
      });
      if (count) {
        count.textContent = n ? n + (n === 1 ? " setting changed" : " settings changed") : "No changes yet";
        count.classList.toggle("has", n > 0);
      }
      return n;
    };
    cf.addEventListener("input", dirty);
    cf.addEventListener("change", dirty);
    dirty();
    window.addEventListener("hashchange", fromHash);
    fromHash();
    var form = document.getElementById("cf-form"), sent = false;
    if (form) form.addEventListener("submit", function () { sent = true; });
    window.addEventListener("beforeunload", function (e) {
      if (!sent && dirty() > 0) { e.preventDefault(); e.returnValue = ""; }
    });
  }

  // two drop-downs: a group (or all servers), then a server of it
  var scope = document.getElementById("pick-scope"), node = document.getElementById("pick-node");
  if (scope && node) {
    var sync = function () {
      var g = scope.value.indexOf("g:") === 0 ? scope.value.slice(2) : "";
      Array.prototype.forEach.call(node.options, function (o) {
        var hide = g && o.value && o.getAttribute("data-group") !== g;
        o.hidden = !!hide;
        o.disabled = !!hide;
      });
      node.querySelectorAll("optgroup").forEach(function (og) {
        og.hidden = !og.querySelector("option:not([hidden])");
      });
      if (node.selectedOptions[0] && node.selectedOptions[0].disabled) node.value = "";
      node.options[0].textContent = g ? "Every server in group " + g : "Every server";
    };
    scope.addEventListener("change", sync);
    sync();
  }

  // a drop-down that applies at once (its button is for browsers without scripts)
  document.querySelectorAll("select[data-autosubmit]").forEach(function (sel) {
    sel.addEventListener("change", function () { sel.form.submit(); });
  });


  // a search box that hides table rows not containing its text
  // (<input data-filter="#table-id">), and a box that keeps only rows with
  // class "prob" (<input type="checkbox" data-problems="#table-id">); a
  // group header row (tr.grp) hides when its group has no row left. Both
  // are kept across live refreshes.
  var filterText = {}, filterProb = {};
  var applyFilter = function (sel) {
    var table = document.querySelector(sel);
    if (!table) return;
    var t = (filterText[sel] || "").trim().toLowerCase(), prob = !!filterProb[sel], any = 0;
    table.classList.toggle("filtering", t !== "" || prob);
    table.querySelectorAll("tbody").forEach(function (tb) {
      if (tb.classList.contains("blp")) return;
      var grp = null, shown = 0;
      Array.prototype.forEach.call(tb.rows, function (tr) {
        if (tr.classList.contains("grp")) { grp = tr; return; }
        var text = (tr.textContent + " " + (tr.getAttribute("data-group") || "")).toLowerCase();
        tr.hidden = (t !== "" && text.indexOf(t) < 0) || (prob && !tr.classList.contains("prob"));
        if (!tr.hidden) shown++;
      });
      if (grp) grp.hidden = shown === 0;
      any += shown;
    });
    var none = document.querySelector("[data-blmnone]");
    if (none && sel === "#blm") none.hidden = any > 0;
  };
  var bindFilters = function (root) {
    root.querySelectorAll("input[data-filter]").forEach(function (inp) {
      var sel = inp.getAttribute("data-filter");
      if (filterText[sel]) inp.value = filterText[sel];
      inp.addEventListener("input", function () { filterText[sel] = inp.value; applyFilter(sel); });
      applyFilter(sel);
    });
    root.querySelectorAll("input[data-problems]").forEach(function (inp) {
      var sel = inp.getAttribute("data-problems");
      inp.checked = !!filterProb[sel];
      inp.addEventListener("change", function () { filterProb[sel] = inp.checked; applyFilter(sel); });
      applyFilter(sel);
    });
  };

  // folding groups of a table (<tbody data-grp> with a button.fold in its
  // header row); a choice is remembered in the browser
  var foldKey = "mdshield.fold";
  var folds = {};
  try { folds = JSON.parse(localStorage.getItem(foldKey) || "{}") || {}; } catch (e) { folds = {}; }
  var bindFolds = function (root) {
    root.querySelectorAll("tbody[data-grp]").forEach(function (tb) {
      var name = tb.getAttribute("data-grp"), btn = tb.querySelector("button.fold");
      if (!btn) return;
      var set = function (folded) {
        tb.classList.toggle("folded", folded);
        btn.setAttribute("aria-expanded", folded ? "false" : "true");
      };
      if (folds[name] === "open") set(false);
      if (folds[name] === "folded") set(true);
      btn.addEventListener("click", function () {
        var folded = !tb.classList.contains("folded");
        set(folded);
        folds[name] = folded ? "folded" : "open";
        try { localStorage.setItem(foldKey, JSON.stringify(folds)); } catch (e) {}
      });
    });
  };
  bindFolds(document);
  bindFilters(document);


  // sortable tables: <table class="sortable"> with <th data-sort="text|num">;
  // each <tbody> (a group) is sorted on its own, its header row kept first
  document.querySelectorAll("table.sortable").forEach(function (table) {
    var ths = table.querySelectorAll("thead th[data-sort]");
    ths.forEach(function (th, col) {
      var btn = th.querySelector("button");
      if (!btn) return;
      btn.addEventListener("click", function () {
        var dir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
        ths.forEach(function (o) { o.setAttribute("aria-sort", "none"); });
        th.setAttribute("aria-sort", dir);
        var num = th.getAttribute("data-sort") === "num";
        table.querySelectorAll("tbody").forEach(function (tb) {
          var rows = Array.prototype.filter.call(tb.rows, function (r) { return !r.classList.contains("grp"); });
          var val = function (r) {
            var c = r.cells[col], v = c ? (c.getAttribute("data-v") || c.textContent) : "";
            return num ? parseFloat(v) || 0 : v.toLowerCase();
          };
          rows.sort(function (a, b) {
            var x = val(a), y = val(b), r = x < y ? -1 : x > y ? 1 : 0;
            return dir === "ascending" ? r : -r;
          });
          rows.forEach(function (r) { tb.appendChild(r); });
        });
      });
    });
  });

  // panel rail: groups remember being folded; the group of the open server
  // stays open; the search box shows matching servers only
  var railKey = "mdshield.rail.closed";
  var closed = {};
  try { closed = JSON.parse(localStorage.getItem(railKey) || "{}") || {}; } catch (e) { closed = {}; }
  document.querySelectorAll(".rail details.rgrp").forEach(function (d) {
    var name = d.getAttribute("data-grp");
    if (closed[name] && !d.querySelector("[aria-current]")) d.open = false;
    d.addEventListener("toggle", function () {
      if (d.hasAttribute("data-searching")) return;
      if (d.open) delete closed[name]; else closed[name] = 1;
      try { localStorage.setItem(railKey, JSON.stringify(closed)); } catch (e) {}
    });
  });
  var railFind = document.querySelector("input[data-railfind]");
  if (railFind) {
    var was = null;
    railFind.addEventListener("input", function () {
      var t = railFind.value.trim().toLowerCase(), any = false;
      var groups = document.querySelectorAll(".rail details.rgrp");
      if (t && was === null) {
        was = [];
        groups.forEach(function (d) { was.push(d.open); });
      }
      document.querySelectorAll(".rail .srv-list a.srv").forEach(function (a) {
        var hit = !t || a.textContent.toLowerCase().indexOf(t) >= 0;
        a.parentNode.hidden = !hit;
        if (hit) any = true;
      });
      groups.forEach(function (d, i) {
        var n = d.querySelectorAll("li:not([hidden])").length;
        d.hidden = t !== "" && n === 0;
        d.setAttribute("data-searching", "");
        if (t) d.open = true; else if (was) d.open = was[i];
        setTimeout(function () { d.removeAttribute("data-searching"); }, 0);
      });
      if (!t) was = null;
      var none = document.querySelector("[data-railnone]");
      if (none) none.hidden = any;
    });
  }


  // shared list entry: list only the servers of the chosen scope
  var shScope = document.getElementById("sh-scope");
  if (shScope) {
    var shShow = function () {
      document.querySelectorAll(".sh-grp").forEach(function (g) {
        g.hidden = shScope.value !== "" && g.getAttribute("data-group") !== shScope.value;
      });
    };
    shScope.addEventListener("change", shShow);
    shShow();
  }

  // a section that updates by itself: every 3 seconds while something is
  // on its way to a server, every 30 seconds otherwise (only while the
  // page is visible and nobody is typing in it)
  var live = document.querySelector("[data-live]");
  if (live && window.fetch && window.DOMParser) {
    var busy = function () { return !!live.querySelector(".c-waiting"); };
    var timer = null;
    var plan = function () {
      clearTimeout(timer);
      var every = parseInt(live.getAttribute("data-live-every"), 10) || 30000;
      timer = setTimeout(refresh, busy() ? 3000 : every);
    };
    var refresh = function () {
      if (document.hidden || live.contains(document.activeElement) && document.activeElement.tagName === "SELECT") { plan(); return; }
      fetch(location.href, { credentials: "same-origin", headers: { "X-Requested-With": "refresh" } })
        .then(function (r) { return r.ok && !r.redirected ? r.text() : null; })
        .then(function (html) {
          if (!html) { plan(); return; }
          var fresh = new DOMParser().parseFromString(html, "text/html").getElementById(live.id);
          if (fresh) {
            var x = live.querySelector(".blm-wrap"), left = x ? x.scrollLeft : 0;
            live.innerHTML = fresh.innerHTML;
            var nx = live.querySelector(".blm-wrap");
            if (nx) nx.scrollLeft = left;
            live.querySelectorAll("select[data-autosubmit]").forEach(function (sel) {
              sel.addEventListener("change", function () { sel.form.submit(); });
            });
            bindFolds(live);
            bindFilters(live);
          }
          plan();
        })
        .catch(plan);
    };
    document.addEventListener("visibilitychange", function () { if (!document.hidden) refresh(); });
    plan();
  }
})();
