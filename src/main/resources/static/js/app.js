/* DocSign interface behaviour. No dependency, no inline code (the Content-Security-Policy forbids it).
   Everything here is an enhancement: the site stays usable if this file does not run. */
(function () {
  "use strict";

  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  /* header: a thin rule appears once the page scrolls */
  var header = $(".site-header");
  if (header) {
    var onScroll = function () { header.classList.toggle("is-scrolled", window.scrollY > 8); };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
  }

  /* mobile menu */
  var toggle = $(".nav-toggle"), nav = $(".nav");
  if (toggle && nav) {
    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  /* reveal on scroll */
  var reveal = $$("[data-reveal]");
  if (reveal.length) {
    if (!("IntersectionObserver" in window) || reduceMotion) {
      reveal.forEach(function (el) { el.classList.add("is-visible"); });
    } else {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting) { e.target.classList.add("is-visible"); io.unobserve(e.target); }
        });
      }, { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });
      reveal.forEach(function (el) { io.observe(el); });
    }
  }

  /* spotlight: a warm light that follows the pointer (fine pointers only) */
  if (!reduceMotion && window.matchMedia && window.matchMedia("(hover: hover)").matches) {
    $$("[data-spotlight]").forEach(function (el) {
      el.addEventListener("pointermove", function (ev) {
        var r = el.getBoundingClientRect();
        el.style.setProperty("--mx", (ev.clientX - r.left) + "px");
        el.style.setProperty("--my", (ev.clientY - r.top) + "px");
      });
    });
  }

  /* tracing line: fills as the steps scroll by */
  var traces = $$("[data-trace]");
  if (traces.length) {
    var update = function () {
      var vh = window.innerHeight;
      traces.forEach(function (el) {
        var r = el.getBoundingClientRect();
        var p = (vh * 0.62 - r.top) / (r.height || 1);
        el.style.setProperty("--p", Math.max(0, Math.min(1, p)).toFixed(3));
      });
    };
    update();
    window.addEventListener("scroll", update, { passive: true });
    window.addEventListener("resize", update);
  }

  /* upload zones: show the chosen file, react to drag and drop */
  function humanSize(n) {
    if (n < 1024) return n + " o";
    if (n < 1048576) return Math.round(n / 1024) + " Ko";
    return (n / 1048576).toFixed(1).replace(".", ",") + " Mo";
  }
  $$(".dropzone").forEach(function (zone) {
    var input = $("input[type=file]", zone), label = $(".dropzone-file", zone);
    if (!input) return;
    var show = function () {
      var f = input.files && input.files[0];
      zone.classList.toggle("has-file", !!f);
      if (label) label.textContent = f ? f.name + "  ·  " + humanSize(f.size) : "";
    };
    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach(function (t) {
      zone.addEventListener(t, function () { zone.classList.add("is-dragover"); });
    });
    ["dragleave", "drop", "dragend"].forEach(function (t) {
      zone.addEventListener(t, function () { zone.classList.remove("is-dragover"); });
    });
    zone.addEventListener("drop", function () { window.setTimeout(show, 0); });
  });

  /* tabs (both forms stay visible when scripting is off) */
  $$("[data-tabs]").forEach(function (group) {
    var tabs = $$("[role=tab]", group), panels = $$("[role=tabpanel]", group.parentNode);
    function select(tab) {
      tabs.forEach(function (t) { t.setAttribute("aria-selected", t === tab ? "true" : "false"); t.tabIndex = t === tab ? 0 : -1; });
      panels.forEach(function (p) { p.hidden = p.id !== tab.getAttribute("aria-controls"); });
    }
    tabs.forEach(function (tab, i) {
      tab.addEventListener("click", function () { select(tab); });
      tab.addEventListener("keydown", function (ev) {
        var dir = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0;
        if (!dir) return;
        var next = tabs[(i + dir + tabs.length) % tabs.length];
        select(next); next.focus(); ev.preventDefault();
      });
    });
    select(tabs[0]);
  });

  /* copy buttons */
  $$("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.getAttribute("data-copy"));
      if (!target || !navigator.clipboard) return;
      navigator.clipboard.writeText(target.textContent.trim()).then(function () {
        var old = btn.textContent; btn.textContent = "Copié";
        window.setTimeout(function () { btn.textContent = old; }, 1600);
      });
    });
  });

  /* live filter for tables */
  $$("[data-filter]").forEach(function (input) {
    var rows = $$("tbody tr[data-row]", document.getElementById(input.getAttribute("data-filter")));
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      rows.forEach(function (r) { r.hidden = q && r.textContent.toLowerCase().indexOf(q) === -1; });
    });
  });

  /* forms: show that the work is in progress, avoid double submissions */
  $$("form[data-busy]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var btn = $("button[type=submit]", form);
      if (!btn || form.dataset.submitted) return;
      form.dataset.submitted = "1";
      btn.dataset.label = btn.textContent;
      var text = form.getAttribute("data-busy");
      window.requestAnimationFrame(function () { btn.classList.add("is-loading"); btn.setAttribute("aria-busy", "true"); btn.textContent = text; });
    });
  });
  /* coming back with the browser's Back button must not leave a form stuck in its "busy" state */
  window.addEventListener("pageshow", function (ev) {
    if (!ev.persisted) return;
    $$("form[data-busy]").forEach(function (form) {
      delete form.dataset.submitted;
      var btn = $("button[type=submit]", form);
      if (btn && btn.dataset.label) { btn.textContent = btn.dataset.label; btn.classList.remove("is-loading"); btn.removeAttribute("aria-busy"); }
    });
  });
})();
