// Category, tag and text filters for the glossary page.
(function () {
  var activeCat = "all";
  var activeTag = "all";
  var searchEl = document.getElementById("glossary-search");
  var cards = Array.prototype.slice.call(document.querySelectorAll(".glossary-card"));
  var catButtons = Array.prototype.slice.call(document.querySelectorAll("[data-gloss-filter]"));
  var tagButtons = Array.prototype.slice.call(document.querySelectorAll("[data-gloss-tag]"));
  var emptyEl = document.getElementById("glossary-empty");

  function applyFilter() {
    var q = (searchEl ? searchEl.value : "").trim().toLowerCase();
    var visible = 0;
    cards.forEach(function (card) {
      var catOk = activeCat === "all" || card.getAttribute("data-category") === activeCat;
      var cardTags = (card.getAttribute("data-tags") || "").split(",");
      var tagOk = activeTag === "all" || cardTags.indexOf(activeTag) !== -1;
      var textOk = !q || (card.getAttribute("data-search") || "").indexOf(q) !== -1;
      var show = catOk && tagOk && textOk;
      card.hidden = !show;
      if (show) visible += 1;
    });
    if (emptyEl) emptyEl.hidden = visible > 0;
  }

  function resetFilters() {
    activeCat = "all";
    activeTag = "all";
    if (searchEl) searchEl.value = "";
    catButtons.forEach(function (b) {
      b.classList.toggle("is-active", b.getAttribute("data-gloss-filter") === "all");
    });
    tagButtons.forEach(function (b) {
      b.classList.toggle("is-active", b.getAttribute("data-gloss-tag") === "all");
    });
    applyFilter();
  }

  function revealHashTarget(explicitId) {
    var hash = explicitId || (window.location.hash || "").replace(/^#/, "");
    if (!hash) return;
    var target = document.getElementById(hash);
    if (target && target.classList.contains("glossary-card") && target.hidden) {
      resetFilters();
      target.scrollIntoView();
    }
  }

  catButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeCat = btn.getAttribute("data-gloss-filter") || "all";
      catButtons.forEach(function (b) { b.classList.toggle("is-active", b === btn); });
      applyFilter();
    });
  });

  tagButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeTag = btn.getAttribute("data-gloss-tag") || "all";
      tagButtons.forEach(function (b) { b.classList.toggle("is-active", b === btn); });
      applyFilter();
    });
  });

  if (searchEl) {
    searchEl.addEventListener("input", applyFilter);
  }

  document.addEventListener("click", function (ev) {
    var link = ev.target.closest && ev.target.closest('a[href^="#"]');
    if (!link) return;
    var id = (link.getAttribute("href") || "").replace(/^#/, "");
    if (id) revealHashTarget(id);
  });

  window.addEventListener("hashchange", function () {
    revealHashTarget();
  });
  revealHashTarget();
})();
