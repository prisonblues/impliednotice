/* Site-wide accessible glossary popovers with category icons and deep links. */
(function () {
  "use strict";

  if (
    window.location.pathname === "/glossary" ||
    document.querySelector("[data-glossary-page='true']")
  ) {
    return;
  }

  var mainEl = document.querySelector("main");
  if (!mainEl) return;

  var CACHE_KEY = "impliednotice_glossary_v3";
  var SKIP_TAGS = {
    A: 1,
    BUTTON: 1,
    CODE: 1,
    PRE: 1,
    SCRIPT: 1,
    STYLE: 1,
    SVG: 1,
    H1: 1,
    H2: 1,
    H3: 1,
    SUMMARY: 1,
    INPUT: 1,
    TEXTAREA: 1,
    SELECT: 1,
    OPTION: 1,
    NOSCRIPT: 1,
  };

  var CATEGORY_ICONS = {
    protocol:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="1.5"/>' +
      '<ellipse cx="8" cy="8" rx="2.7" ry="6" stroke="currentColor" stroke-width="1.3"/>' +
      '<line x1="2.2" y1="8" x2="13.8" y2="8" stroke="currentColor" stroke-width="1.3"/></svg>',
    kex:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<path d="M2.5 5.5h10.5m0 0-2.6-2.5m2.6 2.5-2.6 2.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>' +
      '<path d="M13.5 10.5H3m0 0 2.6-2.5M3 10.5l2.6 2.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    signature:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<circle cx="5.5" cy="8" r="3.2" stroke="currentColor" stroke-width="1.5"/>' +
      '<path d="M8.7 8H14m-2.3 0v2.3m2.3-2.3v1.8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    cipher:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<rect x="3.2" y="7.2" width="9.6" height="6.8" rx="1.5" stroke="currentColor" stroke-width="1.5"/>' +
      '<path d="M5.4 7.2V5.1a2.6 2.6 0 0 1 5.2 0v2.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    hash:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<path d="M6.2 2.5 4.6 13.5m6.8-11L9.8 13.5M2.6 6h11.1M2.3 10h11.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    trust:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<path d="M8 1.8 13.3 4v4.1c0 3.1-2.2 5.2-5.3 6.2-3.1-1-5.3-3.1-5.3-6.2V4L8 1.8Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/>' +
      '<path d="m5.8 8.1 1.5 1.5 3-3.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    proof:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<circle cx="8" cy="8.5" r="5.5" stroke="currentColor" stroke-width="1.5"/>' +
      '<path d="M8 5.5v3.2l2.2 1.4M6 1.8h4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    concept:
      '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
      '<path d="M8 2a4.3 4.3 0 0 0-2.5 7.8c.5.4.8.9.9 1.5h3.2c.1-.6.4-1.1.9-1.5A4.3 4.3 0 0 0 8 2Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/>' +
      '<path d="M6.4 13.5h3.2M7 11.4v2.1m2-2.1v2.1" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>',
  };

  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function isSkippedNode(node) {
    var el = node.parentElement;
    while (el && el !== mainEl) {
      if (
        SKIP_TAGS[el.tagName] ||
        el.classList.contains("no-glossary") ||
        el.classList.contains("gloss-term") ||
        el.hasAttribute("data-chart") ||
        el.closest(".chart-canvas, .echarts")
      ) {
        return true;
      }
      el = el.parentElement;
    }
    return false;
  }

  function getScopeContainer(node) {
    var el = node.parentElement;
    if (!el) return mainEl;
    return el.closest("section, article") || mainEl;
  }

  function initGlossary(data) {
    var entries = (data && data.entries) || [];
    if (!entries.length) return;

    var bySlug = {};
    var tokenToSlug = {};
    var tokens = [];

    entries.forEach(function (entry) {
      bySlug[entry.slug] = entry;
      var variants = [entry.term].concat(entry.aliases || []);
      variants.forEach(function (raw) {
        var t = (raw || "").trim();
        if (!t || tokenToSlug[t]) return;
        tokenToSlug[t] = entry.slug;
        tokens.push(t);
      });
    });

    // Longest match first so e.g. X25519MLKEM768 or TLS 1.3 wins over X25519 or TLS.
    tokens.sort(function (a, b) {
      return b.length - a.length;
    });
    if (!tokens.length) return;

    // Word-boundary match that stays case-sensitive to avoid matching ordinary English words.
    var pattern = new RegExp(
      "(?<![A-Za-z0-9_.-])(" + tokens.map(escapeRegex).join("|") + ")(?![A-Za-z0-9_.-])",
      "g"
    );

    var walker = document.createTreeWalker(mainEl, NodeFilter.SHOW_TEXT, null);
    var textNodes = [];
    var n;
    while ((n = walker.nextNode())) {
      if (!n.nodeValue || !n.nodeValue.trim()) continue;
      if (isSkippedNode(n)) continue;
      textNodes.push(n);
    }

    var seenPerScope = new WeakMap();

    textNodes.forEach(function (textNode) {
      var text = textNode.nodeValue;
      pattern.lastIndex = 0;
      if (!pattern.test(text)) return;

      var scope = getScopeContainer(textNode);
      var seen = seenPerScope.get(scope);
      if (!seen) {
        seen = Object.create(null);
        seenPerScope.set(scope, seen);
      }

      pattern.lastIndex = 0;
      var frag = document.createDocumentFragment();
      var lastIdx = 0;
      var replacedAny = false;
      var match;

      while ((match = pattern.exec(text)) !== null) {
        var matchedText = match[1];
        var slug = tokenToSlug[matchedText];
        if (!slug || seen[slug]) continue;

        seen[slug] = true;
        replacedAny = true;

        if (match.index > lastIdx) {
          frag.appendChild(document.createTextNode(text.slice(lastIdx, match.index)));
        }
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "gloss-term";
        btn.setAttribute("data-gloss", slug);
        btn.setAttribute("aria-haspopup", "dialog");
        btn.textContent = matchedText;
        frag.appendChild(btn);

        lastIdx = match.index + matchedText.length;
      }

      if (replacedAny) {
        if (lastIdx < text.length) {
          frag.appendChild(document.createTextNode(text.slice(lastIdx)));
        }
        textNode.parentNode.replaceChild(frag, textNode);
      }
    });

    // Build single floating popover
    var pop = document.createElement("div");
    pop.id = "gloss-popover";
    pop.className = "gloss-popover";
    pop.setAttribute("role", "tooltip");
    pop.hidden = true;
    document.body.appendChild(pop);

    var activeTrigger = null;
    var hideTimer = null;

    function clearHideTimer() {
      if (hideTimer) {
        clearTimeout(hideTimer);
        hideTimer = null;
      }
    }

    function hidePopover() {
      clearHideTimer();
      pop.hidden = true;
      if (activeTrigger) {
        activeTrigger.removeAttribute("aria-describedby");
        activeTrigger = null;
      }
    }

    function scheduleHide() {
      clearHideTimer();
      hideTimer = setTimeout(hidePopover, 180);
    }

    function positionPopover(trigger) {
      var rect = trigger.getBoundingClientRect();
      var margin = 10;
      pop.style.left = "0px";
      pop.style.top = "0px";
      pop.hidden = false;

      var popRect = pop.getBoundingClientRect();
      var top = rect.bottom + 8 + window.scrollY;
      var placedAbove = false;
      if (rect.bottom + 8 + popRect.height > window.innerHeight - margin && rect.top - 8 - popRect.height > margin) {
        top = rect.top - 8 - popRect.height + window.scrollY;
        placedAbove = true;
      }

      var left = rect.left + rect.width / 2 - popRect.width / 2 + window.scrollX;
      var minLeft = window.scrollX + margin;
      var maxLeft = window.scrollX + window.innerWidth - popRect.width - margin;
      left = Math.max(minLeft, Math.min(left, maxLeft));

      pop.style.left = Math.round(left) + "px";
      pop.style.top = Math.round(top) + "px";
      pop.classList.toggle("is-above", placedAbove);
    }

    function showPopover(trigger) {
      clearHideTimer();
      var slug = trigger.getAttribute("data-gloss");
      var entry = bySlug[slug];
      if (!entry) return;

      if (activeTrigger && activeTrigger !== trigger) {
        activeTrigger.removeAttribute("aria-describedby");
      }
      activeTrigger = trigger;
      trigger.setAttribute("aria-describedby", "gloss-popover");

      var iconSvg = CATEGORY_ICONS[entry.category] || "";
      pop.innerHTML = "";

      var head = document.createElement("div");
      head.className = "gloss-pop-head";

      var titleWrap = document.createElement("div");
      var termEl = document.createElement("strong");
      termEl.className = "gloss-pop-term";
      termEl.textContent = entry.term;
      titleWrap.appendChild(termEl);

      if (entry.expansion && entry.expansion !== entry.term) {
        var expEl = document.createElement("div");
        expEl.className = "gloss-pop-expansion";
        expEl.textContent = entry.expansion;
        titleWrap.appendChild(expEl);
      }

      var pill = document.createElement("span");
      pill.className = "gloss-cat-pill gloss-cat-" + entry.category;
      pill.innerHTML = iconSvg;
      var pillText = document.createElement("span");
      pillText.textContent = entry.category_label;
      pill.appendChild(pillText);

      head.appendChild(titleWrap);
      head.appendChild(pill);
      pop.appendChild(head);

      if (entry.tags && entry.tags.length) {
        var tagRow = document.createElement("div");
        tagRow.className = "gloss-pop-tags";
        var labels = entry.tag_labels || [];
        entry.tags.forEach(function (tagKey, idx) {
          var chip = document.createElement("span");
          chip.className = "gloss-tag-chip gloss-tag-" + tagKey;
          chip.textContent = labels[idx] || tagKey;
          tagRow.appendChild(chip);
        });
        pop.appendChild(tagRow);
      }

      var body = document.createElement("p");
      body.className = "gloss-pop-body";
      body.textContent = entry.short;
      pop.appendChild(body);

      var foot = document.createElement("div");
      foot.className = "gloss-pop-foot";
      var link = document.createElement("a");
      link.href = entry.url || "/glossary#" + entry.slug;
      link.textContent = "Full entry in Glossary →";
      foot.appendChild(link);
      pop.appendChild(foot);

      positionPopover(trigger);
    }

    mainEl.addEventListener("mouseover", function (ev) {
      var trigger = ev.target.closest && ev.target.closest(".gloss-term");
      if (trigger) showPopover(trigger);
    });

    mainEl.addEventListener("mouseout", function (ev) {
      var trigger = ev.target.closest && ev.target.closest(".gloss-term");
      if (trigger) scheduleHide();
    });

    mainEl.addEventListener("focusin", function (ev) {
      var trigger = ev.target.closest && ev.target.closest(".gloss-term");
      if (trigger) showPopover(trigger);
    });

    mainEl.addEventListener("focusout", function (ev) {
      var trigger = ev.target.closest && ev.target.closest(".gloss-term");
      if (trigger) scheduleHide();
    });

    mainEl.addEventListener("click", function (ev) {
      var trigger = ev.target.closest && ev.target.closest(".gloss-term");
      if (!trigger) return;
      if (activeTrigger === trigger && !pop.hidden) {
        hidePopover();
      } else {
        showPopover(trigger);
      }
    });

    pop.addEventListener("mouseenter", clearHideTimer);
    pop.addEventListener("mouseleave", scheduleHide);
    pop.addEventListener("focusin", clearHideTimer);
    pop.addEventListener("focusout", scheduleHide);

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && !pop.hidden) {
        hidePopover();
      }
    });

    document.addEventListener("click", function (ev) {
      if (
        !pop.hidden &&
        !pop.contains(ev.target) &&
        !(ev.target.closest && ev.target.closest(".gloss-term"))
      ) {
        hidePopover();
      }
    });
  }

  try {
    var cached = window.sessionStorage && window.sessionStorage.getItem(CACHE_KEY);
    if (cached) {
      initGlossary(JSON.parse(cached));
      return;
    }
  } catch (_err) {
    // Ignore storage failures in private browsing modes.
  }

  fetch("/api/glossary.json", { credentials: "same-origin" })
    .then(function (resp) {
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      return resp.json();
    })
    .then(function (data) {
      try {
        if (window.sessionStorage) {
          window.sessionStorage.setItem(CACHE_KEY, JSON.stringify(data));
        }
      } catch (_err) {
        // Ignore quota errors.
      }
      initGlossary(data);
    })
    .catch(function () {
      // Fail quietly; plain page text remains completely unaffected.
    });
})();
