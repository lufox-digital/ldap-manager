/*
 * Command palette — vanilla JS on top of <dialog>.
 *
 * Responsibilities:
 *   - Open via ⌘K / Ctrl+K / "/" / any [data-open-palette] click.
 *   - Close via Esc (dialog does this for free) or backdrop click.
 *   - Fetch /api/search-index.json on first open, cache in sessionStorage.
 *   - Fuzzy-match query against index on every keystroke (40ms debounced).
 *   - Keyboard: ↑/↓ change aria-selected, Enter navigates.
 *
 * CSP-safe — no inline code, no eval, no innerHTML with user content.
 * Type icons are built with createElementNS from a static spec so the SVG
 * markup never touches innerHTML at all. The shapes mirror
 * internal/web/templates/icons.templ (iconUser / iconGroup / iconComputer)
 * so list rows and palette rows share the same glyph vocabulary. With the
 * Lufox preset the page carries server-rendered <template data-entity-icon>
 * elements instead, and the rows clone those.
 */
(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";

  // Static icon specs. Each entry is a list of SVG child elements with
  // fixed attribute values — no user data, no interpolation. Mirrors the
  // server-side templates in icons.templ.
  var ICON_SPECS = {
    user: [
      { tag: "circle", attrs: { cx: "8", cy: "5.5", r: "2.75" } },
      { tag: "path",   attrs: { d: "M2.5 13.5c0-2.5 2.5-4 5.5-4s5.5 1.5 5.5 4" } }
    ],
    group: [
      { tag: "circle", attrs: { cx: "6", cy: "6", r: "2.25" } },
      { tag: "circle", attrs: { cx: "11.5", cy: "5", r: "1.75" } },
      { tag: "path",   attrs: { d: "M1.5 13c0-2.2 2-3.5 4.5-3.5s4.5 1.3 4.5 3.5" } },
      { tag: "path",   attrs: { d: "M11 9.5c2 0 3.5 1 3.5 3" } }
    ],
    computer: [
      { tag: "rect", attrs: { x: "2", y: "3", width: "12", height: "8", rx: "1" } },
      { tag: "path", attrs: { d: "M6 14h4" } },
      { tag: "path", attrs: { d: "M8 11v3" } }
    ]
  };

  // buildIconSVG returns a freshly-built <svg> element for the given
  // entity kind, or null if the kind is unknown (callers fall back to a
  // text badge). All attribute values are literal constants — no user
  // data ever reaches the DOM through this path.
  function buildIconSVG(kind) {
    var spec = ICON_SPECS[kind];
    if (!spec) return null;
    // The Lufox preset renders its entity icons on the server
    // (base_v2.templ); clone those so these rows match the rest of the page.
    var tpl = document.querySelector('template[data-entity-icon="' + kind + '"]');
    if (tpl && tpl.content.firstElementChild) {
      return tpl.content.firstElementChild.cloneNode(true);
    }
    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.5");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (var i = 0; i < spec.length; i++) {
      var child = document.createElementNS(SVG_NS, spec[i].tag);
      var attrs = spec[i].attrs;
      for (var key in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, key)) {
          child.setAttribute(key, attrs[key]);
        }
      }
      svg.appendChild(child);
    }
    return svg;
  }

  // The server renders the shortcut hint as "Ctrl K"; Apple platforms
  // show "⌘K" instead. Both shortcuts open the palette on every platform.
  var platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
  if (/mac|iphone|ipad|ipod/i.test(platform)) {
    var hints = document.querySelectorAll("[data-shortcut-hint]");
    for (var h = 0; h < hints.length; h++) hints[h].textContent = "⌘K";
  }

  var dialog = document.getElementById("cmd-palette");
  if (!dialog) return;

  var input = dialog.querySelector("[data-palette-input]");
  var results = dialog.querySelector("[data-palette-results]");
  // Messages ("Type to search.", "No matches.") live outside the listbox:
  // a listbox may only contain options and groups, and a status region
  // announces the message to screen readers.
  var statusEl = dialog.querySelector("[data-palette-status]");
  var optionSeq = 0;

  var INDEX_KEY = "ldap-manager:search-index:v1";
  var ETAG_KEY  = "ldap-manager:search-index-etag:v1";

  var index = null;
  var focused = -1;

  // The entry each rendered row stands for. Navigation reads the entry and
  // derives the URL with hrefFor, instead of reading a URL back out of a DOM
  // attribute: DOM text is attacker-controllable once anything can edit the
  // page, and hrefFor always yields a same-origin path whatever the DN holds.
  var entryOf = new WeakMap();

  function openPalette() {
    if (dialog.open) return;
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    input.value = "";
    focused = -1;
    renderEmptyContent();
    input.focus();
    loadIndex();
  }

  function closePalette() {
    if (!dialog.open) return;
    try { dialog.close(); } catch (_e) { dialog.removeAttribute("open"); }
    resetComboboxState();
  }

  // resetComboboxState clears the combobox state of the input. It also
  // runs on the dialog's close event, so Escape (which closes the dialog
  // natively, without closePalette) leaves no stale state behind.
  function resetComboboxState() {
    input.setAttribute("aria-expanded", "false");
    input.removeAttribute("aria-activedescendant");
  }

  function loadIndex() {
    if (index) return;
    var cachedIndex = null, cachedETag = null;
    try {
      cachedETag = sessionStorage.getItem(ETAG_KEY);
      var raw = sessionStorage.getItem(INDEX_KEY);
      if (raw) cachedIndex = JSON.parse(raw);
    } catch (_e) {}

    var headers = {};
    if (cachedETag) headers["If-None-Match"] = cachedETag;

    fetch("/api/search-index.json", { headers: headers, credentials: "same-origin" })
      .then(function (r) {
        if (r.status === 304 && cachedIndex) {
          index = cachedIndex;
          renderQuery(input.value);
          return;
        }
        if (!r.ok) throw new Error("search-index " + r.status);
        var etag = r.headers.get("ETag");
        return r.json().then(function (data) {
          index = data;
          try {
            sessionStorage.setItem(INDEX_KEY, JSON.stringify(data));
            if (etag) sessionStorage.setItem(ETAG_KEY, etag);
          } catch (_e) {}
          renderQuery(input.value);
        });
      })
      .catch(function (err) {
        console.error(err);
        renderEmptyState("Could not load search index.");
      });
  }

  // Score: lower = better; -1 = reject.
  function scoreEntry(q, entry) {
    if (!q) return 0;
    var qlc = q.toLowerCase();
    var name = (entry.cn || "").toLowerCase();
    var sam = (entry.sam || "").toLowerCase();
    var ou  = (entry.ou  || "").toLowerCase();

    if (name === qlc || sam === qlc) return 0;
    if (name.indexOf(qlc) === 0 || sam.indexOf(qlc) === 0) return 1;
    if (name.indexOf(qlc) >= 0 || sam.indexOf(qlc) >= 0) return 2;

    var initials = name.split(/\s+|[._-]/).map(function (w) { return w.charAt(0); }).join("");
    if (initials.indexOf(qlc) >= 0) return 3;

    if (ou.indexOf(qlc) >= 0) return 4;
    return -1;
  }

  function clearResults() {
    while (results.firstChild) results.removeChild(results.firstChild);
    setStatus("");
  }

  function setStatus(message) {
    // The status element stays rendered and only its text changes: a live
    // region that leaves display:none and gets its text in the same tick is
    // often not announced. CSS collapses it while it is empty.
    if (statusEl) statusEl.textContent = message;
    results.hidden = message !== "";
    input.setAttribute("aria-expanded", message === "" ? "true" : "false");
    if (message !== "") input.removeAttribute("aria-activedescendant");
  }

  function renderEmptyState(message) {
    clearResults();
    setStatus(message);
    focused = -1;
  }

  // syncActive mirrors the selected option into aria-activedescendant, so
  // a screen reader announces the option the arrow keys moved to while
  // focus stays in the input (ARIA combobox pattern).
  function syncActive() {
    var items = results.querySelectorAll("[role=option]");
    if (focused >= 0 && focused < items.length) {
      input.setAttribute("aria-activedescendant", items[focused].id);
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  }

  // appendGroup adds a labelled section ("Pinned", "Recent"): a group
  // holding its options, with the visible header hidden from the
  // accessibility tree because the group's label already names it.
  function appendGroup(label, entries, firstFocused) {
    var group = document.createElement("li");
    group.setAttribute("role", "group");
    group.setAttribute("aria-label", label);
    var header = document.createElement("div");
    header.className = "palette__group-header";
    header.setAttribute("aria-hidden", "true");
    header.textContent = label;
    group.appendChild(header);
    var list = document.createElement("ul");
    list.className = "palette__group-list";
    list.setAttribute("role", "none");
    for (var i = 0; i < entries.length; i++) {
      list.appendChild(buildItem(entries[i], firstFocused && i === 0));
    }
    group.appendChild(list);
    results.appendChild(group);
  }

  function readPinned() {
    try {
      var raw = dialog.getAttribute("data-pinned");
      if (!raw) return [];
      var arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr : [];
    } catch (_e) { return []; }
  }

  function readRecents() {
    try {
      var raw = localStorage.getItem("ldap-manager:recents:v1");
      if (!raw) return [];
      var arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr : [];
    } catch (_e) { return []; }
  }

  function renderEmptyContent() {
    clearResults();

    var pinned = readPinned();
    var recents = readRecents();

    if (pinned.length === 0 && recents.length === 0) {
      setStatus("Type to search.");
      focused = -1;
      return;
    }

    if (pinned.length > 0) appendGroup("Pinned", pinned, true);
    if (recents.length > 0) appendGroup("Recent", recents, pinned.length === 0);

    focused = 0;
    syncActive();
  }

  // Build one result row using only safe DOM methods.
  function buildItem(entry, isFocused) {
    var li = document.createElement("li");
    li.className = "palette__item";
    li.setAttribute("role", "option");
    optionSeq += 1;
    li.id = "cmd-palette-opt-" + optionSeq;
    entryOf.set(li, entry);
    li.setAttribute("aria-selected", isFocused ? "true" : "false");

    // Type indicator: icon for known kinds (user/group/computer), text
    // badge fallback for anything else so callers never hit a blank cell.
    var type;
    var iconSVG = buildIconSVG(entry.type);
    if (iconSVG) {
      type = document.createElement("span");
      type.className = "palette__type-icon";
      type.setAttribute("aria-hidden", "true");
      type.appendChild(iconSVG);
    } else {
      type = document.createElement("span");
      type.className = "palette__type";
      type.textContent = entry.type || "";
    }

    var name = document.createElement("span");
    var nameText = document.createElement("span");
    nameText.textContent = entry.cn;
    name.appendChild(nameText);
    if (entry.sam) {
      var sam = document.createElement("span");
      sam.className = "palette__ctx";
      sam.textContent = " (" + entry.sam + ")";
      name.appendChild(sam);
    }

    var ctx = document.createElement("span");
    ctx.className = "palette__ctx";
    ctx.textContent = entry.ou || "";

    li.appendChild(type);
    li.appendChild(name);
    li.appendChild(ctx);

    li.addEventListener("click", function () {
      navigateTo(hrefFor(entry));
    });
    return li;
  }

  function renderQuery(q) {
    // The index response and the keystroke debounce can arrive after the
    // palette closed; rendering then would restore aria-expanded and
    // aria-activedescendant on a closed combobox. Opening renders afresh.
    if (!dialog.open) return;
    if (q === "") {
      renderEmptyContent();
      return;
    }
    if (!index) return;

    var matched = [];
    for (var i = 0; i < index.length; i++) {
      var s = scoreEntry(q, index[i]);
      if (s >= 0) matched.push({ s: s, e: index[i] });
    }
    matched.sort(function (a, b) {
      if (a.s !== b.s) return a.s - b.s;
      return a.e.cn.localeCompare(b.e.cn);
    });

    var top = matched.slice(0, 50);
    clearResults();

    if (top.length === 0) {
      renderEmptyState("No matches.");
      return;
    }
    for (var j = 0; j < top.length; j++) {
      results.appendChild(buildItem(top[j].e, j === 0));
    }
    focused = 0;
    syncActive();
  }

  function hrefFor(e) {
    var p = encodeURIComponent(e.dn);
    if (e.type === "user") return "/users/" + p;
    if (e.type === "group") return "/groups/" + p;
    if (e.type === "computer") return "/computers/" + p;
    return "/";
  }

  function navigateTo(href) {
    // Every caller passes hrefFor(entry), which only produces same-origin
    // absolute paths ("/users/…"). The check below stays as a second layer
    // against a future caller that passes something else.
    //
    // The URL is parsed and its origin compared, rather than its characters
    // inspected. Browsers normalise before they navigate — "/\host" and
    // "/<TAB>/host" (tabs and newlines are stripped) both become the
    // protocol-relative "//host" — and parsing applies the same rules, so
    // every such spelling resolves to its real origin here.
    if (typeof href !== "string" || href.charAt(0) !== "/") {
      return;
    }
    var target;
    try {
      target = new URL(href, window.location.origin);
    } catch (e) {
      return;
    }
    if (target.origin !== window.location.origin) {
      return;
    }
    closePalette();
    window.location.href = target.pathname + target.search + target.hash;
  }

  function moveFocus(delta) {
    var items = results.querySelectorAll("[role=option]");
    if (items.length === 0) return;
    focused = Math.max(0, Math.min(items.length - 1, focused + delta));
    for (var i = 0; i < items.length; i++) {
      items[i].setAttribute("aria-selected", i === focused ? "true" : "false");
    }
    items[focused].scrollIntoView({ block: "nearest" });
    syncActive();
  }

  function enterFocused() {
    var items = results.querySelectorAll("[role=option]");
    if (focused < 0 || focused >= items.length) return;
    var entry = entryOf.get(items[focused]);
    if (entry) navigateTo(hrefFor(entry));
  }

  // --- wire up ---
  document.addEventListener("click", function (ev) {
    var t = ev.target instanceof Element ? ev.target.closest("[data-open-palette]") : null;
    if (t) { ev.preventDefault(); openPalette(); }
  });

  document.addEventListener("keydown", function (ev) {
    var mod = ev.metaKey || ev.ctrlKey;
    if (mod && (ev.key === "k" || ev.key === "K" || ev.key === "/")) {
      ev.preventDefault();
      openPalette();
      return;
    }
    if (ev.key === "/" && !mod && !dialog.open) {
      var a = document.activeElement;
      var tag = a && a.tagName;
      if (tag !== "INPUT" && tag !== "TEXTAREA" && !(a && a.isContentEditable)) {
        ev.preventDefault();
        openPalette();
      }
    }
  });

  dialog.addEventListener("click", function (ev) {
    if (ev.target === dialog) closePalette();
  });

  dialog.addEventListener("close", resetComboboxState);

  var t = null;
  input.addEventListener("input", function () {
    if (t) clearTimeout(t);
    t = setTimeout(function () { renderQuery(input.value); }, 40);
  });

  input.addEventListener("keydown", function (ev) {
    if (ev.key === "ArrowDown") { ev.preventDefault(); moveFocus(1); return; }
    if (ev.key === "ArrowUp")   { ev.preventDefault(); moveFocus(-1); return; }
    if (ev.key === "Enter")     { ev.preventDefault(); enterFocused(); return; }
  });
})();
