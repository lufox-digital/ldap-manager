/*
 * Directory browser (/directory): the keyboard tree and its lazy children.
 *
 * The tree follows the WAI-ARIA tree pattern: one tab stop (the item that
 * holds tabindex 0), Up and Down move through the visible items, Right opens
 * a closed item or moves to its first child, Left closes an open item or moves
 * to its parent, Home and End jump to the first and last visible item, Enter
 * and Space show the attributes of the item. Children load when an item opens,
 * once; a failed load can be retried by closing and opening the item again.
 * The attribute view is a server-rendered fragment, so without this script
 * /directory?dn=<DN> still shows any entry. A polite status line names the
 * entry shown; the attribute list itself is not a live region. The search form
 * (shown only when this script runs) searches below the selected entry; the
 * summary of the answer goes to the status line, and the matches are links to
 * /directory?dn=<DN>. The copy buttons of the attribute view (the DN and each
 * text value) are shown only where the clipboard can be written; a click copies
 * the text next to the button, the button says "Copied" and the status line
 * names what was copied.
 *
 * CSP-clean: external file, no inline script, no innerHTML. The fragments are
 * parsed with DOMParser and their nodes imported.
 */
(function () {
  "use strict";

  var root = document.querySelector("[data-directory]");
  if (!root) return;

  var tree = root.querySelector('[role="tree"]');
  var panel = root.querySelector("[data-directory-entry]");
  var status = root.querySelector("[data-directory-status]");
  var statusTimer = 0;
  var statusEpoch = 0;

  // Every write to the status line goes through here, so a copy announcement
  // still waiting for its turn cannot overwrite a newer message.
  function setStatus(text) {
    statusEpoch++;
    clearTimeout(statusTimer);
    if (status) status.textContent = text;
  }
  var childrenURL = root.getAttribute("data-children-url");
  var entryURL = root.getAttribute("data-entry-url");
  var searchURL = root.getAttribute("data-search-url");
  var form = root.querySelector("[data-directory-search]");
  var results = root.querySelector("[data-directory-results]");
  var saved = root.querySelector("[data-directory-saved]");
  var savedURL = root.getAttribute("data-saved-url");
  var selected = null;
  var selectToken = 0;
  var searchToken = 0;
  var searchAbort = null;

  function parse(html, wrap) {
    var doc = new DOMParser().parseFromString(wrap ? "<ul>" + html + "</ul>" : html, "text/html");
    return wrap ? doc.body.firstChild : doc.body;
  }

  function note(text, state) {
    var li = document.createElement("li");
    li.setAttribute("role", "none");
    li.className = "dir-note";
    li.setAttribute("data-dir-state", state);
    li.textContent = text;
    return li;
  }

  function groupOf(item) {
    return item.querySelector(':scope > [role="group"]');
  }

  function isExpandable(item) {
    return item.hasAttribute("aria-expanded");
  }

  function isOpen(item) {
    return item.getAttribute("aria-expanded") === "true";
  }

  function isVisible(item) {
    var group = item.parentElement.closest('[role="group"]');
    while (group) {
      if (group.hidden) return false;
      group = group.parentElement.closest('[role="group"]');
    }
    return true;
  }

  function visibleItems() {
    return Array.prototype.filter.call(tree.querySelectorAll('[role="treeitem"]'), isVisible);
  }

  function parentItem(item) {
    var group = item.parentElement.closest('[role="group"]');
    return group ? group.closest('[role="treeitem"]') : null;
  }

  function setCurrent(item) {
    var all = tree.querySelectorAll('[role="treeitem"]');
    for (var i = 0; i < all.length; i++) all[i].setAttribute("tabindex", "-1");
    item.setAttribute("tabindex", "0");
    item.focus();
  }

  function replaceChildren(target, nodes) {
    while (target.firstChild) target.removeChild(target.firstChild);
    for (var i = 0; i < nodes.length; i++) target.appendChild(document.importNode(nodes[i], true));
  }

  function fetchHTML(url, init) {
    // Accept names no HTML: a refusal then comes back as its plain-text message
    // and not as a whole error page.
    var opts = { credentials: "same-origin", headers: { Accept: "text/plain, */*;q=0.1" } };
    if (init) opts.method = init.method, opts.body = init.body, opts.signal = init.signal;
    return fetch(url, opts).then(function (res) {
      if (res.redirected) {
        // A lapsed session answers with the sign-in page.
        window.location.assign("/login");
        throw new Error("signed out");
      }
      if (res.ok) return res.text();
      // The server's own message, where it sent one; else the status code.
      var type = res.headers.get("Content-Type") || "";
      return (type.indexOf("text/plain") === 0 ? res.text() : Promise.resolve("")).then(function (text) {
        text = text.trim();
        var e = new Error(text && text.length <= 300 ? text : "status " + res.status);
        e.fromServer = e.message !== "status " + res.status;
        e.status = res.status;
        throw e;
      });
    });
  }

  // A note in a group (empty, cut off, failed) is not focusable: say it in the
  // status line, or a screen reader user hears only "expanded".
  function announceNote(group) {
    var n = group.querySelector(":scope > .dir-note");
    if (n) setStatus(n.textContent);
  }

  function open(item) {
    var group = groupOf(item);
    if (!group || isOpen(item)) return;

    if (item.getAttribute("data-loaded") === "true") {
      group.hidden = false;
      item.setAttribute("aria-expanded", "true");
      return;
    }
    if (item.getAttribute("aria-busy") === "true") return;

    item.setAttribute("aria-busy", "true");
    fetchHTML(childrenURL + "?dn=" + encodeURIComponent(item.getAttribute("data-dn")))
      .then(function (html) {
        replaceChildren(group, parse(html, true).childNodes);
        item.setAttribute("data-loaded", "true");
        group.hidden = false;
        item.setAttribute("aria-expanded", "true");
        announceNote(group);
      })
      .catch(function (err) {
        if (err.message === "signed out") return;
        replaceChildren(group, [note("The children could not be loaded (" + err.message + "). Close and open this entry to try again.", "error")]);
        group.hidden = false;
        item.setAttribute("aria-expanded", "true");
        item.removeAttribute("data-loaded");
        announceNote(group);
      })
      .then(function () {
        item.removeAttribute("aria-busy");
      });
  }

  function close(item) {
    var group = groupOf(item);
    if (!group || !isOpen(item)) return;
    var focusInside = group.contains(document.activeElement);
    group.hidden = true;
    item.setAttribute("aria-expanded", "false");
    if (focusInside) setCurrent(item);
  }

  // Ends a search that is still running: its late answer neither replaces the
  // results nor takes focus, and the closed connection tells the server to stop
  // reading, which frees the session for the next read.
  function dropSearch() {
    searchToken++;
    if (searchAbort) searchAbort.abort();
    searchAbort = null;
  }

  // The search runs below the selected entry; the form names it.
  // A search still running for the previous base is dropped.
  function setSearchBase(dn) {
    if (!form) return;
    dropSearch();
    form.querySelector("[data-directory-search-dn]").value = dn;
    form.querySelector("[data-directory-search-base]").textContent = "Searching below " + dn;
  }

  function select(item) {
    if (selected) selected.setAttribute("aria-selected", "false");
    selected = item;
    item.setAttribute("aria-selected", "true");
    setSearchBase(item.getAttribute("data-dn"));

    var token = ++selectToken;
    var dn = item.getAttribute("data-dn");
    fetchHTML(entryURL + "?dn=" + encodeURIComponent(dn))
      .then(function (html) {
        if (token !== selectToken) return;
        // A count for the entry that is going away must not reach the status line.
        clearTimeout(filterTimer);
        replaceChildren(panel, parse(html, false).childNodes);
        // The attribute list is long: announce only which entry is shown.
        setStatus("Showing the attributes of " + item.getAttribute("aria-label") + ".");
        window.history.replaceState(null, "", "/directory?dn=" + encodeURIComponent(dn));
      })
      .catch(function (err) {
        if (token !== selectToken || err.message === "signed out") return;
        var p = document.createElement("p");
        p.className = "dir-note";
        p.setAttribute("data-dir-state", "error");
        p.textContent = "The entry could not be loaded (" + err.message + ").";
        clearTimeout(filterTimer);
        replaceChildren(panel, [p]);
        // The panel is no live region and focus stays in the tree.
        setStatus(p.textContent);
      });
  }

  function itemOf(target) {
    return target.closest('[role="treeitem"]');
  }

  tree.addEventListener("click", function (e) {
    var item = itemOf(e.target);
    if (!item || !e.target.closest(".dir-node__row")) return;
    // A click on the row of a nested item belongs to that item only.
    if (e.target.closest(".dir-node__row").parentElement !== item) return;
    setCurrent(item);
    if (e.target.closest(".dir-node__toggle")) {
      if (isOpen(item)) close(item);
      else open(item);
      return;
    }
    select(item);
  });

  tree.addEventListener("keydown", function (e) {
    var item = e.target;
    if (!item || item.getAttribute("role") !== "treeitem") return;
    if (e.altKey || e.ctrlKey || e.metaKey) return;

    var items = visibleItems();
    var index = items.indexOf(item);
    var handled = true;

    switch (e.key) {
      case "ArrowDown":
        if (index < items.length - 1) setCurrent(items[index + 1]);
        break;
      case "ArrowUp":
        if (index > 0) setCurrent(items[index - 1]);
        break;
      case "ArrowRight":
        if (isExpandable(item) && !isOpen(item)) open(item);
        else if (isOpen(item) && index < items.length - 1 && parentItem(items[index + 1]) === item) setCurrent(items[index + 1]);
        break;
      case "ArrowLeft":
        if (isOpen(item)) close(item);
        else if (parentItem(item)) setCurrent(parentItem(item));
        break;
      case "Home":
        setCurrent(items[0]);
        break;
      case "End":
        setCurrent(items[items.length - 1]);
        break;
      case "Enter":
      case " ":
        select(item);
        break;
      default:
        handled = false;
    }
    if (handled) e.preventDefault();
  });

  // Copy buttons: the server renders them hidden, so a browser with an older
  // script or stylesheet shows none; this script shows them once the page can
  // write to the clipboard, also in panels loaded later.
  // The text to copy is the JSON string in data-copy-value, which keeps line
  // breaks exactly as the directory sent them.
  if (navigator.clipboard && window.isSecureContext) {
    // A message set twice in a row is announced twice: clear, then set.
    var announce = function (text) {
      if (!status) return;
      setStatus("");
      statusTimer = setTimeout(function () {
        status.textContent = text;
      }, 50);
    };
    var showCopy = function (button, what, state) {
      clearTimeout(button.copyTimer);
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      if (state === "copied") {
        button.textContent = "Copied";
        button.setAttribute("aria-label", "Copied " + what);
        button.setAttribute("data-copied", "true");
      } else if (state === "failed") {
        button.textContent = "Copy failed: copy by hand";
        // The name starts with the visible text (WCAG 2.5.3 Label in Name).
        button.setAttribute("aria-label", "Copy failed: copy by hand. Select the text of " + what + " and copy it by hand.");
        button.setAttribute("data-failed", "true");
      } else {
        button.textContent = "Copy";
        button.setAttribute("aria-label", "Copy " + what);
        return;
      }
      button.copyTimer = setTimeout(function () {
        showCopy(button, what, "idle");
      }, state === "failed" ? 4000 : 2000);
    };
    var revealCopy = function () {
      var hiddenButtons = panel.querySelectorAll("[data-copy][hidden]");
      for (var b = 0; b < hiddenButtons.length; b++) hiddenButtons[b].removeAttribute("hidden");
    };
    revealCopy();
    new MutationObserver(revealCopy).observe(panel, { childList: true, subtree: true });
    root.setAttribute("data-copy-ready", "");
    panel.addEventListener("click", function (e) {
      var button = e.target.closest && e.target.closest("[data-copy]");
      if (!button) return;
      var what = button.getAttribute("data-copy-what");
      var text;
      try {
        text = JSON.parse(button.getAttribute("data-copy-value"));
      } catch (err) {
        text = null;
      }
      // A copy result is announced only if nothing else wrote the status line
      // since the click.
      var epoch = statusEpoch;
      var fail = function () {
        showCopy(button, what, "failed");
        if (epoch !== statusEpoch) return;
        announce("Could not copy " + what + ". Select the text and copy it by hand.");
      };
      if (typeof text !== "string") return fail();
      navigator.clipboard.writeText(text).then(function () {
        showCopy(button, what, "copied");
        if (epoch !== statusEpoch) return;
        announce("Copied " + what + ".");
      }, fail);
    });
  }

  if (form && results && searchURL) {
    form.hidden = false;
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var text = form.querySelector('[name="q"]').value.trim();
      var length = Array.from(text).length;
      if (length < 2 || length > 64) {
        setStatus("Enter 2 to 64 characters to search.");
        return;
      }
      var dn = form.querySelector("[data-directory-search-dn]").value;
      dropSearch();
      var token = searchToken;
      searchAbort = new AbortController();
      setStatus("Searching.");
      fetchHTML(searchURL + "?dn=" + encodeURIComponent(dn) + "&q=" + encodeURIComponent(text), { signal: searchAbort.signal })
        .then(function (html) {
          if (token !== searchToken) return;
          searchAbort = null;
          replaceChildren(results, parse(html, false).childNodes);
          var summary = results.querySelector("[data-dir-summary]");
          if (summary) setStatus(summary.textContent);
          results.focus();
        })
        .catch(function (err) {
          if (token !== searchToken || err.message === "signed out") return;
          searchAbort = null;
          var p = document.createElement("p");
          p.className = "dir-note";
          p.setAttribute("data-dir-state", "error");
          // The limit per user is no failure: the server's text says when to try again.
          p.textContent = err.status === 429 && err.fromServer ? err.message : "The search could not be run (" + err.message + ").";
          replaceChildren(results, [p]);
          setStatus(p.textContent);
        });
    });
  }

  // Saved searches: shown only when the server keeps them (the list answers
  // 503 when its store is off). Running one fills the search form and submits it.
  if (form && saved && savedURL) {
    var showSaved = function (html) {
      replaceChildren(saved, parse(html, false).childNodes);
      saved.hidden = false;
    };
    var focusName = function () {
      var name = saved.querySelector('[name="name"]');
      if (name) name.focus();
    };
    // One change at a time: while a save or delete is on its way the controls
    // that start another are disabled, so two answers cannot cross and restore
    // a list that is already out of date.
    var busy = false;
    var setBusy = function (on) {
      busy = on;
      var controls = saved.querySelectorAll('button[type="submit"], input[name="name"]');
      for (var c = 0; c < controls.length; c++) controls[c].disabled = on;
    };
    fetchHTML(savedURL).then(showSaved).catch(function () {});

    saved.addEventListener("submit", function (e) {
      var f = e.target;
      var kind = f.getAttribute && f.getAttribute("data-directory-saved-form");
      if (!kind) return;
      e.preventDefault();
      if (busy) return;
      var text = form.querySelector('[name="q"]').value.trim();
      if (kind === "save") {
        var textLength = Array.from(text).length;
        if (textLength < 2 || textLength > 64) {
          setStatus("Enter 2 to 64 characters in the search box to save it.");
          return;
        }
        // The browser counts UTF-16 units; the server counts code points.
        var nameField = f.querySelector('[name="name"]');
        var nameLength = Array.from(nameField.value.trim()).length;
        if (nameLength < 1 || nameLength > Number(nameField.getAttribute("data-name-max"))) {
          setStatus("Give the search a name of 1 to " + nameField.getAttribute("data-name-max") + " characters.");
          return;
        }
        f.querySelector("[data-directory-saved-dn]").value = form.querySelector("[data-directory-search-dn]").value;
        f.querySelector("[data-directory-saved-q]").value = text;
      }
      var done = kind === "save" ? "Search saved." : "Saved search deleted.";
      var body = new URLSearchParams(new FormData(f));
      setBusy(true);
      fetchHTML(f.getAttribute("action"), { method: "POST", body: body })
        .then(function (html) {
          setBusy(false);
          showSaved(html);
          setStatus(done);
          focusName();
        })
        .catch(function (err) {
          setBusy(false);
          if (err.message === "signed out") return;
          var again = f.querySelector('button[type="submit"]');
          if (again && again.isConnected) again.focus();
          setStatus(err.fromServer ? err.message : "The saved searches could not be changed (" + err.message + ").");
        });
    });

    saved.addEventListener("click", function (e) {
      var run = e.target.closest && e.target.closest("[data-saved-text]");
      if (!run) return;
      setSearchBase(run.getAttribute("data-saved-base"));
      form.querySelector('[name="q"]').value = run.getAttribute("data-saved-text");
      form.requestSubmit();
    });
  }

  // Sort and filter of the attribute list. Both work on the rows the server
  // rendered: the sort orders them by the text of data-attr-sort (the shown
  // name, lower case) and keeps the order of equal names; the filter hides the
  // rows whose name or label does not contain the text. The status line gets
  // the count after a short pause, not after every key.
  root.setAttribute("data-attrs-ready", "");

  var filterTimer = 0;

  function attrRows(table) {
    return Array.prototype.slice.call(table.querySelectorAll("tbody > tr"));
  }

  function announceAttrs(text) {
    setStatus(text);
  }

  function applyFilter(tools) {
    var scope = tools.parentNode;
    var table = scope.querySelector("[data-attrs-table]");
    var none = scope.querySelector("[data-attrs-none]");
    var text = tools.querySelector("[data-attrs-filter]").value.trim().toLowerCase();
    var rows = attrRows(table);
    var shownCount = 0;
    rows.forEach(function (row) {
      var match = text === "" || row.querySelector("th").textContent.toLowerCase().indexOf(text) >= 0;
      row.hidden = !match;
      if (match) shownCount++;
    });
    none.hidden = shownCount > 0;
    announceAttrs(text === "" ? "All " + rows.length + " attributes shown." : shownCount + " of " + rows.length + " attributes shown.");
  }

  panel.addEventListener("input", function (e) {
    var input = e.target.closest && e.target.closest("[data-attrs-filter]");
    if (!input) return;
    var tools = input.closest("[data-attrs-tools]");
    clearTimeout(filterTimer);
    filterTimer = setTimeout(function () {
      // The panel may have shown another entry since the key.
      if (!panel.contains(tools)) return;
      applyFilter(tools);
    }, 250);
  });

  panel.addEventListener("click", function (e) {
    var button = e.target.closest && e.target.closest("[data-attrs-sort]");
    if (!button) return;
    var table = button.closest("[data-attrs-tools]").parentNode.querySelector("[data-attrs-table]");
    var descending = button.getAttribute("data-sorted") !== "desc";
    var rows = attrRows(table);
    // Array.prototype.sort is stable, so equal names keep their order.
    rows.sort(function (a, b) {
      var x = a.getAttribute("data-attr-sort");
      var y = b.getAttribute("data-attr-sort");
      var order = x < y ? -1 : x > y ? 1 : 0;
      return descending ? -order : order;
    });
    var body = table.querySelector("tbody");
    rows.forEach(function (row) {
      body.appendChild(row);
    });
    button.setAttribute("data-sorted", descending ? "desc" : "asc");
    button.textContent = descending ? "Sort by name: Z to A" : "Sort by name: A to Z";
    announceAttrs("Attributes sorted by name, " + (descending ? "Z to A" : "A to Z") + ".");
  });

  // A deep link shows its entry in the panel; mark the base item when that
  // entry is the base so the tree and the panel agree.
  var shown = panel.querySelector("[data-dir-dn]");
  if (shown) {
    var items = tree.querySelectorAll('[role="treeitem"]');
    for (var i = 0; i < items.length; i++) {
      if (items[i].getAttribute("data-dn") === shown.getAttribute("data-dir-dn")) {
        items[i].setAttribute("aria-selected", "true");
        selected = items[i];
      }
    }
  }
})();
