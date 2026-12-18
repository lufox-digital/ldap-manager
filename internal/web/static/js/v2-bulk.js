/*
 * Bulk-select toolbar for the V2 list pages (Phase 3 + 4).
 *
 * Wires up:
 *   - data-bulk checkboxes → maintain a Set of selected DNs.
 *   - Floating .bulk-bar → shows count + scope-appropriate action buttons.
 *   - Actions per scope:
 *       users:     Export, Compare (exactly two selected), Add to group…,
 *                  Remove from group…, Disable, Delete, Cancel
 *       groups:    Export, Add members…, Delete, Cancel
 *       computers: Export, Disable, Delete, Cancel
 *     The write actions only when the list template sets
 *     `data-bulk-writes` on <main> (not in read-only mode), Disable only
 *     on Active Directory, where it also sets `data-bulk-disable` (issue
 *     #796). Export only when it sets `data-bulk-export` to the server's
 *     request body limit (issue #755).
 *   - The "Export CSV" link of the list header ([data-export-link]) and its
 *     format and column picker ([data-export-options]): keeps the href
 *     current with the typed text filter as "q", the chosen format and
 *     the chosen columns, so the file holds the rows the list shows.
 *
 * The scope comes from `[data-bulk-scope]` on <main> (emitted by the list
 * templates). If no scope is declared we fall back to "users".
 *
 * CSP-clean: no inline scripts, no innerHTML with dynamic strings. All DOM
 * construction uses createElement + textContent so arbitrary DNs can never
 * smuggle markup in.
 */
(function () {
  "use strict";

  var selected = new Set();
  var bar = null;
  var scope = null; // detected lazily, first time updateBar() runs

  // Per-scope action tables. Each entry is { label, onClick, dangerous }.
  // dangerous → rendered with the cancel-button color + a confirm() prompt.
  function detectScope() {
    var m = document.querySelector("main[data-bulk-scope]");
    if (m) return m.getAttribute("data-bulk-scope");
    return "users";
  }

  function entityNoun(s) {
    if (s === "groups") return "group";
    if (s === "computers") return "computer";
    return "user";
  }

  // Disable exists only on Active Directory; the server refuses it on
  // any other directory, so the bar does not offer it there.
  function disableAvailable() {
    return document.querySelector("main[data-bulk-disable]") !== null;
  }

  // Write actions exist only while the server allows directory writes;
  // in read-only mode the template leaves data-bulk-writes out.
  function writesAvailable() {
    return document.querySelector("main[data-bulk-writes]") !== null;
  }

  // exportLimit is the server's request body limit from data-bulk-export,
  // or 0 when the export is turned off.
  function exportLimit() {
    var m = document.querySelector("main[data-bulk-export]");
    if (!m) return 0;
    var n = parseInt(m.getAttribute("data-bulk-export"), 10);
    return n > 0 ? n : 0;
  }

  function buildActions(currentScope) {
    var actions = [];
    if (exportLimit() > 0) {
      actions.push({ label: "Export selected", onClick: exportSelection, danger: false, exportAction: true });
    }
    if (writesAvailable()) {
      actions = actions.concat(buildWriteActions(currentScope));
    }
    return actions;
  }

  function buildWriteActions(currentScope) {
    if (currentScope === "groups") {
      return [
        { label: "Add members\u2026", onClick: openAddMembers, danger: false },
        { label: "Delete groups", onClick: openDeleteGroups, danger: true },
      ];
    }
    var actions;
    if (currentScope === "computers") {
      actions = [];
      if (disableAvailable()) {
        actions.push({ label: "Disable", onClick: openDisableComputers, danger: true });
      }
      actions.push({ label: "Delete", onClick: openDeleteComputers, danger: true });
      return actions;
    }
    actions = [
      { label: "Add to group\u2026", onClick: openAddToGroup, danger: false },
      { label: "Remove from group\u2026", onClick: openRemoveFromGroup, danger: false },
    ];
    if (disableAvailable()) {
      actions.push({ label: "Disable", onClick: openDisableUsers, danger: true });
    }
    actions.push({ label: "Delete", onClick: openDeleteUsers, danger: true });
    return actions;
  }

  function ensureBar() {
    if (bar) return bar;

    scope = detectScope();

    bar = document.createElement("div");
    bar.className = "bulk-bar";
    bar.setAttribute("role", "region");
    bar.setAttribute("aria-label", "Bulk actions");
    bar.hidden = true;

    var count = document.createElement("span");
    count.className = "bulk-bar__count";
    bar.appendChild(count);

    var actions = buildActions(scope);
    for (var i = 0; i < actions.length; i++) {
      var def = actions[i];
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = def.danger
        ? "bulk-bar__cancel bulk-bar__action"
        : "bulk-bar__action";
      btn.textContent = def.label;
      btn.addEventListener("click", def.onClick);
      if (def.exportAction) {
        btn.setAttribute("data-bulk-export-action", "");
        btn.setAttribute("aria-describedby", "bulk-bar-status");
      }
      bar.appendChild(btn);
    }

    if (scope === "users") {
      // A link, not a button: it only navigates, to /compare, and works
      // with a middle click. It shows while exactly two users are selected.
      var compare = document.createElement("a");
      compare.className = "bulk-bar__action";
      compare.textContent = "Compare";
      compare.setAttribute("data-bulk-compare", "");
      compare.hidden = true;
      bar.appendChild(compare);
    }

    var cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "bulk-bar__cancel";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", clearSelection);
    bar.appendChild(cancelBtn);

    // Live region for the export's outcome and for the too-large notice.
    var status = document.createElement("span");
    status.id = "bulk-bar-status";
    status.className = "bulk-bar__status";
    status.setAttribute("role", "status");
    bar.appendChild(status);

    document.body.appendChild(bar);
    if (typeof ResizeObserver !== "undefined") {
      new ResizeObserver(reserveBarSpace).observe(bar);
    }

    return bar;
  }

  // The bar is fixed over the bottom of the page and wraps onto several
  // rows on a narrow screen. The lists scroll inside .list-rows, which
  // pads its end by --bulk-bar-space so the last rows stay reachable
  // above the bar. A ResizeObserver on the bar (see ensureBar) keeps the
  // value current when the viewport, density, theme or fonts change its
  // height.
  function reserveBarSpace() {
    if (!bar) return;
    var h = bar.hidden ? 0 : bar.offsetHeight;
    document.documentElement.style.setProperty(
      "--bulk-bar-space",
      h ? "calc(" + h + "px + 1.5rem)" : "0px"
    );
  }

  function updateBar() {
    ensureBar();
    var n = selected.size;
    bar.hidden = n === 0;
    var countEl = bar.querySelector(".bulk-bar__count");
    if (countEl) {
      var noun = entityNoun(scope);
      countEl.textContent =
        n + " " + (n === 1 ? noun : noun + "s") + " selected";
    }
    syncExportAction();
    syncCompareLink();
    reserveBarSpace();
  }

  // syncCompareLink points the Compare link at the two selected users and
  // shows it only while exactly two are selected.
  function syncCompareLink() {
    var link = bar ? bar.querySelector("[data-bulk-compare]") : null;
    if (!link) return;
    if (selected.size !== 2) {
      link.hidden = true;
      link.removeAttribute("href");
      return;
    }
    var dns = Array.from(selected);
    link.href =
      "/compare?type=user&a=" + encodeURIComponent(dns[0]) +
      "&b=" + encodeURIComponent(dns[1]);
    link.hidden = false;
  }

  // ─── export ─────────────────────────────────────────────────────────

  function setStatus(text) {
    var el = bar ? bar.querySelector(".bulk-bar__status") : null;
    if (el) el.textContent = text;
  }

  // Media types of the export formats; a response must carry the one of
  // the format asked for.
  var EXPORT_TYPES = { csv: "text/csv", json: "application/json", ldif: "text/x-ldif" };

  // exportChoice reads the export picker of the list header
  // ([data-export-options]): the format, and the chosen column keys as
  // the columns parameter. columns is "" while every column is checked,
  // which is the server's default.
  function exportChoice() {
    var picker = document.querySelector("[data-export-options]");
    var choice = { format: "csv", columns: "" };
    if (!picker) return choice;
    // The format comes from this fixed list, never from the DOM value
    // itself, because it becomes part of the link's path.
    var f = picker.querySelector("input[data-export-format]:checked");
    var value = f ? f.value : "";
    if (value === "json") choice.format = "json";
    else if (value === "ldif") choice.format = "ldif";
    var boxes = picker.querySelectorAll("input[data-export-column]");
    var keys = [];
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].checked) keys.push(boxes[i].value);
    }
    if (keys.length < boxes.length) choice.columns = keys.join(",");
    return choice;
  }

  // exportBody is the form body of the selection export: the CSRF token,
  // the chosen columns and one target_dn per selected DN.
  function exportBody() {
    var body = new URLSearchParams();
    var main = document.querySelector("main[data-bulk-scope]");
    var csrf = main ? main.getAttribute("data-csrf") : null;
    if (csrf) body.append("csrf_token", csrf);
    var columns = exportChoice().columns;
    if (columns) body.append("columns", columns);
    selected.forEach(function (dn) {
      body.append("target_dn", dn);
    });
    return body;
  }

  // syncExportAction disables Export while the selection does not fit the
  // server's request body limit and says why. URLSearchParams encodes to
  // ASCII, so the string length is the byte count the server sees.
  function syncExportAction() {
    var btn = bar ? bar.querySelector("[data-bulk-export-action]") : null;
    if (!btn) return;
    var limit = exportLimit();
    var tooLarge = selected.size > 0 && exportBody().toString().length > limit;
    btn.disabled = tooLarge;
    if (tooLarge) {
      setStatus(
        "Too many entries selected to export. Use \u201cExport " + exportChoice().format.toUpperCase() +
          "\u201d at the top of the page to export the filtered list instead."
      );
    } else {
      setStatus("");
    }
  }

  // exportSelection posts the selection and saves the answer as a file.
  // It reports how many selected entries the server left out: entries
  // that are gone or that the signed-in account may not read.
  function exportSelection() {
    if (selected.size === 0) return;
    var noun = entityNoun(scope);
    // The selection can change while the request is pending; the status
    // counts the entries that were sent.
    var sent = selected.size;
    var format = exportChoice().format;
    setStatus("Exporting\u2026");
    fetch("/export/" + scope + "." + format, {
      method: "POST",
      body: exportBody(),
      credentials: "same-origin",
      headers: { Accept: EXPORT_TYPES[format] },
    })
      .then(function (res) {
        var type = res.headers.get("Content-Type") || "";
        if (res.status === 422) {
          // Over EXPORT_MAX_ENTRIES: the server says why, in plain text.
          return res.text().then(function (text) {
            var refused = new Error(text);
            refused.refused = true;
            throw refused;
          });
        }
        if (!res.ok || type.indexOf(EXPORT_TYPES[format]) !== 0) {
          throw new Error("HTTP " + res.status);
        }
        var omitted = parseInt(res.headers.get("X-Export-Omitted") || "0", 10) || 0;
        var skipped = parseInt(res.headers.get("X-Export-Skipped") || "0", 10) || 0;
        return res.blob().then(function (blob) {
          return { blob: blob, omitted: omitted, skipped: skipped };
        });
      })
      .then(function (r) {
        var url = URL.createObjectURL(r.blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = scope + "." + format;
        a.hidden = true;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () {
          URL.revokeObjectURL(url);
        }, 1000);
        var exported = sent - r.omitted - r.skipped;
        var msg =
          "Exported " + exported + " " + (exported === 1 ? noun : noun + "s") + ".";
        if (r.omitted > 0) {
          msg +=
            " " + r.omitted + " selected " + (r.omitted === 1 ? "entry was" : "entries were") +
            " left out: " + (r.omitted === 1 ? "it no longer exists" : "they no longer exist") +
            " or your account may not read " + (r.omitted === 1 ? "it" : "them") + ".";
        }
        if (r.skipped > 0) {
          msg +=
            " " + r.skipped + " selected " + (r.skipped === 1 ? "entry" : "entries") +
            " had no value in the chosen columns and " + (r.skipped === 1 ? "is" : "are") +
            " not in the file.";
        }
        setStatus(msg);
      })
      .catch(function (err) {
        if (err.refused) {
          setStatus(err.message);
          return;
        }
        setStatus("Export failed (" + err.message + "). Reload the page and try again.");
      });
  }

  // The filter export link carries the list's filters in its href, the
  // typed text filter as "q", and the picker's format (the extension)
  // and columns. The href follows the filter input and the picker on
  // every change, so a middle click, "Open in new tab", "Copy link" and
  // dragging get the same file as a click. Escape clears the input
  // without an input event (v2-search-filter.js), so keydown is watched
  // too; this listener runs after the input's own one.
  function syncExportLinks() {
    var input = document.querySelector("[data-search-input]");
    var q = input ? input.value.trim() : "";
    var choice = exportChoice();
    var links = document.querySelectorAll("a[data-export-link]");
    for (var i = 0; i < links.length; i++) {
      var url = new URL(links[i].href, window.location.href);
      url.pathname = url.pathname.replace(/\.(csv|json|ldif)$/, "." + choice.format);
      if (q) {
        url.searchParams.set("q", q);
      } else {
        url.searchParams.delete("q");
      }
      if (choice.columns) {
        url.searchParams.set("columns", choice.columns);
      } else {
        url.searchParams.delete("columns");
      }
      links[i].href = url.pathname + url.search;
      links[i].textContent = "Export " + choice.format.toUpperCase();
    }
  }

  // onExportChoice follows a change in the picker. The last checked
  // column cannot be unchecked: a file without columns has no use.
  function onExportChoice(ev) {
    var t = ev.target;
    if (!t || !t.matches || !t.matches("input[data-export-format], input[data-export-column]")) return;
    if (t.matches("input[data-export-column]") && !t.checked &&
        !document.querySelector("input[data-export-column]:checked")) {
      t.checked = true;
    }
    syncExportLinks();
    syncExportAction();
  }

  function onSearchInput(ev) {
    if (!ev.target || !ev.target.matches || !ev.target.matches("[data-search-input]")) return;
    if (ev.type === "keydown" && ev.key !== "Escape") return;
    syncExportLinks();
  }

  // Escape closes the open picker and puts focus back on its summary.
  function onExportPickerKey(ev) {
    if (ev.key !== "Escape" || !ev.target || !ev.target.closest) return;
    var picker = ev.target.closest("[data-export-options][open]");
    if (!picker) return;
    picker.removeAttribute("open");
    var summary = picker.querySelector("summary");
    if (summary) summary.focus();
  }

  // fitExportPanel limits the open picker's panel to the space below it.
  // The list shell does not scroll the page (overflow: hidden on html and
  // body), so a panel taller than that space scrolls on its own instead.
  function fitExportPanel() {
    var pickers = document.querySelectorAll("[data-export-options][open]");
    for (var i = 0; i < pickers.length; i++) {
      var panel = pickers[i].querySelector(".list-page__export-panel");
      if (!panel) continue;
      var room = window.innerHeight - panel.getBoundingClientRect().top - 8;
      panel.style.maxHeight = Math.max(room, 96) + "px";
    }
  }

  document.addEventListener("toggle", fitExportPanel, true);
  window.addEventListener("resize", fitExportPanel);
  document.addEventListener("change", onExportChoice);
  document.addEventListener("keydown", onExportPickerKey);
  document.addEventListener("input", onSearchInput);
  document.addEventListener("keydown", onSearchInput);
  document.addEventListener("DOMContentLoaded", syncExportLinks);

  function clearSelection() {
    selected.clear();
    var checks = document.querySelectorAll("[data-bulk]");
    for (var i = 0; i < checks.length; i++) {
      checks[i].checked = false;
    }
    updateBar();
  }

  // submitForm constructs a POST form with the CSRF token, `target_dn[]`
  // + any extra hidden fields and submits it. Used by every scope's
  // handler. The token comes from the `data-csrf` attribute on
  // `main[data-bulk-scope]` (issue #652 — without it every bulk POST
  // died in the CSRF middleware with a 403).
  function submitForm(action, extras) {
    if (selected.size === 0) return;

    var form = document.createElement("form");
    form.method = "post";
    form.action = action;
    form.style.display = "none";

    var main = document.querySelector("main[data-bulk-scope]");
    var csrf = main ? main.getAttribute("data-csrf") : null;
    if (csrf) {
      var tokenInput = document.createElement("input");
      tokenInput.type = "hidden";
      tokenInput.name = "csrf_token";
      tokenInput.value = csrf;
      form.appendChild(tokenInput);
    } else {
      // Submitting anyway reproduces the #652 403 — make the cause
      // visible instead of silent so a regression is diagnosable.
      console.error(
        "bulk toolbar: no CSRF token on main[data-bulk-scope]; POST will be rejected"
      );
    }

    if (extras) {
      for (var name in extras) {
        if (!Object.prototype.hasOwnProperty.call(extras, name)) continue;
        var input = document.createElement("input");
        input.type = "hidden";
        input.name = name;
        input.value = extras[name];
        form.appendChild(input);
      }
    }

    selected.forEach(function (dn) {
      var i = document.createElement("input");
      i.type = "hidden";
      i.name = "target_dn";
      i.value = dn;
      form.appendChild(i);
    });

    document.body.appendChild(form);
    form.submit();
  }

  // ─── users actions ──────────────────────────────────────────────────

  function openAddToGroup() {
    if (selected.size === 0) return;

    var g = window.prompt(
      "Group DN to add the selected users to:\n" +
        "(e.g. cn=admins,ou=groups,dc=example,dc=com)"
    );
    if (g === null) return;
    g = g.trim();
    if (g === "") return;

    submitForm("/users/bulk?action=add-to-group", { group_dn: g });
  }

  function openRemoveFromGroup() {
    if (selected.size === 0) return;

    var g = window.prompt(
      "Group DN to remove the selected users from:\n" +
        "(e.g. cn=admins,ou=groups,dc=example,dc=com)"
    );
    if (g === null) return;
    g = g.trim();
    if (g === "") return;

    submitForm("/users/bulk?action=remove-from-group", { group_dn: g });
  }

  function openDisableUsers() {
    if (selected.size === 0) return;

    // Disable flips the AD userAccountControl ACCOUNTDISABLE bit (0x2)
    // via simple-ldap-go's DisableUserContext. The bar offers it only on
    // Active Directory (see disableAvailable).
    if (
      !window.confirm(
        "Disable " +
          selected.size +
          " user(s)? Accounts can be re-enabled later."
      )
    )
      return;

    submitForm("/users/bulk?action=disable", null);
  }

  function openDeleteUsers() {
    if (selected.size === 0) return;

    if (
      !window.confirm(
        "Delete " +
          selected.size +
          " user(s)? This cannot be undone."
      )
    )
      return;

    submitForm("/users/bulk?action=delete", null);
  }

  // ─── groups actions ─────────────────────────────────────────────────

  function openAddMembers() {
    if (selected.size === 0) return;

    var u = window.prompt(
      "User DN to add as a member to the selected groups:\n" +
        "(e.g. cn=alice,ou=users,dc=example,dc=com)"
    );
    if (u === null) return;
    u = u.trim();
    if (u === "") return;

    submitForm("/groups/bulk?action=add-members", { user_dn: u });
  }

  function openDeleteGroups() {
    if (selected.size === 0) return;

    if (
      !window.confirm(
        "Delete " +
          selected.size +
          " group(s)? This cannot be undone."
      )
    )
      return;

    submitForm("/groups/bulk?action=delete", null);
  }

  // ─── computers actions ──────────────────────────────────────────────

  function openDisableComputers() {
    if (selected.size === 0) return;

    // Offered only on Active Directory, like openDisableUsers.
    if (!window.confirm("Disable " + selected.size + " computer(s)?"))
      return;

    submitForm("/computers/bulk?action=disable", null);
  }

  function openDeleteComputers() {
    if (selected.size === 0) return;

    if (
      !window.confirm(
        "Delete " +
          selected.size +
          " computer(s)? This cannot be undone."
      )
    )
      return;

    submitForm("/computers/bulk?action=delete", null);
  }

  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (!t || !t.hasAttribute) return;

    // Per-row checkbox
    if (t.hasAttribute("data-bulk")) {
      if (t.checked) {
        selected.add(t.value);
      } else {
        selected.delete(t.value);
      }
      updateBar();
      syncSelectAll();
      return;
    }

    // Select-all-visible master checkbox. Walks the list rows and
    // toggles every data-bulk checkbox whose row isn't `hidden` by
    // the free-text filter. This lets an operator narrow the list
    // with the search input, click the master, and bulk-act on the
    // filtered subset.
    if (t.hasAttribute("data-select-all-visible")) {
      var checks = document.querySelectorAll("[data-bulk]");
      for (var i = 0; i < checks.length; i++) {
        var ck = checks[i];
        var row = ck.closest("[data-search-item]") || ck.closest(".list-row");
        if (row && row.hidden) continue;
        ck.checked = t.checked;
        if (t.checked) {
          selected.add(ck.value);
        } else {
          selected.delete(ck.value);
        }
      }
      updateBar();
    }
  });

  // syncSelectAll flips the master checkbox between empty /
  // indeterminate / all depending on the current selection over the
  // visible rows.
  function syncSelectAll() {
    var master = document.querySelector("[data-select-all-visible]");
    if (!master) return;
    var checks = document.querySelectorAll("[data-bulk]");
    var visible = 0;
    var checked = 0;
    for (var i = 0; i < checks.length; i++) {
      var ck = checks[i];
      var row = ck.closest("[data-search-item]") || ck.closest(".list-row");
      if (row && row.hidden) continue;
      visible++;
      if (ck.checked) checked++;
    }
    master.indeterminate = checked > 0 && checked < visible;
    master.checked = visible > 0 && checked === visible;
  }

  // Re-sync the master whenever the filter hides or reveals rows.
  // v2-search-filter.js flips `hidden` directly; observe the list so
  // we don't couple the two modules.
  document.addEventListener("DOMContentLoaded", function () {
    var list = document.querySelector("[data-search-list]");
    if (!list || typeof MutationObserver === "undefined") return;
    new MutationObserver(syncSelectAll).observe(list, {
      subtree: true,
      attributes: true,
      attributeFilter: ["hidden"],
    });
  });
})();
