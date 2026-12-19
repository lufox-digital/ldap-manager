/*
 * Drawer helpers: record recents on htmx swap, handle drawer-close click.
 *
 * All DOM access is CSP-safe (no inline handlers, no innerHTML with dynamic
 * strings). Entity metadata arrives via data-recent-* attributes set by the
 * drawer fragment template.
 */
(function () {
  "use strict";

  // htmx history stores HTML, so restored nodes need fresh listeners.
  var wiredControls = new WeakSet();

  function recordRecentFromHead(head) {
    if (!head) return;
    var type = head.getAttribute("data-recent-type");
    var dn = head.getAttribute("data-recent-dn");
    var cn = head.getAttribute("data-recent-cn");
    if (!type || !dn || !cn) return;
    if (typeof window.ldapManagerPushRecent === "function") {
      window.ldapManagerPushRecent({ type: type, dn: dn, cn: cn });
    }
  }

  // The element that loaded the drawer (a list-row link), so Escape inside
  // the drawer can hand focus back to it.
  var drawerOpener = null;

  // When htmx swaps the drawer target, read the freshly-inserted head and
  // move focus to the drawer heading. Without this, keyboard focus stays on
  // the row link and a keyboard user has to tab through every remaining
  // row to reach the drawer (WCAG 2.4.3).
  document.body.addEventListener("htmx:afterSwap", function (ev) {
    var target = ev.detail && ev.detail.target;
    if (!target || !target.classList || !target.classList.contains("drawer")) return;
    if (target.id === "drawer") recordRecentFromHead(target.querySelector("[data-recent-type]"));
    var opener = ev.detail.requestConfig && ev.detail.requestConfig.elt;
    if (!opener) return;
    if (document.body.contains(opener)) {
      // A list row loaded a new entry into the list page drawer.
      if (target.id !== "drawer" || target.contains(opener)) return;
      drawerOpener = opener;
      focusTitle(target);
      return;
    }
    // A control inside the drawer (an inline edit, a membership change)
    // caused the swap and is detached now, so focus would fall to <body>.
    // Put it on the heading of the updated entry, so keyboard and screen
    // reader users continue inside the drawer.
    focusTitle(target);
  });

  // An unlock swaps the whole security section and detaches the button that
  // was pressed. Put focus on the result, which names the outcome, so keyboard
  // and screen reader users hear it and do not fall back to <body>.
  document.body.addEventListener("htmx:afterSwap", function (ev) {
    var elt = ev.detail && ev.detail.requestConfig && ev.detail.requestConfig.elt;
    if (!elt || !elt.hasAttribute || !elt.hasAttribute("data-unlock-form")) return;
    var result = document.getElementById("account-unlock-result");
    if (result) result.focus();
  });

  // focusTitle focuses the entry heading of a drawer. The list drawer's h2
  // carries tabindex="-1"; the full-page h1 gets it on first use.
  function focusTitle(drawer) {
    var title = drawer.querySelector(".drawer__title");
    if (!title) return;
    if (!title.hasAttribute("tabindex")) title.setAttribute("tabindex", "-1");
    title.focus();
  }

  // The pivots bar is sticky at the bottom of the drawer. When focus lands
  // on a control the bar covers (the Delete button above it, say), scroll
  // the control clear of the bar, so the focused element is not hidden
  // (WCAG 2.4.11, 2.4.12). The bar's height depends on density and on
  // how many pivots an entry has, so this is measured, not a fixed
  // scroll-padding.
  document.addEventListener("focusin", function (ev) {
    var el = ev.target;
    if (!(el instanceof Element)) return;
    var drawer = el.closest(".drawer");
    if (!drawer) return;
    var bar = drawer.querySelector(".drawer__section--pivots");
    if (!bar || bar.contains(el)) return;
    var barTop = bar.getBoundingClientRect().top;
    var rect = el.getBoundingClientRect();
    var overlap = rect.bottom + 8 - barTop;
    if (overlap <= 0 || rect.top >= barTop + bar.offsetHeight) return;
    if (drawer.scrollHeight > drawer.clientHeight) {
      drawer.scrollBy({ top: overlap });
    } else {
      window.scrollBy({ top: overlap });
    }
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Escape" || ev.defaultPrevented) return;
    var drawer = document.getElementById("drawer");
    if (!drawer || !drawer.contains(document.activeElement)) return;
    if (drawerOpener && document.body.contains(drawerOpener)) {
      ev.preventDefault();
      drawerOpener.focus();
    }
  });

  // On full-page detail view, also record on load.
  var head = document.querySelector(".drawer--full [data-recent-type]");
  if (head) recordRecentFromHead(head);

  // Datalist combobox helper: the drawer "Add to group" / "Add user"
  // forms pair a text input (user types a CN) with a hidden input
  // (the backend wants a DN). The <option> elements in the datalist
  // carry the DN in a data-dn attribute; when the user picks or types
  // a match, mirror that DN into the hidden input so the form POSTs
  // correctly. Works purely on standards-track DOM APIs — no extra
  // framework, CSP-safe.
  function syncDatalistForm(input) {
    if (wiredControls.has(input)) return;
    var form = input.closest("form");
    if (!form) return;
    var hidden = form.querySelector("[data-drawer-datalist-value]");
    if (!hidden) return;
    var listId = input.getAttribute("list");
    if (!listId) return;
    var list = document.getElementById(listId);
    if (!list) return;

    function resolve() {
      var v = input.value;
      if (!v) { hidden.value = ""; return; }
      var opts = list.querySelectorAll("option");
      for (var i = 0; i < opts.length; i++) {
        if (opts[i].value === v) {
          hidden.value = opts[i].getAttribute("data-dn") || "";
          return;
        }
      }
      // No CN match — clear the hidden DN so the backend doesn't
      // receive a stale value from a previous pick.
      hidden.value = "";
    }

    input.addEventListener("input", resolve);
    input.addEventListener("change", resolve);
    // Capture phase, so this runs before htmx's own submit listener on
    // the form: htmx sends its request whether or not the event was
    // default-prevented, so only stopping the event keeps it from
    // posting an empty DN.
    form.addEventListener("submit", function (ev) {
      resolve();
      if (!hidden.value) {
        // No valid pick — prevent a useless POST and re-focus the
        // input so the operator can correct the typo.
        ev.preventDefault();
        ev.stopImmediatePropagation();
        input.focus();
        input.setAttribute("aria-invalid", "true");
      } else {
        input.removeAttribute("aria-invalid");
      }
    }, true);
    wiredControls.add(input);
  }

  function wireDatalistForms(root) {
    if (!root || !root.querySelectorAll) return;
    var inputs = root.querySelectorAll("[data-drawer-datalist-input]");
    for (var i = 0; i < inputs.length; i++) syncDatalistForm(inputs[i]);
  }

  // Keep the full list available until the search and disclosure are ready.
  function wireGroupMemberships(root) {
    var button = root.querySelector("[data-group-preview]");
    if (!button || wiredControls.has(button)) return;
    var list = document.getElementById(button.getAttribute("aria-controls"));
    if (!list) return;
    var search = list.parentElement.querySelector("[data-group-search]");
    var input = search.querySelector("input");
    var count = search.querySelector('[role="status"]');
    var rows = Array.from(list.children);
    var previewSize = Number(button.dataset.groupPreview);
    var showMoreLabel = "Show more groups (" + (rows.length - previewSize) + ")";
    var expanded = button.getAttribute("aria-expanded") === "true";

    function updateList() {
      var query = input.value.trim().toLowerCase();
      var visible = 0;
      rows.forEach(function (row, index) {
        var matches = query
          ? row.querySelector("a").textContent.toLowerCase().includes(query)
          : expanded || index < previewSize;
        row.hidden = !matches;
        if (matches) visible++;
      });
      count.textContent = query ? visible + " of " + rows.length + " groups" : "";
      button.hidden = Boolean(query);
      button.setAttribute("aria-expanded", String(expanded));
      button.textContent = expanded ? "Show fewer groups" : showMoreLabel;
    }

    input.addEventListener("input", updateList);
    button.addEventListener("click", function () {
      expanded = !expanded;
      updateList();
      // The new links precede the button in tab order.
      if (expanded) rows[previewSize].querySelector("a").focus();
    });
    updateList();
    search.hidden = false;
    wiredControls.add(button);
  }

  function wireDrawerControls(root) {
    wireDatalistForms(root);
    wireGroupMemberships(root);
  }

  wireDrawerControls(document);

  // Wire up newly inserted drawer controls after an htmx swap.
  document.body.addEventListener("htmx:afterSwap", function (ev) {
    var target = ev.detail && ev.detail.target;
    if (target) wireDrawerControls(target);
  });

  document.body.addEventListener("htmx:historyRestore", function () {
    wireDrawerControls(document);
  });

  // Any form carrying `data-confirm="Prompt text"` gets a native
  // confirm() on submit — cancel aborts the submit. Used by the
  // destructive detail-view actions (Disable / Delete) so an
  // accidental click doesn't silently fire a state change.
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form || !form.hasAttribute || !form.hasAttribute("data-confirm")) return;
    var prompt = form.getAttribute("data-confirm");
    if (!prompt) return;
    if (!window.confirm(prompt)) {
      ev.preventDefault();
      if (ev.stopPropagation) ev.stopPropagation();
    }
  }, true);
})();
