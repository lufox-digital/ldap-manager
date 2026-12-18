/*
 * Comparison page (/compare): the "Show differences only" switch.
 *
 * The page renders every attribute row; a row whose two values are equal
 * carries data-compare-same. The switch hides those rows without a request
 * and keeps the choice in the address (diff=1), so a reload or a copied link
 * shows the same rows. Without this script the switch is a form: its Apply
 * button reloads the page with diff=1 and the server hides the rows.
 *
 * CSP-clean: external file, no inline script, no innerHTML.
 */
(function () {
  "use strict";

  function apply(toggle) {
    var table = document.querySelector("[data-compare-table]");
    if (!table) return;
    var rows = table.querySelectorAll("tr[data-compare-row]");
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {
      var hide = toggle.checked && rows[i].hasAttribute("data-compare-same");
      rows[i].hidden = hide;
      if (!hide) shown++;
    }

    var url = new URL(window.location.href);
    if (toggle.checked) {
      url.searchParams.set("diff", "1");
    } else {
      url.searchParams.delete("diff");
    }
    window.history.replaceState(null, "", url.pathname + url.search);

    // The live region is announced politely after the switch changes.
    var status = document.querySelector("[data-compare-status]");
    if (status) {
      status.textContent = toggle.checked
        ? "Showing " + shown + " of " + rows.length + " attributes: differences only."
        : "Showing all " + rows.length + " attributes.";
    }
  }

  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (t && t.matches && t.matches("input[data-compare-diff-only]")) apply(t);
  });
})();
