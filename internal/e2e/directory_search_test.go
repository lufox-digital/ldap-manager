//go:build e2e

package e2e

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDirectory_SearchBelowTheSelectedEntry searches with the keyboard only:
// the form is reachable, the answer is announced in the status line, the match
// is a link to its entry view, and the base follows the selected entry.
func TestDirectory_SearchBelowTheSelectedEntry(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	input := page.Locator("#dir-search-q")
	require.NoError(t, input.WaitFor())
	require.NoError(t, input.Focus())
	require.NoError(t, input.Fill("printer-01"))
	require.NoError(t, page.Keyboard().Press("Enter"))

	_, err := page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.includes('matches for')", nil)
	require.NoError(t, err, "the summary is announced")

	href, err := page.Locator("#directory-results a.dir-results__link").First().GetAttribute("href")
	require.NoError(t, err)
	require.Contains(t, href, "printer-01")

	requireNoAxeViolations(t, page, "/directory (search results)")

	// Selecting an entry moves the search base to it.
	root := treeItem(page, bootstrapBaseDN)
	require.NoError(t, root.Focus())
	require.NoError(t, page.Keyboard().Press("ArrowRight"))
	requireAttr(t, page, bootstrapBaseDN, "aria-expanded", "true")
	printers := treeItem(page, dirE2EPrinters)
	require.NoError(t, printers.WaitFor())
	require.NoError(t, printers.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))

	_, err = page.WaitForFunction("(dn) => document.querySelector('[data-directory-search-base]').textContent.endsWith(dn)", dirE2EPrinters)
	require.NoError(t, err, "the form names the selected entry")
}
