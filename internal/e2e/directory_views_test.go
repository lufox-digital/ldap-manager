//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDirectoryViews_NavigationEntryOpensTheTable follows the navigation entry
// of the views file with the keyboard, reads the table the filter selects and
// follows the link of a row to the entry in the browser.
func TestDirectoryViews_NavigationEntryOpensTheTable(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	entry := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Printers", Exact: playwright.Bool(true)})
	require.NoError(t, entry.WaitFor())

	require.NoError(t, entry.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	require.NoError(t, page.WaitForURL("**/directory/views/printers"))

	heading, err := page.Locator("h1").TextContent()
	require.NoError(t, err)
	assert.Contains(t, heading, "Printers")

	headers, err := page.Locator("table thead th").AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{"Entry", "cn", "Notes"}, headers)

	row := page.Locator("table tbody tr", playwright.PageLocatorOptions{HasText: "printer-01"})
	require.NoError(t, row.WaitFor())

	text, err := row.TextContent()
	require.NoError(t, err)
	assert.Contains(t, text, "Laser printer, first floor")

	class, err := entry.GetAttribute("class")
	require.NoError(t, err)
	assert.Contains(t, class, "topnav-secondary__link--active", "the navigation marks the open view")

	requireNoAxeViolations(t, page, "/directory/views/printers")

	require.NoError(t, row.GetByRole("link").First().Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	require.NoError(t, page.WaitForURL("**/directory?dn=*"))
	assert.Contains(t, page.URL(), "printer-01")
}
