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

// TestDirectoryViews_ManyLongLinksWrapInsteadOfOverflowing fills the secondary
// navigation with the most links the file allows, each with the longest label,
// at 1024 px: the links wrap onto further rows and the page does not scroll
// sideways.
func TestDirectoryViews_ManyLongLinksWrapInsteadOfOverflowing(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1024, 800))
	tp.Navigate("/directory")

	require.NoError(t, page.Locator(".topnav-secondary__links").WaitFor())

	got, err := page.Evaluate(`() => {
		const links = document.querySelector('.topnav-secondary__links');
		const template = links.querySelector('.topnav-secondary__link');
		links.replaceChildren();
		for (let i = 0; i < 12; i++) {
			const link = template.cloneNode(true);
			link.textContent = String(i).padStart(2, '0') + ' '.repeat(0) + 'x'.repeat(38);
			links.appendChild(link);
		}
		const box = links.getBoundingClientRect();
		const outside = [...links.children].filter((l) => {
			const r = l.getBoundingClientRect();
			return r.left < box.left - 1 || r.right > box.right + 1;
		}).length;
		const rows = new Set([...links.children].map((l) => Math.round(l.getBoundingClientRect().top))).size;
		return {
			sideways: document.documentElement.scrollWidth - document.documentElement.clientWidth,
			outside,
			rows,
			length: links.children[0].textContent.length,
		};
	}`)
	require.NoError(t, err)

	result, ok := got.(map[string]interface{})
	require.True(t, ok)
	assert.EqualValues(t, 40, result["length"])
	assert.EqualValues(t, 0, result["sideways"], "no sideways scrolling at 1024 px")
	assert.EqualValues(t, 0, result["outside"], "every link lies inside the navigation row")
	assert.Greater(t, result["rows"], 1, "the links wrap onto more than one row")
}
