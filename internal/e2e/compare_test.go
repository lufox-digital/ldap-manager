//go:build e2e

package e2e

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireNoAxeViolations runs axe-core with the WCAG 2.2 AAA rule set the
// list pages are held to and fails on any violation.
func requireNoAxeViolations(t *testing.T, page playwright.Page, target string) {
	t.Helper()

	axePath, err := filepath.Abs("internal/e2e/testdata/axe.min.js")
	require.NoError(t, err, "resolve axe path")
	axeSrc, err := os.ReadFile(axePath)
	require.NoError(t, err, "read axe.min.js")

	// Injected through Evaluate, which bypasses the page's CSP.
	_, err = page.Evaluate(string(axeSrc))
	require.NoError(t, err, "inject axe")

	raw, err := page.Evaluate(`
		() => axe.run(document, {
			runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag2aaa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
			resultTypes: ['violations'],
		})
	`)
	require.NoError(t, err, "axe.run")

	b, err := json.Marshal(raw)
	require.NoError(t, err)

	var ar axeResult
	require.NoError(t, json.Unmarshal(b, &ar))

	if len(ar.Violations) > 0 {
		reportAxeViolations(t, target, ar.Violations)
	}
}

// selectFirstUsers ticks the first n user rows of /users with the keyboard
// and returns their DNs in selection order.
func selectFirstUsers(t *testing.T, page playwright.Page, n int) []string {
	t.Helper()

	checks := page.Locator("input[data-bulk]")

	var dns []string

	for i := range n {
		box := checks.Nth(i)
		require.NoError(t, box.Focus())
		require.NoError(t, page.Keyboard().Press("Space"))

		dn, err := box.GetAttribute("value")
		require.NoError(t, err)

		dns = append(dns, dn)
	}

	return dns
}

// TestCompare_SelectionBarOffersCompareForExactlyTwo selects users with the
// keyboard: the Compare link shows for exactly two, activates with Enter and
// opens the comparison of those two.
func TestCompare_SelectionBarOffersCompareForExactlyTwo(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	compare := page.Locator(".bulk-bar a[data-bulk-compare]")
	visible := func() bool {
		v, err := compare.IsVisible()
		require.NoError(t, err)

		return v
	}

	dns := selectFirstUsers(t, page, 1)
	assert.False(t, visible(), "one selected: no Compare")

	box := page.Locator("input[data-bulk]").Nth(1)
	require.NoError(t, box.Focus())
	require.NoError(t, page.Keyboard().Press("Space"))
	second, err := box.GetAttribute("value")
	require.NoError(t, err)
	dns = append(dns, second)
	assert.True(t, visible(), "two selected: Compare")

	third := page.Locator("input[data-bulk]").Nth(2)
	require.NoError(t, third.Focus())
	require.NoError(t, page.Keyboard().Press("Space"))
	assert.False(t, visible(), "three selected: no Compare")
	require.NoError(t, page.Keyboard().Press("Space"))
	assert.True(t, visible(), "back to two selected: Compare")

	require.NoError(t, compare.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	require.NoError(t, page.WaitForURL("**/compare?**"))

	u, err := url.Parse(page.URL())
	require.NoError(t, err)
	assert.Equal(t, "user", u.Query().Get("type"))
	assert.Equal(t, dns[0], u.Query().Get("a"))
	assert.Equal(t, dns[1], u.Query().Get("b"))

	h1, err := page.Locator("h1").TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Compare users", h1)
}

// TestCompare_UserPageToTable follows the other entry point with the
// keyboard: "Compare with…" on the user page, the choice of the second
// user, then the table, whose header cells and switch a screen reader reads.
func TestCompare_UserPageToTable(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	href, err := page.Locator(".list-row__link").First().GetAttribute("href")
	require.NoError(t, err)
	tp.Navigate(href)

	link := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Compare with…"})
	require.NoError(t, link.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	require.NoError(t, page.WaitForURL("**/compare?**"))

	// The picker: a labelled native select.
	choose := page.GetByLabel("Second user")
	require.NoError(t, choose.WaitFor())
	requireNoAxeViolations(t, page, "/compare (picker)")

	options, err := choose.Locator("option").AllTextContents()
	require.NoError(t, err)
	require.Greater(t, len(options), 1, "the directory holds a second user")

	_, err = choose.SelectOption(playwright.SelectOptionValues{Indexes: &[]int{1}})
	require.NoError(t, err)
	// Keyboard path: from the select, one Tab reaches the submit button and
	// Enter on it opens the comparison.
	require.NoError(t, choose.Focus())
	require.NoError(t, page.Keyboard().Press("Tab"))
	focused, err := page.Evaluate("document.activeElement.tagName + ':' + document.activeElement.textContent.trim()")
	require.NoError(t, err)
	require.Equal(t, "BUTTON:Compare", focused)
	require.NoError(t, page.Keyboard().Press("Enter"))
	require.NoError(t, page.Locator("table.compare-table").WaitFor())

	// A table with a caption, column and row header cells.
	headers, err := page.Locator("table.compare-table thead th[scope=col]").AllTextContents()
	require.NoError(t, err)
	require.Len(t, headers, 4)
	assert.Equal(t, "Attribute", headers[0])
	assert.Equal(t, "Result", headers[3])

	rowHeads, err := page.Locator("table.compare-table tbody th[scope=row]").Count()
	require.NoError(t, err)
	assert.Greater(t, rowHeads, 0)

	assert.NotEmpty(t, strings.TrimSpace(mustText(t, page.Locator("table.compare-table caption"))))
	headings, err := page.Locator("h1, h2, h3").AllTextContents()
	require.NoError(t, err)
	assert.Contains(t, headings, "Compare users")
	assert.Contains(t, headings, "Attributes")
	assert.Contains(t, headings, "Direct group memberships visible to you")

	requireNoAxeViolations(t, page, "/compare")
}

func mustText(t *testing.T, l playwright.Locator) string {
	t.Helper()

	s, err := l.TextContent()
	require.NoError(t, err)

	return s
}

// TestCompare_DifferencesOnlySwitch flips the switch with the keyboard: the
// rows with equal values disappear, the address keeps the choice and a
// polite live region says what is shown; flipping back shows every row.
func TestCompare_DifferencesOnlySwitch(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	dns := selectFirstUsers(t, page, 2)
	tp.Navigate("/compare?type=user&a=" + url.QueryEscape(dns[0]) + "&b=" + url.QueryEscape(dns[1]))

	toggle := page.GetByRole("switch", playwright.PageGetByRoleOptions{Name: "Show differences only"})
	require.NoError(t, toggle.WaitFor())

	rows := page.Locator("tr[data-compare-row]")
	all, err := rows.Count()
	require.NoError(t, err)
	same, err := page.Locator("tr[data-compare-row][data-compare-same]").Count()
	require.NoError(t, err)
	require.Greater(t, same, 0, "the seeded users share at least one empty attribute")
	require.Less(t, same, all, "the seeded users differ in name at least")

	shown := func() int {
		n, err := page.Locator("tr[data-compare-row]:visible").Count()
		require.NoError(t, err)

		return n
	}
	assert.Equal(t, all, shown())

	require.NoError(t, toggle.Focus())
	require.NoError(t, page.Keyboard().Press("Space"))
	assert.Equal(t, all-same, shown(), "equal rows hidden")
	assert.Contains(t, page.URL(), "diff=1")
	assert.Contains(t, mustText(t, page.Locator("[data-compare-status]")), "differences only")

	// The choice survives a reload: the server renders the rows hidden.
	_, err = page.Reload()
	require.NoError(t, err)
	checked, err := toggle.IsChecked()
	require.NoError(t, err)
	assert.True(t, checked)
	assert.Equal(t, all-same, shown())

	require.NoError(t, toggle.Focus())
	require.NoError(t, page.Keyboard().Press("Space"))
	assert.Equal(t, all, shown(), "every row again")
	assert.NotContains(t, page.URL(), "diff=1")
}
