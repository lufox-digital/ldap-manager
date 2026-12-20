//go:build e2e

package e2e

import (
	"strconv"
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func attributesPage(t *testing.T) (playwright.Page, func(string)) {
	t.Helper()

	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	t.Cleanup(tb.Close)

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory?dn=" + dirE2EPrinter)

	statusIs := func(text string) {
		t.Helper()

		_, err := page.WaitForFunction("(text) => document.querySelector('[data-directory-status]').textContent === text", text)
		require.NoError(t, err, "the status line says %q", text)
	}

	return page, statusIs
}

func shownNames(t *testing.T, page playwright.Page) []string {
	t.Helper()

	names, err := page.Locator("[data-attrs-table] tbody tr:not([hidden]) th").AllTextContents()
	require.NoError(t, err)

	return names
}

// TestDirectoryAttributes_LabelsSortAndFilterWithTheKeyboard shows the labels of
// the views file, sorts with the button, narrows the list by name or label and
// checks the announcements and axe.
func TestDirectoryAttributes_LabelsSortAndFilterWithTheKeyboard(t *testing.T) {
	page, statusIs := attributesPage(t)

	sortButton := page.Locator("[data-attrs-sort]")
	require.NoError(t, sortButton.WaitFor())

	// The labels replace the names and the attribute name stays under them;
	// the rows follow the shown text.
	names := shownNames(t, page)
	total := len(names)
	require.Greater(t, total, 5)
	assert.Contains(t, names[0], "Article number")
	assert.Contains(t, names[0], "serialNumber")
	assert.Equal(t, "cn", names[1])
	assert.Contains(t, names, "Remarks description", "label then attribute name")
	totalText := strconv.Itoa(total)

	requireNoAxeViolations(t, page, "/directory (attribute tools)")

	// Sort with the keyboard: Z to A, then back.
	require.NoError(t, sortButton.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	statusIs("Attributes sorted by name, Z to A.")

	text, err := sortButton.TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Sort by name: Z to A", text)

	names = shownNames(t, page)
	require.Len(t, names, total)
	assert.Equal(t, "subschemaSubentry", names[0])
	assert.Contains(t, names[total-1], "Article number")

	require.NoError(t, page.Keyboard().Press("Space"))
	statusIs("Attributes sorted by name, A to Z.")
	names = shownNames(t, page)
	assert.Contains(t, names[0], "Article number")

	// Filter by the shown name, by the attribute name, and with no match.
	filter := page.Locator("[data-attrs-filter]")
	require.NoError(t, filter.Focus())
	require.NoError(t, filter.Fill("REMARK"))
	statusIs("1 of " + totalText + " attributes shown.")
	assert.Len(t, shownNames(t, page), 1)

	require.NoError(t, filter.Fill("serialnumber"))
	_, err = page.WaitForFunction("() => [...document.querySelectorAll('[data-attrs-table] tbody tr:not([hidden]) th')].some(th => th.textContent.includes('Article number'))", nil)
	require.NoError(t, err)
	statusIs("1 of " + totalText + " attributes shown.")
	names = shownNames(t, page)
	require.Len(t, names, 1)
	assert.Contains(t, names[0], "Article number")

	require.NoError(t, filter.Fill("zzz"))
	statusIs("0 of " + totalText + " attributes shown.")
	visible, err := page.Locator("[data-attrs-none]").IsVisible()
	require.NoError(t, err)
	assert.True(t, visible, "the note says that nothing matches")
	requireNoAxeViolations(t, page, "/directory (no attribute matches)")

	require.NoError(t, filter.Fill(""))
	statusIs("All " + totalText + " attributes shown.")
	assert.Len(t, shownNames(t, page), total)

	none, err := page.Locator("[data-attrs-none]").IsVisible()
	require.NoError(t, err)
	assert.False(t, none)
}

// TestDirectoryAttributes_SortKeepsTheOrderOfEqualNames sorts rows that differ
// only in case: the order the server sent is kept in both directions.
func TestDirectoryAttributes_SortKeepsTheOrderOfEqualNames(t *testing.T) {
	page, _ := attributesPage(t)

	require.NoError(t, page.Locator("[data-attrs-sort]").WaitFor())

	_, err := page.Evaluate(`() => {
		const body = document.querySelector('[data-attrs-table] tbody');
		for (const id of ['first', 'second']) {
			const row = document.createElement('tr');
			row.setAttribute('data-attr-sort', 'same');
			const th = document.createElement('th');
			th.textContent = 'same ' + id;
			row.appendChild(th);
			body.appendChild(row);
		}
	}`)
	require.NoError(t, err)

	for range 2 {
		require.NoError(t, page.Locator("[data-attrs-sort]").Click())

		names, err := page.Locator("[data-attrs-table] tbody tr th").AllTextContents()
		require.NoError(t, err)

		first, second := -1, -1

		for i, n := range names {
			switch n {
			case "same first":
				first = i
			case "same second":
				second = i
			}
		}

		assert.Less(t, first, second, "equal names keep their order")
	}
}

// TestDirectoryAttributes_FilterCountDoesNotOutliveItsEntry selects another
// entry within the pause of the filter: the status line says which entry is
// shown and carries no count of the previous entry's attributes.
func TestDirectoryAttributes_FilterCountDoesNotOutliveItsEntry(t *testing.T) {
	page, _ := attributesPage(t)

	filter := page.Locator("[data-attrs-filter]")
	require.NoError(t, filter.WaitFor())
	require.NoError(t, filter.Fill("zzz"))

	root := treeItem(page, bootstrapBaseDN)
	require.NoError(t, root.WaitFor())
	require.NoError(t, root.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))

	_, err := page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.startsWith('Showing the attributes of')", nil)
	require.NoError(t, err)

	// Longer than the pause of the filter.
	_, err = page.Evaluate("() => new Promise((resolve) => setTimeout(resolve, 600))")
	require.NoError(t, err)

	text, err := page.Locator("[data-directory-status]").TextContent()
	require.NoError(t, err)
	assert.NotContains(t, text, "attributes shown", "the timer of the previous panel is cleared")
}
