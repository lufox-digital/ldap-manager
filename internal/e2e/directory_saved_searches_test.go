//go:build e2e

package e2e

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const savedE2EName = "e2e printer search"

// TestDirectory_SavedSearchesSaveRunAndDelete saves a search under a name, finds
// it again after a reload, runs it from the list and deletes it, announcing each
// step in the status line, and runs axe with the list on the page.
func TestDirectory_SavedSearchesSaveRunAndDelete(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	statusHas := func(text string) {
		t.Helper()

		_, err := page.WaitForFunction("(text) => document.querySelector('[data-directory-status]').textContent.includes(text)", text)
		require.NoError(t, err, "the status line says %q", text)
	}

	name := page.Locator("#dir-saved-name")
	require.NoError(t, name.WaitFor())

	// A clean slate: an earlier run may have left the search behind.
	if n, err := page.Locator(".dir-saved__run").Count(); err == nil && n > 0 {
		for i := 0; i < n; i++ {
			require.NoError(t, page.Locator(".dir-saved__delete").First().Click())
			statusHas("Saved search deleted.")
		}
	}

	input := page.Locator("#dir-search-q")
	require.NoError(t, input.Fill("printer-01"))
	require.NoError(t, name.Fill(savedE2EName))
	require.NoError(t, name.Press("Enter"))
	statusHas("Search saved.")

	saved := page.Locator(".dir-saved__run")
	require.NoError(t, saved.First().WaitFor())
	text, err := saved.First().TextContent()
	require.NoError(t, err)
	require.Contains(t, text, savedE2EName)

	requireNoAxeViolations(t, page, "/directory (saved searches)")

	// The search is still there after a reload, and running it fills the box.
	tp.Navigate("/directory")
	saved = page.Locator(".dir-saved__run")
	require.NoError(t, saved.First().WaitFor())
	require.NoError(t, input.Fill(""))
	require.NoError(t, saved.First().Click())
	statusHas("matches for")

	value, err := input.InputValue()
	require.NoError(t, err)
	require.Equal(t, "printer-01", value)

	// A refusal shows the server's message, not a status code.
	_, err = page.Evaluate("() => { const n = document.querySelector('#dir-saved-name'); n.removeAttribute('maxlength'); n.value = 'x'.repeat(65); }")
	require.NoError(t, err)
	require.NoError(t, page.Locator("#dir-saved-name").Press("Enter"))
	_, err = page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.startsWith('Give the search a name of up to 64 characters')", nil)
	require.NoError(t, err, "the status line is the server's message")

	// Delete it with the keyboard.
	require.NoError(t, page.Locator(".dir-saved__delete").First().Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	statusHas("Saved search deleted.")

	n, err := page.Locator(".dir-saved__run").Count()
	require.NoError(t, err)
	require.Zero(t, n)
}
