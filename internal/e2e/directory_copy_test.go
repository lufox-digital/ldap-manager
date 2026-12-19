//go:build e2e

package e2e

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDirectory_CopyButtonsCopyTheDNAndValues copies the DN with the mouse and a
// value with the keyboard: the clipboard holds the exact text, the button says
// "Copied" and the status line names what was copied.
func TestDirectory_CopyButtonsCopyTheDNAndValues(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	require.NoError(t, page.Context().GrantPermissions([]string{"clipboard-read", "clipboard-write"}))

	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory?dn=" + dirE2EPrinter)

	clipboard := func() string {
		t.Helper()

		raw, err := page.Evaluate("() => navigator.clipboard.readText()")
		require.NoError(t, err)

		text, ok := raw.(string)
		require.True(t, ok)

		return text
	}
	statusHas := func(text string) {
		t.Helper()

		_, err := page.WaitForFunction("(text) => document.querySelector('[data-directory-status]').textContent.includes(text)", text)
		require.NoError(t, err, "the status line says %q", text)
	}

	dn := page.Locator("[aria-label='Copy the DN']")
	require.NoError(t, dn.WaitFor())
	require.NoError(t, dn.Click())
	statusHas("Copied the DN.")
	assert.Equal(t, dirE2EPrinter, clipboard())

	_, err := page.WaitForFunction("() => { const b = document.querySelector(\"[data-copy-what='the DN']\"); return b.textContent === 'Copied' && b.getAttribute('aria-label') === 'Copied the DN'; }", nil)
	require.NoError(t, err, "the button shows the copied state")

	// The state goes back by itself.
	_, err = page.WaitForFunction("() => { const b = document.querySelector(\"[data-copy-what='the DN']\"); return b.textContent === 'Copy' && b.getAttribute('aria-label') === 'Copy the DN'; }", nil)
	require.NoError(t, err, "the button returns to Copy")

	description := page.Locator("[aria-label='Copy value of description']")
	require.NoError(t, description.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	statusHas("Copied value of description.")
	assert.Equal(t, "Laser printer, first floor", clipboard())

	// A refused write is said in the status line and the button stays as it was.
	_, err = page.Evaluate("() => { navigator.clipboard.writeText = () => Promise.reject(new Error('denied')); }")
	require.NoError(t, err)
	require.NoError(t, description.Click())
	statusHas("Could not copy value of description.")

	label, err := description.GetAttribute("aria-label")
	require.NoError(t, err)
	assert.Equal(t, "Copy value of description", label)

	requireNoAxeViolations(t, page, "/directory (copy buttons)")
}
