//go:build e2e

package e2e

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBulkToolbar_DisableOnlyOnActiveDirectory drives the real bulk toolbar
// (v2-bulk.js) on the users list (issue #796). The e2e directory is OpenLDAP,
// so the bar must offer no Disable action. The second half sets the
// data-bulk-disable flag the list template renders on Active Directory and
// checks that the toolbar then offers Disable, so the first half cannot pass
// because the toolbar never builds a Disable button at all.
func TestBulkToolbar_DisableOnlyOnActiveDirectory(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())

	barLabels := func(markAD bool) []string {
		tp.Navigate("/users")
		if markAD {
			_, err := page.Evaluate(`() => document.querySelector("main[data-bulk-scope]").setAttribute("data-bulk-disable", "")`)
			require.NoError(t, err)
		}
		require.NoError(t, page.Locator("input[data-bulk]").First().Check())
		require.NoError(t, tp.WaitForSelector(".bulk-bar"))

		labels, err := page.Locator(".bulk-bar button").AllTextContents()
		require.NoError(t, err)

		return labels
	}

	labels := barLabels(false)
	assert.Contains(t, labels, "Delete", "the toolbar was built")
	assert.NotContains(t, labels, "Disable", "OpenLDAP: no Disable action in the bulk bar")

	labels = barLabels(true)
	assert.Contains(t, labels, "Disable", "Active Directory flag: Disable action in the bulk bar")
}
