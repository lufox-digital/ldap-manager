//go:build e2e

package e2e

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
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

// TestDirectory_SearchCountsCodePointsAndAbortsTheOneForAnOldBase checks the
// two script rules of the form: the length is counted in code points, as the
// server does, and a search for a base the user has left is aborted and neither
// replaces the results nor takes focus.
func TestDirectory_SearchCountsCodePointsAndAbortsTheOneForAnOldBase(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	var searches atomic.Int32

	require.NoError(t, page.Route("**/directory/search*", func(route playwright.Route) {
		searches.Add(1)
		_ = route.Continue()
	}))

	input := page.Locator("#dir-search-q")
	require.NoError(t, input.WaitFor())

	// One code point is too short even though it is two UTF-16 units.
	require.NoError(t, input.Fill("\U0001F600"))
	require.NoError(t, page.Keyboard().Press("Enter"))
	_, err := page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.includes('2 to 64 characters')", nil)
	require.NoError(t, err)
	assert.EqualValues(t, 0, searches.Load(), "a one-character text is not sent")

	// 64 code points are 128 UTF-16 units and still go out; 65 do not.
	require.NoError(t, input.Fill(strings.Repeat("\U0001F600", 64)))
	require.NoError(t, page.Keyboard().Press("Enter"))
	_, err = page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.includes('matches for') || document.querySelector('[data-directory-status]').textContent.includes('No ') ", nil)
	require.NoError(t, err)
	assert.EqualValues(t, 1, searches.Load(), "64 code points are sent")

	require.NoError(t, input.Fill(strings.Repeat("\U0001F600", 65)))
	require.NoError(t, page.Keyboard().Press("Enter"))
	_, err = page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.includes('2 to 64 characters')", nil)
	require.NoError(t, err)
	assert.EqualValues(t, 1, searches.Load(), "65 code points are not sent")

	// A slow search for the old base is aborted once another entry is selected.
	require.NoError(t, input.Fill("printer-01"))
	release := make(chan struct{})
	aborted := make(chan struct{}, 1)

	page.OnRequestFailed(func(r playwright.Request) {
		if strings.Contains(r.URL(), "/directory/search") {
			select {
			case aborted <- struct{}{}:
			default:
			}
		}
	})

	require.NoError(t, page.Unroute("**/directory/search*"))
	require.NoError(t, page.Route("**/directory/search*", func(route playwright.Route) {
		<-release
		_ = route.Continue()
	}))

	before, err := page.Locator("#directory-results").InnerHTML()
	require.NoError(t, err)

	require.NoError(t, page.Keyboard().Press("Enter"))

	root := treeItem(page, bootstrapBaseDN)
	require.NoError(t, root.Focus())
	require.NoError(t, page.Keyboard().Press("ArrowRight"))
	printers := treeItem(page, dirE2EPrinters)
	require.NoError(t, printers.WaitFor())
	require.NoError(t, printers.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	_, err = page.WaitForFunction("(dn) => document.querySelector('[data-directory-search-base]').textContent.endsWith(dn)", dirE2EPrinters)
	require.NoError(t, err)

	select {
	case <-aborted:
	case <-time.After(10 * time.Second):
		t.Fatal("the browser did not abort the search")
	}

	close(release)

	// Let the page's own handlers run on the answer.
	_, err = page.Evaluate("() => new Promise((resolve) => setTimeout(resolve, 300))")
	require.NoError(t, err)

	after, err := page.Locator("#directory-results").InnerHTML()
	require.NoError(t, err)
	assert.Equal(t, before, after, "the answer for the old base does not replace the results")

	focused, err := page.Evaluate("() => document.activeElement && document.activeElement.id")
	require.NoError(t, err)
	assert.NotEqual(t, "directory-results", focused, "the answer for the old base does not take focus")
}
