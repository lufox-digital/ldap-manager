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
	_, err = page.Evaluate("() => { document.querySelector('#dir-saved-name').value = 'a\\u0007b'; }")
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

// TestDirectory_SavedSearchNameIsCountedInCodePoints checks the name in the
// script as the server does: 64 emoji (128 UTF-16 units) are sent, 65 are not.
func TestDirectory_SavedSearchNameIsCountedInCodePoints(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	var posts atomic.Int32

	page.OnRequest(func(r playwright.Request) {
		if r.Method() == "POST" && strings.HasSuffix(r.URL(), "/directory/searches") {
			posts.Add(1)
		}
	})

	name := page.Locator("#dir-saved-name")
	require.NoError(t, name.WaitFor())
	require.NoError(t, page.Locator("#dir-search-q").Fill("printer-01"))

	require.NoError(t, name.Fill(strings.Repeat("\U0001F600", 65)))
	require.NoError(t, name.Press("Enter"))
	_, err := page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.includes('1 to 64 characters')", nil)
	require.NoError(t, err)
	assert.EqualValues(t, 0, posts.Load(), "65 code points are not sent")

	require.NoError(t, name.Fill(strings.Repeat("\U0001F600", 64)))
	require.NoError(t, name.Press("Enter"))
	_, err = page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent === 'Search saved.'", nil)
	require.NoError(t, err)
	assert.EqualValues(t, 1, posts.Load(), "64 code points are sent")

	require.NoError(t, page.Locator(".dir-saved__delete").First().Click())
	_, err = page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent === 'Saved search deleted.'", nil)
	require.NoError(t, err)
}

// TestDirectory_SavedSearchChangesRunOneAtATime holds a delete on its way: the
// controls that start a change are disabled, a second submit sends nothing, and
// they work again when the answer arrives.
func TestDirectory_SavedSearchChangesRunOneAtATime(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	name := page.Locator("#dir-saved-name")
	require.NoError(t, name.WaitFor())
	require.NoError(t, page.Locator("#dir-search-q").Fill("printer-01"))
	require.NoError(t, name.Fill("one at a time"))
	require.NoError(t, name.Press("Enter"))
	_, err := page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent === 'Search saved.'", nil)
	require.NoError(t, err)

	var deletes atomic.Int32

	release := make(chan struct{})

	require.NoError(t, page.Route("**/directory/searches/delete", func(route playwright.Route) {
		deletes.Add(1)
		<-release
		_ = route.Continue()
	}))

	require.NoError(t, page.Locator(".dir-saved__delete").First().Click())

	_, err = page.WaitForFunction("() => [...document.querySelectorAll('[data-directory-saved] button[type=submit], #dir-saved-name')].every((c) => c.disabled)", nil)
	require.NoError(t, err, "every control that starts a change is disabled")

	// A submit event while the change is on its way sends nothing.
	_, err = page.Evaluate("() => { document.querySelector('[data-directory-saved-form=delete]').dispatchEvent(new Event('submit', {bubbles: true, cancelable: true})); }")
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)
	assert.EqualValues(t, 1, deletes.Load(), "a second submit is not sent")

	close(release)

	_, err = page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent === 'Saved search deleted.'", nil)
	require.NoError(t, err)

	disabled, err := page.Evaluate("() => [...document.querySelectorAll('[data-directory-saved] button[type=submit], #dir-saved-name')].some((c) => c.disabled)")
	require.NoError(t, err)
	assert.Equal(t, false, disabled, "the controls work again")
}
