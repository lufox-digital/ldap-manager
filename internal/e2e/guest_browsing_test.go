//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// guestShot stores a screenshot of the page in E2E_SCREENSHOT_DIR, when set.
func guestShot(t *testing.T, page playwright.Page, name string) {
	t.Helper()

	dir := os.Getenv("E2E_SCREENSHOT_DIR")
	if dir == "" {
		return
	}

	_, err := page.Evaluate("() => document.fonts.ready")
	require.NoError(t, err)
	_, err = page.Screenshot(playwright.PageScreenshotOptions{Path: playwright.String(filepath.Join(dir, name+".png"))})
	require.NoError(t, err)
}

// tabTo presses Tab until the element that matches selector has the focus.
func tabTo(t *testing.T, page playwright.Page, selector string) {
	t.Helper()

	for range 20 {
		on, err := page.Evaluate("s => document.activeElement?.matches(s) ?? false", selector)
		require.NoError(t, err)

		if on == true {
			return
		}

		pressKey(t, page, "Tab")
	}

	t.Fatalf("Tab does not reach %s", selector)
}

// A visitor goes from the sign-in page to an entry and back to the sign-in
// with the keyboard alone, and sees only what the operator opened.
func TestGuestBrowsing_WithTheKeyboard(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	require.NoError(t, page.SetViewportSize(1280, 800))
	tp := NewTestPage(t, page, config)

	var errorsSeen []string
	page.OnConsole(func(m playwright.ConsoleMessage) {
		// Only the guest pages: on /login the companion and axe set styles that
		// the CSP blocks.
		if m.Type() == "error" && strings.Contains(page.URL(), "/guest") {
			errorsSeen = append(errorsSeen, page.URL()+" "+m.Location().URL+": "+m.Text())
		}
	})

	tp.Navigate("/login")
	guestShot(t, page, "01-login")
	requireNoAxeViolations(t, page, "/login with the guest link")

	tabTo(t, page, `a[href="/guest"]`)
	guestShot(t, page, "02-login-link-focused")
	pressKey(t, page, "Enter")
	require.NoError(t, page.WaitForURL("**/guest"))

	main := page.Locator("main")
	require.NoError(t, main.GetByText("Laser printer, first floor").WaitFor())
	guestShot(t, page, "03-guest-list")
	requireNoAxeViolations(t, page, "/guest")

	text, err := page.Locator("body").InnerText()
	require.NoError(t, err)
	for _, hidden := range []string{"SN-0001", "ou=printers", "testuser1", "Log out"} {
		assert.NotContains(t, text, hidden)
	}

	// The first Tab reaches the skip link.
	pressKey(t, page, "Tab")
	activeElementMatches(t, page, ".skip-link")
	guestShot(t, page, "04-guest-skip-link")

	tabTo(t, page, "#guest-q")
	require.NoError(t, page.Keyboard().Type("SN-0001"))
	pressKey(t, page, "Enter")
	require.NoError(t, main.GetByText("No entries for “SN-0001”.").WaitFor())
	guestShot(t, page, "05-guest-search-none")
	requireNoAxeViolations(t, page, "/guest without matches")

	tabTo(t, page, "#guest-q")
	pressKey(t, page, "ControlOrMeta+a")
	require.NoError(t, page.Keyboard().Type("laser"))
	pressKey(t, page, "Enter")
	require.NoError(t, main.GetByText("1 entry for “laser”.").WaitFor())

	tabTo(t, page, `a[href^="/guest/entry/"]`)
	guestShot(t, page, "06-guest-entry-link-focused")
	pressKey(t, page, "Enter")
	require.NoError(t, page.Locator("h1", playwright.PageLocatorOptions{HasText: "printer-01"}).WaitFor())
	guestShot(t, page, "07-guest-entry")
	requireNoAxeViolations(t, page, "/guest/entry")

	tabTo(t, page, `a[href="/login"]`)
	pressKey(t, page, "Enter")
	require.NoError(t, page.WaitForURL("**/login"))
	assert.Empty(t, errorsSeen, "console errors")
}

// The guest pages fit a narrow screen; a wide table scrolls in its own region.
func TestGuestBrowsing_NarrowScreen(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	require.NoError(t, page.SetViewportSize(320, 700))
	tp := NewTestPage(t, page, config)

	for _, path := range []string{"/login", "/guest", "/guest/entry/unknown"} {
		tp.Navigate(path)

		overflow, err := page.Evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
		require.NoError(t, err)
		assert.Zero(t, intOf(overflow), path)
	}

	guestShot(t, page, "09-guest-not-found-narrow")
	requireNoAxeViolations(t, page, "/guest/entry/unknown")
	tp.Navigate("/guest")
	guestShot(t, page, "08-guest-list-narrow")

	_, err := page.Evaluate("() => localStorage.setItem('theme', 'dark')")
	require.NoError(t, err)
	tp.Navigate("/guest")
	guestShot(t, page, "10-guest-list-narrow-dark")
	requireNoAxeViolations(t, page, "/guest in the dark theme")
}
