//go:build e2e

package e2e

import (
	"net/url"
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	dirE2EPrinters = "ou=printers," + bootstrapBaseDN
	dirE2EFloor    = "ou=floor1," + dirE2EPrinters
	dirE2EPrinter  = "cn=printer-01," + dirE2EFloor
)

func treeItem(page playwright.Page, dn string) playwright.Locator {
	return page.Locator("[role=treeitem][data-dn=\"" + dn + "\"]")
}

func requireFocusedDN(t *testing.T, page playwright.Page, dn string) {
	t.Helper()

	_, err := page.WaitForFunction("(dn) => document.activeElement && document.activeElement.getAttribute('data-dn') === dn", dn)
	require.NoError(t, err, "focus should be on %s", dn)
}

func requireAttr(t *testing.T, page playwright.Page, dn, name, want string) {
	t.Helper()

	_, err := page.WaitForFunction(
		"([dn, name, want]) => { const el = [...document.querySelectorAll('[role=treeitem]')].find(e => e.getAttribute('data-dn') === dn); return !!el && el.getAttribute(name) === want; }",
		[]any{dn, name, want})
	require.NoError(t, err, "%s of %s should be %q", name, dn, want)
}

// TestDirectory_KeyboardTreeAndAttributeView walks the tree with the keyboard
// only (open, move, select, close, jump), checks that one item holds the tab
// stop, that the attribute view shows the chosen entry and the address
// follows, and runs axe over the page in both states.
func TestDirectory_KeyboardTreeAndAttributeView(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	root := treeItem(page, bootstrapBaseDN)
	require.NoError(t, root.WaitFor())
	requireNoAxeViolations(t, page, "/directory (closed tree)")

	press := func(key string) {
		t.Helper()
		require.NoError(t, page.Keyboard().Press(key))
	}

	// The base opens with Right and lists its containers, containers first.
	require.NoError(t, root.Focus())
	press("ArrowRight")
	require.NoError(t, treeItem(page, dirE2EPrinters).WaitFor())
	requireAttr(t, page, bootstrapBaseDN, "aria-expanded", "true")

	// The children stack below the base, one per line and indented, not in a row.
	rect := func(dn string) map[string]float64 {
		t.Helper()

		raw, err := page.Evaluate("(dn) => { const r = [...document.querySelectorAll('[role=treeitem]')].find(e => e.getAttribute('data-dn') === dn).getBoundingClientRect(); return {left: r.left, top: r.top, bottom: r.bottom}; }", dn)
		require.NoError(t, err)

		out := map[string]float64{}
		for k, v := range raw.(map[string]any) {
			out[k] = toFloat(v)
		}

		return out
	}
	computers, groups, base := rect("ou=computers,"+bootstrapBaseDN), rect("ou=groups,"+bootstrapBaseDN), rect(bootstrapBaseDN)
	assert.GreaterOrEqual(t, groups["top"], computers["bottom"]-0.5, "the second child sits below the first")
	assert.InDelta(t, computers["left"], groups["left"], 0.5, "siblings share their left edge")
	assert.Greater(t, computers["left"], base["left"]+8, "children are indented below the base")

	// Down moves through the visible items: computers, groups, printers.
	press("ArrowDown")
	press("ArrowDown")
	press("ArrowDown")
	requireFocusedDN(t, page, dirE2EPrinters)

	// Right opens printers, Right again moves to its first child.
	press("ArrowRight")
	require.NoError(t, treeItem(page, dirE2EFloor).WaitFor())
	press("ArrowRight")
	requireFocusedDN(t, page, dirE2EFloor)
	press("ArrowRight")
	require.NoError(t, treeItem(page, dirE2EPrinter).WaitFor())
	press("ArrowDown")
	requireFocusedDN(t, page, dirE2EPrinter)

	// The printer has no children: no expand state.
	hasExpanded, err := treeItem(page, dirE2EPrinter).GetAttribute("aria-expanded")
	require.NoError(t, err)
	assert.Empty(t, hasExpanded)

	// Enter shows the attributes; the entry is selected and the address names it.
	press("Enter")
	panel := page.Locator("[data-directory-entry]")
	require.NoError(t, panel.GetByText("SN-0001").WaitFor())
	requireAttr(t, page, dirE2EPrinter, "aria-selected", "true")
	status, err := page.Locator("[data-directory-status]").TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Showing the attributes of cn=printer-01.", status, "the change is announced in a short status line")
	text, err := panel.InnerText()
	require.NoError(t, err)
	assert.Contains(t, text, dirE2EPrinter)
	assert.Contains(t, text, "serialNumber")
	assert.Contains(t, text, "Laser printer, first floor")
	assert.Contains(t, text, "device")
	assert.Contains(t, page.URL(), "dn="+url.QueryEscape(dirE2EPrinter))
	requireNoAxeViolations(t, page, "/directory (open tree with an entry)")

	// Exactly one tab stop in the whole tree.
	stops, err := page.Locator("[role=treeitem][tabindex='0']").Count()
	require.NoError(t, err)
	assert.Equal(t, 1, stops)

	// Left from a leaf goes to its parent, Left again closes it.
	press("ArrowLeft")
	requireFocusedDN(t, page, dirE2EFloor)
	press("ArrowLeft")
	requireAttr(t, page, dirE2EFloor, "aria-expanded", "false")
	visible, err := treeItem(page, dirE2EPrinter).IsVisible()
	require.NoError(t, err)
	assert.False(t, visible, "the closed branch hides its children")

	// Home and End jump to the ends of the visible items.
	press("Home")
	requireFocusedDN(t, page, bootstrapBaseDN)
	press("End")
	requireFocusedDN(t, page, "ou=users,"+bootstrapBaseDN)
}

// TestDirectory_DeepLinkAndNarrowScreen shows an entry from its address alone
// and keeps the page inside a phone-sized viewport.
func TestDirectory_DeepLinkAndNarrowScreen(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(375, 800))
	tp.Navigate("/directory?dn=" + url.QueryEscape(dirE2EPrinter))

	require.NoError(t, page.Locator("[data-directory-entry]").GetByText("SN-0001").WaitFor())

	overflow, err := page.Evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
	require.NoError(t, err)
	assert.Equal(t, false, overflow, "no horizontal scrolling at 375 px")
	requireNoAxeViolations(t, page, "/directory?dn= (375 px)")

	// An address outside the base is refused, not read.
	resp, err := page.Goto(cfg.BaseURL + "/directory?dn=" + url.QueryEscape("dc=other,dc=org"))
	require.NoError(t, err)
	assert.Equal(t, 400, resp.Status())
}

// TestDirectory_FailedLoadIsAnnounced checks that a note inside the tree, which
// cannot take focus, is also written to the status line a screen reader reads.
func TestDirectory_FailedLoadIsAnnounced(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	require.NoError(t, page.Route("**/directory/children*", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(500), Body: "failed"})
	}))

	root := treeItem(page, bootstrapBaseDN)
	require.NoError(t, root.WaitFor())
	require.NoError(t, root.Focus())
	require.NoError(t, page.Keyboard().Press("ArrowRight"))

	_, err := page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.startsWith('The children could not be loaded')", nil)
	require.NoError(t, err, "the failure note is also in the status line")
}

// TestDirectory_FailedEntryLoadIsAnnounced checks that a failed entry load is
// also written to the status line, which would otherwise still name the entry
// that was shown before.
func TestDirectory_FailedEntryLoadIsAnnounced(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory")

	require.NoError(t, page.Route("**/directory/entry*", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(500), Body: "failed"})
	}))

	root := treeItem(page, bootstrapBaseDN)
	require.NoError(t, root.WaitFor())
	require.NoError(t, root.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))

	_, err := page.WaitForFunction("() => document.querySelector('[data-directory-status]').textContent.startsWith('The entry could not be loaded')", nil)
	require.NoError(t, err, "the failure is also in the status line")
}
