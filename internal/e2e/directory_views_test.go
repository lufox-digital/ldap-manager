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

// TestDirectoryViews_MobileMenuScrollsAndWrapsLongLabels opens the menu at 320
// by 300 px on a page with the fixed shell, with the most links the file
// allows and one label of 40 characters without a space: the last link can be
// reached by scrolling the menu and the long label breaks inside its link.
func TestDirectoryViews_MobileMenuScrollsAndWrapsLongLabels(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(320, 300))
	tp.Navigate("/users")

	require.NoError(t, page.Locator("summary.topnav-secondary__summary").Click())
	require.NoError(t, page.Locator(".topnav-secondary__links").WaitFor())

	_, err := page.Evaluate(`() => {
		const links = document.querySelector('.topnav-secondary__links');
		const template = links.querySelector('.topnav-secondary__link');
		links.replaceChildren();
		for (let i = 0; i < 16; i++) {
			const link = template.cloneNode(true);
			link.textContent = i === 15 ? 'W'.repeat(40) : 'Link ' + i;
			links.appendChild(link);
		}
	}`)
	require.NoError(t, err)

	last := page.Locator(".topnav-secondary__link").Last()
	require.NoError(t, last.ScrollIntoViewIfNeeded())

	got, err := page.Evaluate(`() => {
		const links = document.querySelector('.topnav-secondary__links');
		const last = links.lastElementChild;
		const box = last.getBoundingClientRect();
		return {
			bottom: box.bottom,
			height: window.innerHeight,
			cut: last.scrollWidth - last.clientWidth,
			overflowY: getComputedStyle(links).overflowY,
			overflows: links.scrollHeight > links.clientHeight,
		};
	}`)
	require.NoError(t, err)

	result, ok := got.(map[string]interface{})
	require.True(t, ok)
	number := func(v interface{}) float64 {
		switch n := v.(type) {
		case int:
			return float64(n)
		case float64:
			return n
		}

		return -1
	}
	bottom, height, cut := number(result["bottom"]), number(result["height"]), number(result["cut"])

	assert.Greater(t, height, 0.0)
	assert.LessOrEqual(t, bottom, height, "the last link lies inside the viewport after scrolling the menu")
	// A programmatic scroll also moves a container the user cannot scroll, so
	// the menu itself must be the scroll container.
	assert.Equal(t, "auto", result["overflowY"], "the menu scrolls by itself")
	assert.Equal(t, true, result["overflows"], "the links do not fit the menu, so it has to scroll")
	assert.LessOrEqual(t, cut, 1.0, "the long label breaks inside its link")
}

// TestDirectoryViews_WideTableScrollsInsideItsRegion gives the table of a view
// eight columns, one named like the longest attribute of Active Directory, at
// 320 px: the page does not scroll sideways, the region around the table does,
// and it is a focusable, named region.
func TestDirectoryViews_WideTableScrollsInsideItsRegion(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(320, 700))
	tp.Navigate("/directory/views/printers")

	require.NoError(t, page.Locator(".dir-view-scroll table").WaitFor())

	got, err := page.Evaluate(`() => {
		const region = document.querySelector('.dir-view-scroll');
		const table = region.querySelector('table');
		const names = ['cn', 'description', 'sn', 'mail', 'telephoneNumber', 'title', 'msDS-FailedInteractiveLogonCountAtLastSuccessfulLogon'];
		const head = table.querySelector('thead tr');
		for (const name of names.slice(2)) {
			const th = head.lastElementChild.cloneNode(true);
			th.textContent = name;
			head.appendChild(th);
		}
		head.lastElementChild.textContent = names[names.length - 1];
		for (const row of table.querySelectorAll('tbody tr')) {
			for (let i = 0; i < names.length - 2; i++) {
				const td = document.createElement('td');
				td.textContent = 'x'.repeat(24);
				row.appendChild(td);
			}
		}
		const de = document.documentElement;
		return {
			columns: head.children.length,
			sideways: de.scrollWidth - de.clientWidth,
			regionScrolls: region.scrollWidth > region.clientWidth,
			overflowX: getComputedStyle(region).overflowX,
			role: region.getAttribute('role'),
			tabindex: region.getAttribute('tabindex'),
			label: region.getAttribute('aria-label'),
		};
	}`)
	require.NoError(t, err)

	result, ok := got.(map[string]interface{})
	require.True(t, ok)
	assert.EqualValues(t, 8, result["columns"])
	assert.EqualValues(t, 0, result["sideways"], "the page does not scroll sideways")
	assert.Equal(t, true, result["regionScrolls"], "the region around the table scrolls")
	assert.Equal(t, "auto", result["overflowX"])
	assert.Equal(t, "region", result["role"])
	assert.Equal(t, "0", result["tabindex"])
	assert.Contains(t, result["label"], "Printers")
}
