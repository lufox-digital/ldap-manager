//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bulkBarFitScript measures the bulk bar after a selection: page
// overflow, every bar control inside the viewport and at least 24x24 px,
// and whether the last list row can scroll out from under the bar.
const bulkBarFitScript = `() => {
	const vw = document.documentElement.clientWidth, vh = window.innerHeight;
	const bar = document.querySelector('.bulk-bar');
	const outside = [], small = [];
	for (const el of bar.querySelectorAll('.bulk-bar__count, button')) {
		const r = el.getBoundingClientRect();
		if (r.left < 0 || r.right > vw || r.top < 0 || r.bottom > vh) outside.push(el.textContent.trim());
		if (el.tagName === 'BUTTON' && (r.width < 24 || r.height < 24)) small.push(el.textContent.trim());
	}
	const checks = document.querySelectorAll('input[data-bulk]');
	const last = checks[checks.length - 1];
	for (let e = last.parentElement; e; e = e.parentElement) {
		if (e.scrollHeight > e.clientHeight + 1) e.scrollTop = e.scrollHeight;
	}
	return {
		overflow: document.documentElement.scrollWidth > vw,
		outside: outside,
		small: small,
		lastRowCovered: last.getBoundingClientRect().bottom > bar.getBoundingClientRect().top,
	};
}`

// TestBulkBar_FitsNarrowViewport selects every row on the users and groups
// lists at 320 px and checks that the bulk bar fits: the page does not
// scroll sideways, the count and every button sit inside the viewport with
// a target of at least 24x24 px, and the last row can be scrolled above the
// bar. The users case sets the Active Directory flag, which adds Disable and
// makes the users bar the widest one. Before the fix the bar was centred
// with left: 50% and grew past both screen edges, cutting off the count
// and Cancel.
func TestBulkBar_FitsNarrowViewport(t *testing.T) {
	for _, tc := range []struct{ name, path string }{
		{"users", "/users"},
		{"groups", "/groups"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultTestConfig()
			tb := NewTestBrowser(t, cfg)
			defer tb.Close()

			page, err := tb.browser.NewPage(playwright.BrowserNewPageOptions{
				Viewport: &playwright.Size{Width: 320, Height: 640},
			})
			require.NoError(t, err)
			defer page.Close()

			tp := NewTestPage(t, page, cfg)
			require.NoError(t, tp.LoginAsAdmin())
			tp.Navigate(tc.path)

			if tc.name == "users" {
				_, err = page.Evaluate(`() => document.querySelector("main[data-bulk-scope]").setAttribute("data-bulk-disable", "")`)
				require.NoError(t, err)
			}
			require.NoError(t, page.Locator("input[data-select-all-visible]").Check())
			require.NoError(t, tp.WaitForSelector(".bulk-bar"))

			raw, err := page.Evaluate(bulkBarFitScript)
			require.NoError(t, err)
			m, ok := raw.(map[string]any)
			require.True(t, ok, "unexpected measurement %v", raw)

			assert.Equal(t, false, m["overflow"], "page must not scroll sideways at 320 px")
			assert.Empty(t, m["outside"], "bulk bar controls outside the 320 px viewport")
			assert.Empty(t, m["small"], "bulk bar buttons below 24x24 px")
			assert.Equal(t, false, m["lastRowCovered"], "last row must scroll out from under the bulk bar")
		})
	}
}
