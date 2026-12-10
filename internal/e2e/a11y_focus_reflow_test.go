//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDrawerFocus_MovesInAndReturnsOnEscape covers keyboard focus around
// the list page drawer: opening an entry with Enter moves focus to the
// drawer heading (so the next Tab continues inside the drawer), and
// Escape hands focus back to the row that opened it.
func TestDrawerFocus_MovesInAndReturnsOnEscape(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	tp := NewTestPage(t, page, config)

	require.NoError(t, tp.LoginAsTestUser())
	tp.Navigate("/users?view=list")

	row := page.Locator(".list-row__link").First()
	require.NoError(t, row.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	require.NoError(t, page.Locator("#drawer .drawer__title").WaitFor())

	_, err := page.WaitForFunction(`() => document.activeElement && document.activeElement.matches("#drawer .drawer__title")`, nil)
	require.NoError(t, err, "focus should move to the drawer heading after the swap")

	require.NoError(t, page.Keyboard().Press("Escape"))
	active, err := page.Evaluate(`() => document.activeElement.classList.contains("list-row__link")`)
	require.NoError(t, err)
	assert.Equal(t, true, active, "Escape inside the drawer should return focus to the row link")
}

// TestPalette_ComboboxAnnouncesActiveOption covers the ARIA combobox
// wiring of the command palette: arrow keys move aria-activedescendant to
// an option that exists inside the listbox the input controls.
func TestPalette_ComboboxAnnouncesActiveOption(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	tp := NewTestPage(t, page, config)

	require.NoError(t, tp.LoginAsTestUser())
	tp.Navigate("/users")

	require.NoError(t, page.Keyboard().Press("Control+k"))
	input := page.Locator("#cmd-palette [data-palette-input]")
	require.NoError(t, input.WaitFor())
	require.NoError(t, input.Fill("a"))
	require.NoError(t, page.Locator("#cmd-palette [role=option]").First().WaitFor())
	require.NoError(t, input.Press("ArrowDown"))

	ok, err := page.Evaluate(`() => {
		const i = document.querySelector("#cmd-palette [data-palette-input]");
		const id = i.getAttribute("aria-activedescendant");
		const opt = id && document.getElementById(id);
		const list = document.getElementById(i.getAttribute("aria-controls"));
		return i.getAttribute("role") === "combobox" && !!opt && opt.getAttribute("role") === "option" &&
			opt.getAttribute("aria-selected") === "true" && list.contains(opt);
	}`)
	require.NoError(t, err)
	assert.Equal(t, true, ok, "aria-activedescendant should point at the selected option in the controlled listbox")
}

// TestTopnav_NoHorizontalOverflowOnNarrowViewports guards WCAG 1.4.10
// (Reflow): at 375 and 320 CSS px the top bar fits, so no control is
// clipped and the page does not scroll sideways.
func TestTopnav_NoHorizontalOverflowOnNarrowViewports(t *testing.T) {
	for _, width := range []int{375, 320} {
		config := DefaultTestConfig()
		browser := NewTestBrowser(t, config)

		page, err := browser.browser.NewPage(playwright.BrowserNewPageOptions{
			Viewport: &playwright.Size{Width: width, Height: 800},
		})
		require.NoError(t, err)
		tp := NewTestPage(t, page, config)
		require.NoError(t, tp.LoginAsTestUser())

		for _, path := range []string{"/", "/users?view=list"} {
			tp.Navigate(path)
			res, err := page.Evaluate(`() => {
				let right = 0;
				document.querySelectorAll(".topnav a, .topnav button").forEach(e => {
					right = Math.max(right, e.getBoundingClientRect().right);
				});
				return [document.documentElement.scrollWidth, Math.ceil(right)];
			}`)
			require.NoError(t, err)
			vals := res.([]interface{})
			assert.LessOrEqualf(t, toFloat(vals[0]), float64(width), "%s at %d px: page scrolls sideways", path, width)
			assert.LessOrEqualf(t, toFloat(vals[1]), float64(width), "%s at %d px: a top bar control is clipped", path, width)
		}

		_ = page.Close()
		browser.Close()
	}
}
