//go:build e2e

package e2e

import (
	"fmt"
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

// TestDrawerFocus_StaysInDrawerAfterInDrawerSwap covers a swap that a
// control inside the drawer starts (an inline edit or a membership change
// re-renders the drawer): that control is detached by the swap, so focus
// has to move to the drawer heading instead of falling to <body>. The swap
// is issued with htmx.ajax from a control inside the drawer, so the test
// changes no directory data.
func TestDrawerFocus_StaysInDrawerAfterInDrawerSwap(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	tp := NewTestPage(t, page, config)

	require.NoError(t, tp.LoginAsTestUser())
	tp.Navigate("/users?view=list")

	require.NoError(t, page.Locator(".list-row__link").First().Click())
	require.NoError(t, page.Locator("#drawer .drawer__title").WaitFor())

	_, err := page.Evaluate(`() => {
		const drawer = document.getElementById("drawer");
		const link = document.querySelector(".list-row__link");
		const inside = drawer.querySelector("button, a, input");
		inside.focus();
		return htmx.ajax("GET", link.getAttribute("hx-get"), {source: inside, target: "#drawer", swap: "innerHTML"});
	}`)
	require.NoError(t, err)

	_, err = page.WaitForFunction(`() => document.activeElement && document.activeElement.matches("#drawer .drawer__title")`, nil)
	assert.NoError(t, err, "after a swap started inside the drawer, focus should be on the drawer heading, not on <body>")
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

	// Escape closes the dialog natively; the combobox state has to follow.
	// The close event fires in a later task, so wait for the state.
	require.NoError(t, input.Press("Escape"))
	_, err = page.WaitForFunction(`() => {
		const i = document.querySelector("#cmd-palette [data-palette-input]");
		return !document.getElementById("cmd-palette").open &&
			i.getAttribute("aria-expanded") === "false" && !i.hasAttribute("aria-activedescendant");
	}`, nil)
	assert.NoError(t, err, "after Escape the input should report a collapsed combobox with no active option")
}

// TestPalette_ClosedComboboxStaysCollapsed covers a render that arrives
// after the palette closed (the 40 ms keystroke debounce or the search
// index response): it must not set aria-expanded or aria-activedescendant
// on the closed combobox again.
func TestPalette_ClosedComboboxStaysCollapsed(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	tp := NewTestPage(t, page, config)

	require.NoError(t, tp.LoginAsTestUser())
	tp.Navigate("/users")

	// Open once and wait for results, so the index is loaded and a late
	// render would find matches.
	require.NoError(t, page.Keyboard().Press("Control+k"))
	input := page.Locator("#cmd-palette [data-palette-input]")
	require.NoError(t, input.Fill("a"))
	require.NoError(t, page.Locator("#cmd-palette [role=option]").First().WaitFor())
	require.NoError(t, input.Press("Escape"))

	// Type and close in the same task, before the debounce fires.
	_, err := page.Evaluate(`() => {
		const dialog = document.getElementById("cmd-palette");
		const i = dialog.querySelector("[data-palette-input]");
		dialog.showModal();
		i.value = "a";
		i.dispatchEvent(new Event("input", {bubbles: true}));
		dialog.close();
	}`)
	require.NoError(t, err)

	// Read the state after the debounce has had time to fire.
	res, err := page.Evaluate(`async () => {
		await new Promise((r) => setTimeout(r, 300));
		const i = document.querySelector("#cmd-palette [data-palette-input]");
		return [i.getAttribute("aria-expanded"), i.hasAttribute("aria-activedescendant")];
	}`)
	require.NoError(t, err)
	vals := res.([]interface{})
	assert.Equal(t, "false", vals[0], "a late render must not expand the closed combobox")
	assert.Equal(t, false, vals[1], "a late render must not set an active option on the closed combobox")
}

// TestTopnav_NoHorizontalOverflowOnNarrowViewports guards WCAG 1.4.10
// (Reflow): at 375 and 320 CSS px the top bar fits, so no control is
// clipped and the page does not scroll sideways.
func TestTopnav_NoHorizontalOverflowOnNarrowViewports(t *testing.T) {
	for _, width := range []int{375, 320} {
		t.Run(fmt.Sprintf("%dpx", width), func(t *testing.T) {
			assertTopnavFits(t, width)
		})
	}
}

func assertTopnavFits(t *testing.T, width int) {
	t.Helper()
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page, err := browser.browser.NewPage(playwright.BrowserNewPageOptions{
		Viewport: &playwright.Size{Width: width, Height: 800},
	})
	require.NoError(t, err)
	defer page.Close()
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
}

// TestListRows_SrOnlyTextStaysInsideTheRow guards the page height of the
// list views: every row carries screen-reader text in an absolutely
// positioned span, which has to stay inside its row. Without a containing
// block the spans stretch the page, and html's overflow: hidden then
// strands the user below the top bar once anything scrolls to them.
func TestListRows_SrOnlyTextStaysInsideTheRow(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	tp := NewTestPage(t, page, config)
	require.NoError(t, tp.LoginAsTestUser())

	for _, path := range []string{"/users?view=list"} {
		tp.Navigate(path)
		res, err := page.Evaluate(`() => [
			document.documentElement.scrollHeight,
			document.documentElement.clientHeight,
			document.querySelectorAll(".list-row .sr-only").length,
		]`)
		require.NoError(t, err)
		vals := res.([]interface{})
		require.Greaterf(t, toFloat(vals[2]), float64(0), "%s: no rows with sr-only text, the check proves nothing", path)
		assert.LessOrEqualf(t, toFloat(vals[0]), toFloat(vals[1]), "%s: the page is taller than the viewport", path)
	}
}

// TestRecencyLegend_MatchesRowDots checks that each legend dot looks like
// the row dots of the same last-logon level, in both themes, so the
// legend explains what the rows actually show. The OpenLDAP test directory
// has no lastLogon, so its rows all show "never"; that level is enough to
// catch the "enabled" fill overriding the recency rules.
func TestRecencyLegend_MatchesRowDots(t *testing.T) {
	config := DefaultTestConfig()
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	tp := NewTestPage(t, page, config)
	require.NoError(t, tp.LoginAsTestUser())
	tp.Navigate("/users?view=list")

	for _, theme := range []string{"light", "dark"} {
		res, err := page.Evaluate(`(theme) => {
			document.documentElement.setAttribute("data-theme", theme);
			const look = (el) => {
				const cs = getComputedStyle(el);
				return [cs.backgroundColor, cs.borderTopStyle, cs.borderTopWidth, cs.borderTopLeftRadius].join(" ");
			};
			const legend = {};
			document.querySelectorAll(".recency-legend .list-row__dot").forEach((d) => {
				legend[d.dataset.recency] = look(d);
			});
			const rows = document.querySelectorAll(".list-row__link .list-row__dot[data-recency]");
			const bad = [];
			rows.forEach((d) => {
				const want = legend[d.dataset.recency];
				if (look(d) !== want) bad.push(d.dataset.recency + ": row " + look(d) + " / legend " + want);
			});
			return [rows.length, bad.slice(0, 5)];
		}`, theme)
		require.NoError(t, err)
		vals := res.([]interface{})
		require.Greaterf(t, toFloat(vals[0]), float64(0), "%s: no row dots found", theme)
		assert.Emptyf(t, vals[1], "%s: row dots differ from the legend", theme)
	}
}
