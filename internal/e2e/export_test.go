//go:build e2e

package e2e

import (
	"encoding/csv"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readDownload returns the header and records of a downloaded export,
// which must start with a UTF-8 byte order mark.
func readDownload(t *testing.T, dl playwright.Download) ([]string, [][]string) {
	t.Helper()

	path, err := dl.Path()
	require.NoError(t, err)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(raw), "\uFEFF"), "export must start with a UTF-8 BOM")

	all, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\uFEFF"))).ReadAll()
	require.NoError(t, err)
	require.NotEmpty(t, all)

	return all[0], all[1:]
}

func dnColumn(t *testing.T, header []string, records [][]string) []string {
	t.Helper()

	idx := len(header) - 1
	require.Equal(t, "DN", header[idx])

	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r[idx])
	}

	return out
}

// TestExport_SelectionByKeyboard selects two users with the keyboard,
// activates "Export selected" with Enter and checks the downloaded file
// and the status line. It runs against the app built by NewApp, so the
// export routes are reached through the production route setup.
func TestExport_SelectionByKeyboard(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	checks := page.Locator("input[data-bulk]")
	var want []string
	for i := range 2 {
		box := checks.Nth(i)
		require.NoError(t, box.Focus())
		require.NoError(t, page.Keyboard().Press("Space"))
		dn, err := box.GetAttribute("value")
		require.NoError(t, err)
		want = append(want, dn)
	}

	// The live region must be in the accessibility tree before the export
	// writes into it; a region that appears with its text is often not
	// announced. GetByRole skips elements the tree leaves out.
	region := page.Locator(".bulk-bar").GetByRole("status")
	n, err := region.Count()
	require.NoError(t, err)
	require.Equal(t, 1, n, "the empty status region must stay in the accessibility tree")
	display, err := region.Evaluate("el => getComputedStyle(el).display", nil)
	require.NoError(t, err)
	assert.NotEqual(t, "none", display)

	exportBtn := page.Locator(".bulk-bar button[data-bulk-export-action]")
	require.NoError(t, exportBtn.Focus())
	dl, err := page.ExpectDownload(func() error { return page.Keyboard().Press("Enter") })
	require.NoError(t, err)
	assert.Equal(t, "users.csv", dl.SuggestedFilename())

	header, records := readDownload(t, dl)
	assert.ElementsMatch(t, want, dnColumn(t, header, records))

	status := page.Locator(".bulk-bar__status")
	require.NoError(t, status.WaitFor())
	text, err := status.TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Exported 2 users.", text)
}

// TestExport_StatusCountsTheExportedSelection changes the selection while
// the export request is pending: the status line must count the entries
// that were sent, not the selection at the time the answer arrives.
func TestExport_StatusCountsTheExportedSelection(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	release := make(chan struct{})
	require.NoError(t, page.Route("**/export/users.csv", func(route playwright.Route) {
		<-release
		_ = route.Continue()
	}))

	checks := page.Locator("input[data-bulk]")
	for i := range 2 {
		require.NoError(t, checks.Nth(i).Check())
	}

	status := page.Locator(".bulk-bar__status")
	require.NoError(t, page.Locator(".bulk-bar button[data-bulk-export-action]").Click())
	_, err := page.WaitForFunction(`() => document.querySelector(".bulk-bar__status").textContent.startsWith("Exporting")`, nil)
	require.NoError(t, err)

	require.NoError(t, checks.Nth(2).Check())
	close(release)

	_, err = page.WaitForFunction(`() => document.querySelector(".bulk-bar__status").textContent.startsWith("Exported")`, nil)
	require.NoError(t, err)
	text, err := status.TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Exported 2 users.", text)
}

// TestExport_ReadOnlyBarOffersOnlyExport covers the browser half of the
// read-only split: the server leaves data-bulk-writes out in read-only mode
// (unit test TestReadOnlyModeKeepsBrowsingAndHidesWriteControls), and the
// toolbar then builds no write action. The e2e app is writable, so the
// marker is removed before the bar is built; the writable case first shows
// that the bar does build write actions when the marker is present. The
// e2e directory holds no computers, so the computers list is left to the
// unit tests.
func TestExport_ReadOnlyBarOffersOnlyExport(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())

	for _, tc := range []struct {
		path     string
		readOnly bool
		want     []string
	}{
		{"/users", false, []string{"Export selected", "Add to group\u2026", "Remove from group\u2026", "Delete", "Cancel"}},
		{"/users", true, []string{"Export selected", "Cancel"}},
		{"/groups", true, []string{"Export selected", "Cancel"}},
	} {
		tp.Navigate(tc.path)
		if tc.readOnly {
			_, err := page.Evaluate(`() => document.querySelector("main[data-bulk-scope]").removeAttribute("data-bulk-writes")`)
			require.NoError(t, err)
		}
		require.NoError(t, page.Locator("input[data-bulk]").First().Check())
		require.NoError(t, tp.WaitForSelector(".bulk-bar"))

		labels, err := page.Locator(".bulk-bar button").AllTextContents()
		require.NoError(t, err)
		assert.Equal(t, tc.want, labels, "%s read-only=%t", tc.path, tc.readOnly)
	}
}

// TestExport_TooLargeSelectionPointsToFilterExport selects every user of
// the seeded directory, more than the 4 KiB request limit holds, and checks
// that Export is disabled with a notice naming the filter export.
func TestExport_TooLargeSelectionPointsToFilterExport(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	require.NoError(t, page.Locator("input[data-select-all-visible]").Check())
	require.NoError(t, tp.WaitForSelector(".bulk-bar"))

	exportBtn := page.Locator(".bulk-bar button[data-bulk-export-action]")
	disabled, err := exportBtn.IsDisabled()
	require.NoError(t, err)
	assert.True(t, disabled, "Export must be disabled for a selection over the request limit")

	text, err := page.Locator(".bulk-bar__status").TextContent()
	require.NoError(t, err)
	assert.Contains(t, text, "Too many entries selected to export")
	assert.Contains(t, text, "Export CSV")

	described, err := exportBtn.GetAttribute("aria-describedby")
	require.NoError(t, err)
	assert.Equal(t, "bulk-bar-status", described)

	// Deselecting rows until the body fits enables Export again.
	require.NoError(t, page.Locator("input[data-select-all-visible]").Uncheck())
	require.NoError(t, page.Locator("input[data-bulk]").First().Check())
	disabled, err = exportBtn.IsDisabled()
	require.NoError(t, err)
	assert.False(t, disabled)
}

// TestExport_FilterLinkKeepsTypedFilter types into the list's text filter,
// activates "Export CSV" in the header with Enter and checks that the file
// holds exactly the rows the browser left visible. This pins the server's
// "q" rule against the real filter script.
func TestExport_FilterLinkKeepsTypedFilter(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())

	for _, tc := range []struct{ path, query string }{
		{"/users", "  BulkUser01 "},
		{"/groups", "DEV"},
		{"/users", ""},
	} {
		tp.Navigate(tc.path)
		require.NoError(t, page.Locator("[data-search-input]").Fill(tc.query))
		// The filter script debounces input; wait until the visible rows
		// match the query before reading them.
		_, err := page.WaitForFunction(`(q) => {
			q = q.toLowerCase().trim();
			const rows = [...document.querySelectorAll("[data-search-item]")];
			return rows.every(r => r.hidden === !((r.dataset.searchText || "").toLowerCase().includes(q)));
		}`, tc.query)
		require.NoError(t, err)

		visible, err := page.Locator("[data-search-item]:not([hidden]) input[data-bulk]").EvaluateAll(`els => els.map(e => e.value)`)
		require.NoError(t, err)
		var want []string
		for _, v := range visible.([]any) {
			want = append(want, v.(string))
		}
		require.NotEmpty(t, want, "%s q=%q: the filter must leave rows to compare", tc.path, tc.query)

		link := page.Locator("a[data-export-link]")
		require.NoError(t, link.Focus())
		dl, err := page.ExpectDownload(func() error { return page.Keyboard().Press("Enter") })
		require.NoError(t, err)

		header, records := readDownload(t, dl)
		assert.ElementsMatch(t, want, dnColumn(t, header, records), "%s q=%q", tc.path, tc.query)
	}
}

// TestExport_FilterLinkHrefFollowsTypedFilter reads the href of the
// "Export CSV" link without activating it, because a middle click, "Open
// in new tab", "Copy link" and dragging use the href as it stands. It must
// carry the typed text as q after typing, follow a change, and lose q when
// the filter is cleared with Escape.
func TestExport_FilterLinkHrefFollowsTypedFilter(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users?show-disabled=1")

	input := page.Locator("[data-search-input]")
	link := page.Locator("a[data-export-link]")
	query := func() url.Values {
		t.Helper()
		href, err := link.GetAttribute("href")
		require.NoError(t, err)
		u, err := url.Parse(href)
		require.NoError(t, err)
		assert.Equal(t, "/export/users.csv", u.Path)
		assert.Equal(t, "1", u.Query().Get("show-disabled"), "the list's own filters stay in the href")

		return u.Query()
	}

	require.NoError(t, input.Fill(" BulkUser01 "))
	assert.Equal(t, "BulkUser01", query().Get("q"), "after typing")

	require.NoError(t, input.Fill("DEV"))
	assert.Equal(t, "DEV", query().Get("q"), "after changing the text")

	require.NoError(t, input.Press("Escape"))
	assert.False(t, query().Has("q"), "after clearing with Escape")

	require.NoError(t, input.Fill("x"))
	require.NoError(t, input.Fill(""))
	assert.False(t, query().Has("q"), "after deleting the text")
}

// TestExport_SelectionNeedsCSRFTokenInProduction posts a selection export
// through the routes NewApp registers, once without and once with the
// page's CSRF token. The unit test of the same rule runs on a hand-wired
// harness; this one fails if setupRoutes leaves the CSRF middleware out.
func TestExport_SelectionNeedsCSRFTokenInProduction(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	dn, err := page.Locator("input[data-bulk]").First().GetAttribute("value")
	require.NoError(t, err)

	post := func(withToken bool) int {
		status, err := page.Evaluate(`async ([dn, withToken]) => {
			const body = new URLSearchParams();
			if (withToken) body.append("csrf_token", document.querySelector("main[data-csrf]").getAttribute("data-csrf"));
			body.append("target_dn", dn);
			const res = await fetch("/export/users.csv", {method: "POST", body, credentials: "same-origin"});
			return res.status;
		}`, []any{dn, withToken})
		require.NoError(t, err)

		code, ok := status.(int)
		require.True(t, ok, "fetch status: %#v", status)

		return code
	}

	assert.Equal(t, 403, post(false), "a selection export without the CSRF token must be refused")
	assert.Equal(t, 200, post(true), "the same request with the page's token must pass")
}

// TestExport_PickerChoosesFormatAndColumns works the format and column
// picker with the keyboard: it chooses JSON with the arrow keys, unchecks
// the email column with Space, and checks that the header link's href and
// label follow without a click, that the link downloads that file, and
// that the selection export uses the same choice.
func TestExport_PickerChoosesFormatAndColumns(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	summary := page.Locator("[data-export-options] > summary")
	require.NoError(t, summary.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	picker := page.Locator("[data-export-options]")
	open, err := picker.Evaluate("el => el.open", nil)
	require.NoError(t, err)
	require.Equal(t, true, open, "Enter on the summary opens the picker")
	name, err := summary.TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Format and columns", name, "the visible text is the accessible name")

	require.NoError(t, page.Locator("input[data-export-format][value=csv]").Focus())
	require.NoError(t, page.Keyboard().Press("ArrowRight"))
	require.NoError(t, page.Locator("input[data-export-column][value=mail]").Focus())
	require.NoError(t, page.Keyboard().Press("Space"))

	link := page.Locator("a[data-export-link]")
	href, err := link.GetAttribute("href")
	require.NoError(t, err)
	u, err := url.Parse(href)
	require.NoError(t, err)
	assert.Equal(t, "/export/users.json", u.Path)
	assert.Equal(t, "cn,username,displayName,title,department,description,enabled,lastLogon,memberOf,dn",
		u.Query().Get("columns"))
	label, err := link.TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Export JSON", label)

	// Escape closes the picker and returns focus to its summary.
	require.NoError(t, page.Keyboard().Press("Escape"))
	open, err = picker.Evaluate("el => el.open", nil)
	require.NoError(t, err)
	assert.Equal(t, false, open, "Escape closes the picker")
	focused, err := summary.Evaluate("el => el === document.activeElement", nil)
	require.NoError(t, err)
	assert.Equal(t, true, focused)

	require.NoError(t, link.Focus())
	dl, err := page.ExpectDownload(func() error { return page.Keyboard().Press("Enter") })
	require.NoError(t, err)
	assert.Equal(t, "users.json", dl.SuggestedFilename())
	objects := readJSONDownload(t, dl)
	require.NotEmpty(t, objects)
	assert.NotContains(t, objects[0], "mail")
	assert.Contains(t, objects[0], "dn")

	box := page.Locator("input[data-bulk]").First()
	require.NoError(t, box.Focus())
	require.NoError(t, page.Keyboard().Press("Space"))
	dn, err := box.GetAttribute("value")
	require.NoError(t, err)

	exportBtn := page.Locator(".bulk-bar button[data-bulk-export-action]")
	require.NoError(t, exportBtn.Focus())
	dl, err = page.ExpectDownload(func() error { return page.Keyboard().Press("Enter") })
	require.NoError(t, err)
	assert.Equal(t, "users.json", dl.SuggestedFilename())
	objects = readJSONDownload(t, dl)
	require.Len(t, objects, 1)
	assert.Equal(t, dn, objects[0]["dn"])
	assert.NotContains(t, objects[0], "mail")
}

func readJSONDownload(t *testing.T, dl playwright.Download) []map[string]any {
	t.Helper()

	path, err := dl.Path()
	require.NoError(t, err)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)

	var objects []map[string]any
	require.NoError(t, json.Unmarshal(raw, &objects), string(raw))

	return objects
}

// TestExport_StatusCountsSkippedRecords answers the selection export with
// a file that left one entry out (X-Export-Skipped), the way LDIF does
// for an entry without values: the status must count the records in the
// file and say why the other one is missing.
func TestExport_StatusCountsSkippedRecords(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	require.NoError(t, page.Route("**/export/users.csv", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{
			Status:      playwright.Int(200),
			ContentType: playwright.String("text/csv; charset=utf-8"),
			Headers:     map[string]string{"X-Export-Omitted": "0", "X-Export-Skipped": "1"},
			Body:        "\uFEFF\"DN\"\r\n",
		})
	}))

	checks := page.Locator("input[data-bulk]")
	for i := range 2 {
		require.NoError(t, checks.Nth(i).Focus())
		require.NoError(t, page.Keyboard().Press("Space"))
	}

	exportBtn := page.Locator(".bulk-bar button[data-bulk-export-action]")
	require.NoError(t, exportBtn.Focus())
	_, err := page.ExpectDownload(func() error { return page.Keyboard().Press("Enter") })
	require.NoError(t, err)

	status := page.Locator(".bulk-bar__status")
	_, err = page.WaitForFunction(`() => (document.querySelector(".bulk-bar__status").textContent || "").startsWith("Exported")`, nil)
	require.NoError(t, err)
	text, err := status.TextContent()
	require.NoError(t, err)
	assert.Equal(t, "Exported 1 user. 1 selected entry had no value in the chosen columns and is not in the file.", text)
}

// TestExport_StatusShowsRefusal answers the selection export the way the
// server refuses one over EXPORT_MAX_ENTRIES: 422 with a plain-text
// reason. The bar must show that reason, not a generic failure.
func TestExport_StatusShowsRefusal(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	tp.Navigate("/users")

	const reason = "This export holds 2 entries; this server exports at most 1 at once. " +
		"Narrow the filters or select fewer entries."
	require.NoError(t, page.Route("**/export/users.csv", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{
			Status:      playwright.Int(422),
			ContentType: playwright.String("text/plain; charset=utf-8"),
			Body:        reason,
		})
	}))

	checks := page.Locator("input[data-bulk]")
	for i := range 2 {
		require.NoError(t, checks.Nth(i).Focus())
		require.NoError(t, page.Keyboard().Press("Space"))
	}

	require.NoError(t, page.Locator(".bulk-bar button[data-bulk-export-action]").Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))

	_, err := page.WaitForFunction(`() => !(document.querySelector(".bulk-bar__status").textContent || "").startsWith("Exporting")`, nil)
	require.NoError(t, err)
	text, err := page.Locator(".bulk-bar__status").TextContent()
	require.NoError(t, err)
	assert.Equal(t, reason, text)
}

// TestExport_PickerFitsShortViewport opens the picker in a window too
// short for its options. The page itself does not scroll (the list shell
// sets overflow: hidden), so the panel must end inside the window and
// scroll on its own, keeping the last column reachable.
func TestExport_PickerFitsShortViewport(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())
	require.NoError(t, page.SetViewportSize(1280, 420))
	tp.Navigate("/users")

	require.NoError(t, page.Locator("[data-export-options] > summary").Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))

	panel := page.Locator(".list-page__export-panel")
	fits, err := panel.Evaluate(`el => {
		const r = el.getBoundingClientRect();
		return { bottom: r.bottom, vh: window.innerHeight, scrolls: el.scrollHeight > el.clientHeight };
	}`, nil)
	require.NoError(t, err)
	m := fits.(map[string]any)
	assert.LessOrEqual(t, toFloat(m["bottom"]), toFloat(m["vh"]), "the panel ends inside the window")
	assert.Equal(t, true, m["scrolls"], "the panel scrolls its options")

	last := page.Locator("input[data-export-column][value=dn]")
	require.NoError(t, last.Focus())
	// Focus scrolls the panel, not the page: the last column shows inside
	// the panel's box and inside the window.
	inside, err := last.Evaluate(`el => {
		const box = el.closest(".list-page__export-panel").getBoundingClientRect();
		const r = el.getBoundingClientRect();
		return r.bottom <= box.bottom && r.bottom <= window.innerHeight && document.scrollingElement.scrollTop === 0;
	}`, nil)
	require.NoError(t, err)
	assert.Equal(t, true, inside, "the last column can be reached inside the panel")
}
