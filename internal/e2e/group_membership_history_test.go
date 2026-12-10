//go:build e2e

package e2e

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/web/static"
)

func TestGroupMembershipControlsAfterHistoryRestore(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(static.Static))))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html lang="en"><head><title>History test</title>
<script defer src="/static/vendor/htmx.min.js"></script>
<script defer src="/static/js/v2-drawer.js"></script>
</head><body>
<a href="/other" hx-get="/other" hx-target="#drawer" hx-push-url="true">Other user</a>
<aside id="drawer">
  <div data-group-search hidden><input type="search" aria-label="Search group memberships"><p role="status"></p></div>
  <ul id="user-group-memberships"><li><a href="#first">First group</a></li><li><a href="#second">Second group</a></li></ul>
  <button type="button" aria-controls="user-group-memberships" aria-expanded="false" data-group-preview="1" hidden>Show more groups (1)</button>
</aside></body></html>`)
	})
	mux.HandleFunc("GET /other", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<h2>Other user details</h2>`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	browser := NewTestBrowser(t, DefaultTestConfig())
	defer browser.Close()
	page := browser.NewPage(t)
	_, err := page.Goto(server.URL)
	require.NoError(t, err)
	_, err = page.Evaluate(`() => {
  document.body.addEventListener('htmx:historyRestore', (event) => {
    window.membershipHistoryRestored = !event.detail.cacheMiss;
  });
}`)
	require.NoError(t, err)

	require.NoError(t, page.GetByText("Other user", playwright.PageGetByTextOptions{Exact: playwright.Bool(true)}).Click())
	require.NoError(t, page.GetByText("Other user details").WaitFor())
	_, err = page.GoBack()
	require.NoError(t, err)
	_, err = page.WaitForFunction(`() => window.membershipHistoryRestored === true`, nil)
	require.NoError(t, err)

	search := page.Locator("#drawer input[type=search]")
	require.NoError(t, search.Fill("Second"))
	require.NoError(t, page.GetByText("1 of 2 groups").WaitFor())
	require.NoError(t, search.Fill(""))
	require.NoError(t, page.GetByText("Show more groups (1)").Click())
	require.NoError(t, page.GetByText("Second group").WaitFor())
	require.NoError(t, page.GetByText("Show fewer groups").Click())
	require.NoError(t, page.GetByText("Second group").WaitFor(playwright.LocatorWaitForOptions{State: playwright.WaitForSelectorStateHidden}))
}
