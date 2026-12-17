package web

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

func TestReadOnlyModeBlocksDirectoryWrites(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.readOnlyMode = true
	cookies := createAuthSession(t, app, store)

	for _, path := range []string{
		"/users/bulk?action=delete",
		"/groups/bulk?action=add-members",
		"/computers/bulk?action=disable",
		"/users/" + url.PathEscape(fxAliceDN),
		"/groups/" + url.PathEscape(fxMidDN),
	} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
			resp, err := app.fiber.Test(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.Contains(t, string(body), "read-only mode")
		})
	}
}

// readOnlyWriteControls are the markers of every directory write control:
// the bulk toolbar builds its write actions only from data-bulk-writes and
// data-bulk-disable (v2-bulk.js), the drawers carry the edit forms.
var readOnlyWriteControls = []string{
	`data-bulk-writes`, `data-bulk-disable`, `class="kv-edit"`,
	`class="drawer__add-form"`, `class="drawer__tag-remove-form"`, `drawer__section--actions`,
}

// readOnlySelectionControls are the row selection markers. Before the CSV
// export (#755) only the write actions used the selection, so read-only
// mode hid it; now the list pages keep it for the selection export.
var readOnlySelectionControls = []string{`data-bulk-scope=`, `data-bulk`, `data-select-all-visible`}

// readOnlyFixtureApp seeds the read-only browsing fixture and returns the
// session cookies and the pages to check. list marks the three list pages,
// the only pages with row selection.
func readOnlyFixtureApp(t *testing.T) (*App, []*http.Cookie, []readOnlyPage) {
	t.Helper()

	app, store := setupFullTestApp(t)
	app.readOnlyMode = true
	app.ldapConfig.IsActiveDirectory = true
	const computerDN = "cn=ws01,ou=computers,dc=test,dc=local"
	computer := cachetest.NewComputerWithDN(computerDN, "ws01", "ws01$", true, nil)
	users := fixtureUsers()
	mail := "alice@example.com"
	users[0].Mail = &mail
	groups := fixtureGroups()
	for i := 1; i <= 20; i++ {
		name := fmt.Sprintf("read-only group %02d", i)
		dn := "cn=" + name + ",ou=groups,dc=test,dc=local"
		groups = append(groups, cachetest.NewGroupWithDN(dn, name, []string{fxAliceDN}))
	}
	cachetest.Seed(app.ldapCache, users, groups, []ldap.Computer{computer})
	cookies := createAuthSession(t, app, store)

	return app, cookies, []readOnlyPage{
		{path: "/users", text: "usr-alice", list: true},
		{path: "/groups", text: "grp-mid", list: true},
		{path: "/computers", text: "ws01", list: true},
		{path: "/users/" + url.PathEscape(fxAliceDN), text: mail},
		{path: "/groups/" + url.PathEscape(fxMidDN), text: "grp-leaf"},
		{path: "/computers/" + url.PathEscape(computerDN), text: "ws01"},
		{path: "/users/" + url.PathEscape(fxAliceDN) + "?fragment=drawer", text: mail},
		{path: "/groups/" + url.PathEscape(fxMidDN) + "?fragment=drawer", text: "usr-alice"},
	}
}

type readOnlyPage struct {
	path string
	text string
	list bool
}

// TestReadOnlyModeKeepsBrowsingAndHidesWriteControls proves that no page
// offers a directory write in read-only mode. The list pages keep their
// row selection, whose only action there is the CSV export: they carry
// data-bulk-export and the checkboxes, and none of the write markers.
func TestReadOnlyModeKeepsBrowsingAndHidesWriteControls(t *testing.T) {
	app, cookies, pages := readOnlyFixtureApp(t)

	for _, tc := range pages {
		t.Run(tc.path, func(t *testing.T) {
			status, body := getBody(t, app, tc.path, cookies, map[string]string{"HX-Request": "true"})
			require.Equal(t, http.StatusOK, status)
			assert.Contains(t, body, tc.text)
			if strings.HasPrefix(tc.path, "/users/") {
				assert.Contains(t, body, `data-group-search hidden`)
				assert.Contains(t, body, `data-group-preview="20"`)
				assert.Contains(t, body, "read-only group 20")
			}
			for _, control := range readOnlyWriteControls {
				assert.NotContains(t, body, control)
			}
			assertReadOnlySelection(t, body, tc.list)
		})
	}
}

// assertReadOnlySelection checks the selection markup of a read-only page:
// a list page keeps it for the export, every other page has none.
func assertReadOnlySelection(t *testing.T, body string, list bool) {
	t.Helper()

	if list {
		for _, control := range []string{`data-bulk-export="`, `data-select-all-visible`, `class="list-row__check"`} {
			assert.Contains(t, body, control, "read-only list keeps the selection for the export")
		}

		return
	}
	for _, control := range readOnlySelectionControls {
		assert.NotContains(t, body, control)
	}
}

// TestReadOnlyModeWithExportDisabledHidesSelection keeps the assertion the
// read-only test made before the export existed: with DISABLE_EXPORT set,
// no page in read-only mode carries a selection or write control.
func TestReadOnlyModeWithExportDisabledHidesSelection(t *testing.T) {
	app, cookies, pages := readOnlyFixtureApp(t)
	app.exportDisabled = true

	for _, tc := range pages {
		t.Run(tc.path, func(t *testing.T) {
			status, body := getBody(t, app, tc.path, cookies, map[string]string{"HX-Request": "true"})
			require.Equal(t, http.StatusOK, status)
			assert.Contains(t, body, tc.text)
			for _, control := range append(slices.Clone(readOnlySelectionControls), readOnlyWriteControls...) {
				assert.NotContains(t, body, control)
			}
			assert.NotContains(t, body, `data-export-link`)
		})
	}
}

func TestReadOnlyModeAllowsPinAndUnpin(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.readOnlyMode = true
	cookies := createAuthSession(t, app, store)
	const viewerDN = "cn=john.doe,ou=users,dc=test,dc=com"
	form := url.Values{"target": {fxMidDN}}

	for _, endpoint := range []string{"/pin", "/unpin"} {
		req := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		resp, err := app.fiber.Test(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusNoContent, resp.StatusCode)
		pinned, err := app.pinnedStore.IsPinned(viewerDN, fxMidDN)
		require.NoError(t, err)
		assert.Equal(t, endpoint == "/pin", pinned)
	}
}
