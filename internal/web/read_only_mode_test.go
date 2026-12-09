package web

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestReadOnlyModeKeepsBrowsingAndHidesWriteControls(t *testing.T) {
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

	for _, tc := range []struct {
		path string
		text string
	}{
		{path: "/users", text: "usr-alice"},
		{path: "/groups", text: "grp-mid"},
		{path: "/computers", text: "ws01"},
		{path: "/users/" + url.PathEscape(fxAliceDN), text: mail},
		{path: "/groups/" + url.PathEscape(fxMidDN), text: "grp-leaf"},
		{path: "/computers/" + url.PathEscape(computerDN), text: "ws01"},
		{path: "/users/" + url.PathEscape(fxAliceDN) + "?fragment=drawer", text: mail},
		{path: "/groups/" + url.PathEscape(fxMidDN) + "?fragment=drawer", text: "usr-alice"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			status, body := getBody(t, app, tc.path, cookies, map[string]string{"HX-Request": "true"})
			require.Equal(t, http.StatusOK, status)
			assert.Contains(t, body, tc.text)
			if strings.HasPrefix(tc.path, "/users/") {
				assert.Contains(t, body, `data-group-search hidden`)
				assert.Contains(t, body, `data-group-preview="20"`)
				assert.Contains(t, body, "read-only group 20")
			}
			for _, control := range []string{
				`data-bulk-scope=`, `data-bulk`, `data-select-all-visible`, `class="kv-edit"`,
				`class="drawer__add-form"`, `class="drawer__tag-remove-form"`, `drawer__section--actions`,
			} {
				assert.NotContains(t, body, control)
			}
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
