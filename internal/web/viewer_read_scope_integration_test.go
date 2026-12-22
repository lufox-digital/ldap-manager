//go:build integration

package web

// Reproduction for a read-scope defect: the interactive views must show a
// signed-in user only what that user's own LDAP bind may read, even when a
// service account with wider read access fills the background cache.
//
// The directory runs in its own container because the test needs access
// rules (olcAccess) that differ from the shared integration directory:
//   - cn=svc-reader may read every entry and attribute,
//   - ordinary users may read the default public attributes of entries, but
//     not the entry cn=hidden-marker and not the group attribute "member".

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/session"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/netresearch/ldap-manager/internal/integration"
)

const (
	scopeBaseDN     = "dc=scope,dc=test"
	scopeAdminPass  = "admin"
	scopeReaderDN   = "cn=svc-reader," + scopeBaseDN
	scopeReaderPass = "readerpass"
	scopeViewerDN   = "cn=viewer,ou=users," + scopeBaseDN
	scopeViewerPass = "viewerpass"
	scopeHiddenCN   = "hidden-marker"
	scopeHiddenDN   = "cn=" + scopeHiddenCN + ",ou=users," + scopeBaseDN
	scopeGroupDN    = "cn=staff,ou=groups," + scopeBaseDN
)

// scopeHiddenACL is appended to the mdb database entry at bootstrap, before
// the image's own rules (65-database-acl). It hides one entry from everybody
// except the service reader.
const scopeHiddenACL = "olcAccess: to dn.exact=\"" + scopeHiddenDN + "\"\n" +
	"  by dn.exact=\"" + scopeReaderDN + "\" read\n" +
	"  by * none\n"

// startScopeDirectory starts an OpenLDAP container with a database readonly
// account (the service reader) and the hidden-entry rule above.
func startScopeDirectory(t *testing.T) *ldapIntegrationEnv {
	t.Helper()

	return startScopeDirectoryWith(t, scopeHiddenACL)
}

// startScopeDirectoryWith is startScopeDirectory with other access rules in
// front of the image's own.
func startScopeDirectoryWith(t *testing.T, acl string) *ldapIntegrationEnv {
	t.Helper()

	ctx := context.Background()
	req := testcontainers.ContainerRequest{
		Image:        integration.OpenLDAPImage,
		ExposedPorts: []string{"389/tcp"},
		Env: map[string]string{
			"OPENLDAP_URLS":                                    "ldap://:389 ldapi:///",
			"OPENLDAP_BOOTSTRAP_ORGANIZATION":                  "Scope Test",
			"OPENLDAP_BOOTSTRAP_SUFFIX":                        scopeBaseDN,
			"OPENLDAP_BOOTSTRAP_DATA_ROOT_PASSWORD_HASHED":     scopeAdminPass,
			"OPENLDAP_BOOTSTRAP_CONFIG_ROOT_PASSWORD_HASHED":   scopeAdminPass,
			"OPENLDAP_BOOTSTRAP_DATA_READONLY":                 "true",
			"OPENLDAP_BOOTSTRAP_DATA_READONLY_DN":              scopeReaderDN,
			"OPENLDAP_BOOTSTRAP_DATA_READONLY_PASSWORD_HASHED": scopeReaderPass,
		},
		Files: []testcontainers.ContainerFile{{
			Reader:            strings.NewReader(acl),
			ContainerFilePath: "/container/services/openldap-bootstrap/assets/ldif/config/custom/63-hidden-entry-acl.ldif",
			FileMode:          0o644,
		}},
		WaitingFor: wait.ForLog("slapd starting").WithStartupTimeout(60 * time.Second),
	}

	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })

	host, err := c.Host(ctx)
	require.NoError(t, err)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := c.MappedPort(ctx, "389")
	require.NoError(t, err)
	port, err := strconv.Atoi(mapped.Port())
	require.NoError(t, err)

	env := newLDAPIntegrationEnv(host, port)
	env.baseDN = scopeBaseDN
	env.config.BaseDN = scopeBaseDN
	env.adminDN = "cn=admin," + scopeBaseDN
	env.adminPass = scopeAdminPass

	seedScopeDirectory(t, env)

	// The app's service account is the reader, not the root DN.
	env.adminDN = scopeReaderDN
	env.adminPass = scopeReaderPass

	return env
}

func seedScopeDirectory(t *testing.T, env *ldapIntegrationEnv) {
	t.Helper()

	l := dialScope(t, env)
	require.NoError(t, l.Bind(env.adminDN, env.adminPass))

	for _, ou := range []string{"users", "groups"} {
		add := goldap.NewAddRequest(fmt.Sprintf("ou=%s,%s", ou, scopeBaseDN), nil)
		add.Attribute("objectClass", []string{"organizationalUnit", "top"})
		add.Attribute("ou", []string{ou})
		require.NoError(t, l.Add(add))
	}

	for _, u := range []struct{ dn, cn, pass string }{
		{scopeViewerDN, "viewer", scopeViewerPass},
		{scopeHiddenDN, scopeHiddenCN, "hiddenpass"},
	} {
		add := goldap.NewAddRequest(u.dn, nil)
		add.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
		add.Attribute("cn", []string{u.cn})
		add.Attribute("sn", []string{u.cn})
		add.Attribute("uid", []string{u.cn})
		add.Attribute("userPassword", []string{u.pass})
		require.NoError(t, l.Add(add))
	}

	add := goldap.NewAddRequest(scopeGroupDN, nil)
	add.Attribute("objectClass", []string{"groupOfNames", "top"})
	add.Attribute("cn", []string{"staff"})
	add.Attribute("member", []string{scopeViewerDN, scopeHiddenDN})
	require.NoError(t, l.Add(add))
}

func dialScope(t *testing.T, env *ldapIntegrationEnv) *goldap.Conn {
	t.Helper()

	l, err := goldap.DialURL(fmt.Sprintf("ldap://%s:%d", env.host, env.port))
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })

	return l
}

// scopeSearch returns the entries a bind as dn/pass sees for filter, with the
// requested attributes.
func scopeSearch(t *testing.T, env *ldapIntegrationEnv, dn, pass, filter string, attrs ...string) []*goldap.Entry {
	t.Helper()

	l := dialScope(t, env)
	require.NoError(t, l.Bind(dn, pass))

	res, err := l.Search(goldap.NewSearchRequest(scopeBaseDN, goldap.ScopeWholeSubtree,
		goldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil))
	require.NoError(t, err)

	return res.Entries
}

func scopeViewerSession(t *testing.T, store *session.Store) []*http.Cookie {
	t.Helper()

	return scopeSessionWith(t, store, scopeViewerDN, scopeViewerPass)
}

func scopeSessionWith(t *testing.T, store *session.Store, dn, password string) []*http.Cookie {
	t.Helper()

	mini := fiber.New()
	mini.Get("/set-session", func(c fiber.Ctx) error {
		sess, err := store.Get(c)
		if err != nil {
			return err
		}
		sess.Set("dn", dn)
		sess.Set("password", password)
		sess.Set("username", "viewer")

		return sess.Save()
	})

	resp, err := mini.Test(httptest.NewRequestWithContext(context.Background(), "GET", "/set-session", http.NoBody))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotEmpty(t, resp.Cookies())

	return resp.Cookies()
}

type scopeStatus struct {
	code     int
	location string
}

func scopeBodyWithLocation(t *testing.T, app *App, path string, cookies []*http.Cookie) (scopeStatus, string) {
	t.Helper()

	resp := makeLDAPAuthRequest(t, app, path, cookies)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return scopeStatus{code: resp.StatusCode, location: resp.Header.Get("Location")}, string(body)
}

func scopeBody(t *testing.T, app *App, path string, cookies []*http.Cookie) (int, string) {
	t.Helper()

	resp := makeLDAPAuthRequest(t, app, path, cookies)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, string(body)
}

func TestViewerReadScope_Integration(t *testing.T) {
	env := startScopeDirectory(t)

	// Precondition: the directory enforces the intended rules on direct binds.
	require.Len(t, scopeSearch(t, env, scopeReaderDN, scopeReaderPass, "(cn="+scopeHiddenCN+")", "cn"), 1,
		"the service reader must see the hidden entry")
	require.Empty(t, scopeSearch(t, env, scopeViewerDN, scopeViewerPass, "(cn="+scopeHiddenCN+")", "cn"),
		"the viewer's own bind must not see the hidden entry")
	viewerGroups := scopeSearch(t, env, scopeViewerDN, scopeViewerPass, "(cn=staff)", "member")
	require.Len(t, viewerGroups, 1, "the viewer's own bind must see the group entry")
	require.Empty(t, viewerGroups[0].GetAttributeValues("member"),
		"the viewer's own bind must not read the group's member attribute")

	app, store := setupLDAPTestApp(t, env)
	cookies := scopeViewerSession(t, store)

	// Positive control: the pages are filled from the viewer's own bind, so
	// an empty page cannot pass the checks below by accident.
	status, body := scopeBody(t, app, "/users", cookies)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, body, scopeViewerDN, "the viewer's own entry must be listed")

	// Routes that render directory data. Each must render an entry the
	// viewer may read, and none may show the hidden entry.
	for _, route := range []struct{ path, readable string }{
		{"/", ""},
		{"/users", scopeViewerDN},
		{"/users?show-disabled=1", scopeViewerDN},
		{"/groups", scopeGroupDN},
		{"/groups/" + url.PathEscape(scopeGroupDN), "staff"},
		{"/api/search-index.json", scopeViewerDN},
		{"/api/graph.json?entity=" + url.QueryEscape(scopeGroupDN), scopeGroupDN},
		{"/api/graph.json?entity=" + url.QueryEscape(scopeViewerDN), scopeViewerDN},
		{"/export/users.csv", scopeViewerDN},
		{"/export/users.csv?show-disabled=1", scopeViewerDN},
		{"/export/groups.csv", scopeGroupDN},
		{"/export/users.json?show-disabled=1", scopeViewerDN},
		{"/export/users.ldif?show-disabled=1", scopeViewerDN},
		{"/export/groups.json", scopeGroupDN},
		{"/export/groups.ldif", scopeGroupDN},
		{"/compare?type=user&a=" + url.QueryEscape(scopeViewerDN), scopeViewerDN},
	} {
		t.Run("no hidden entry in "+route.path, func(t *testing.T) {
			status, body := scopeBody(t, app, route.path, cookies)
			require.Equal(t, http.StatusOK, status)
			require.Contains(t, body, route.readable)
			require.NotContains(t, body, scopeHiddenCN)
		})
	}

	t.Run("selection export leaves out the hidden entry and counts it", func(t *testing.T) {
		form := url.Values{"target_dn": {scopeViewerDN, scopeHiddenDN}}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/export/users.csv",
			strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := app.fiber.Test(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, "1", resp.Header.Get(exportOmittedHeader), "the hidden DN is counted as left out")
		require.Contains(t, string(body), scopeViewerDN)
		require.NotContains(t, string(body), scopeHiddenCN)
	})

	t.Run("hidden entry detail is not found", func(t *testing.T) {
		// The 404 page echoes the requested path, so the body names the
		// entry the viewer typed; it must be the not-found page, not the
		// entry's detail page.
		status, body := scopeBody(t, app, "/users/"+url.PathEscape(scopeHiddenDN), cookies)
		require.Equal(t, http.StatusNotFound, status)
		require.Contains(t, body, "Page not found")
	})

	t.Run("comparison treats the hidden entry like a missing one", func(t *testing.T) {
		// A hidden user answers exactly like a user that does not exist,
		// whichever side it is on, so the page cannot probe for entries.
		missingDN := "cn=never-existed,ou=users," + scopeBaseDN
		for _, side := range []string{"a", "b"} {
			compare := func(other string) string {
				if side == "a" {
					return "/compare?type=user&a=" + url.QueryEscape(other) + "&b=" + url.QueryEscape(scopeViewerDN)
				}

				return "/compare?type=user&a=" + url.QueryEscape(scopeViewerDN) + "&b=" + url.QueryEscape(other)
			}

			hiddenStatus, hiddenBody := scopeBody(t, app, compare(scopeHiddenDN), cookies)
			missingStatus, missingBody := scopeBody(t, app, compare(missingDN), cookies)

			require.Equal(t, http.StatusNotFound, hiddenStatus)
			require.Equal(t, missingStatus, hiddenStatus)
			require.Equal(t, missingBody, hiddenBody)
			require.NotContains(t, hiddenBody, scopeHiddenCN)
		}
	})

	t.Run("password-expiry roster lists only what the admin's bind reads", func(t *testing.T) {
		app.adminCheck = func(string) bool { return true }
		defer func() { app.adminCheck = nil }()

		status, body := scopeBody(t, app, "/password-expiry?show=all", cookies)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, "viewer", "the roster must list the admin's own entry")
		require.NotContains(t, body, scopeHiddenCN)
	})

	t.Run("rejected credentials go back to the login page", func(t *testing.T) {
		wrong := scopeSessionWith(t, store, scopeViewerDN, "wrong-password")
		status, _ := scopeBodyWithLocation(t, app, "/users", wrong)
		require.Equal(t, http.StatusSeeOther, status.code)
		require.Equal(t, "/login", status.location)
	})

	t.Run("hidden group attribute is not shown", func(t *testing.T) {
		// The viewer is a member of cn=staff, but the viewer's bind cannot
		// read the group's member attribute, so no page may link the two.
		_, body := scopeBody(t, app, "/api/graph.json?entity="+url.QueryEscape(scopeGroupDN), cookies)
		require.Contains(t, body, scopeGroupDN, "the group itself must be in its graph")
		require.NotContains(t, body, scopeViewerDN)
	})

	t.Run("hidden entry graph is not found", func(t *testing.T) {
		status, _ := scopeBody(t, app, "/api/graph.json?entity="+url.QueryEscape(scopeHiddenDN), cookies)
		require.Equal(t, http.StatusNotFound, status)
	})

	// Runs last: it changes the viewer's password in the directory.
	t.Run("a password changed outside the app ends the session at the next bind", func(t *testing.T) {
		session := scopeViewerSession(t, store)
		status, _ := scopeBody(t, app, "/users", session)
		require.Equal(t, http.StatusOK, status, "the snapshot is read with the old password")

		l := dialScope(t, env)
		require.NoError(t, l.Bind("cn=admin,"+scopeBaseDN, scopeAdminPass))
		change := goldap.NewModifyRequest(scopeViewerDN, nil)
		change.Replace("userPassword", []string{"changed-elsewhere"})
		require.NoError(t, l.Modify(change))

		app.adminCheck = func(string) bool { return true }
		defer func() { app.adminCheck = nil }()

		// The roster binds again and the directory rejects the old password.
		got, _ := scopeBodyWithLocation(t, app, "/password-expiry", session)
		require.Equal(t, http.StatusSeeOther, got.code)
		require.Equal(t, "/login", got.location)

		// The session is gone, so the stored snapshot is not served to it.
		got, _ = scopeBodyWithLocation(t, app, "/users", session)
		require.Equal(t, http.StatusSeeOther, got.code)
		require.Equal(t, "/login", got.location)
	})
}
