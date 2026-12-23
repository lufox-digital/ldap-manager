//go:build integration

package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

const guestStaffDN = "ou=staff," + scopeBaseDN

// guestACL opens a part of the directory to anonymous binds: below ou=staff
// everything but mail, and not the entry secret-person. The entry below
// ou=internal is readable too, but outside the base that the application opens.
const guestACL = "olcAccess: to dn.exact=\"cn=secret-person," + guestStaffDN + "\"\n" +
	"  by users read\n  by anonymous none\n" +
	"olcAccess: to dn.subtree=\"" + guestStaffDN + "\" attrs=mail\n" +
	"  by users read\n  by anonymous none\n" +
	"olcAccess: to dn.subtree=\"" + guestStaffDN + "\" attrs=userPassword\n" +
	"  by anonymous auth\n  by * none\n" +
	"olcAccess: to dn.subtree=\"" + guestStaffDN + "\"\n  by * read\n" +
	"olcAccess: to dn.subtree=\"ou=internal," + scopeBaseDN + "\"\n  by * read\n"

func seedGuestDirectory(t *testing.T, env *ldapIntegrationEnv) {
	t.Helper()

	l := dialScope(t, env)
	require.NoError(t, l.Bind("cn=admin,"+scopeBaseDN, scopeAdminPass))

	for _, ou := range []string{"staff", "internal"} {
		add := goldap.NewAddRequest("ou="+ou+","+scopeBaseDN, nil)
		add.Attribute("objectClass", []string{"organizationalUnit", "top"})
		add.Attribute("ou", []string{ou})
		require.NoError(t, l.Add(add))
	}

	// Not in the order of the names, so a list in order was sorted. The hyphen
	// keeps the numbers from matching a part of a random hex id by chance.
	for _, a := range [][3]string{
		{"uid=private-uid," + guestStaffDN, "uid-person", "4712-0"},
		{"cn=secret-person," + guestStaffDN, "secret-person", "4713-0"},
		{"cn=open-person," + guestStaffDN, "open-person", "4711-0"},
		{"cn=internal-person,ou=internal," + scopeBaseDN, "internal-person", "4714-0"},
	} {
		add := goldap.NewAddRequest(a[0], nil)
		add.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
		add.Attribute("cn", []string{a[1]})
		add.Attribute("sn", []string{"surname-" + a[1]})
		add.Attribute("telephoneNumber", []string{a[2]})
		add.Attribute("mail", []string{a[1] + "@hidden.test"})
		add.Attribute("description", []string{"not-opened"})

		if strings.HasPrefix(a[0], "uid=") {
			add.Attribute("uid", []string{"private-uid"})
		}

		require.NoError(t, l.Add(add))
	}
}

func guestGet(t *testing.T, app *App, path string, cookies ...*http.Cookie) (status int, body, location string) {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req, fiber.TestConfig{Timeout: 0})
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()

	return resp.StatusCode, string(raw), resp.Header.Get("Location")
}

// signInWithForm loads the sign-in form and posts it with its token, as a
// browser does, and returns the cookies of the session.
func signInWithForm(t *testing.T, app *App, username, password string) []*http.Cookie {
	t.Helper()

	form, err := app.fiber.Test(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/login", http.NoBody), fiber.TestConfig{Timeout: 0})
	require.NoError(t, err)

	token := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(readBody(t, form))
	require.Len(t, token, 2)

	values := url.Values{"username": {username}, "password": {password}, "csrf_token": {token[1]}}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range form.Cookies() {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req, fiber.TestConfig{Timeout: 0})
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)

	return resp.Cookies()
}

// Issue #774: load the directory as users with broader rights, then read it
// without a sign-in on every guest route.
func TestIntegration_AnonymousBrowsing(t *testing.T) {
	env := startScopeDirectoryWith(t, guestACL)
	seedGuestDirectory(t, env)

	opts := env.serviceAccountOpts()
	opts.PinnedPath = "none"
	opts.SessionDuration = time.Hour
	opts.CookieSecure = false
	opts.Anonymous = options.AnonymousBrowsing{
		Enabled: true, BaseDN: guestStaffDN, Attributes: []string{"cn", "telephoneNumber", "mail"},
	}

	app, err := NewApp(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })

	app.ldapCache.WarmupCache()

	status, body, _ := guestGet(t, app, "/users", scopeSessionWith(t, app.sessionStore, scopeReaderDN, scopeReaderPass)...)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, body, "secret-person", "the signed-in user sees it, and it is in the caches")

	// What no guest answer may hold: the hidden entry, hidden and not opened
	// attributes, the entry outside the base, and any DN.
	banned := []string{
		"secret-person", "4713-0", "hidden.test", "not-opened", "surname-", "internal-person", "4714-0",
		"private-uid", "ou=staff", "dc=scope", "viewer", "hidden-marker",
	}
	clean := func(t *testing.T, body string) {
		t.Helper()

		for _, text := range banned {
			assert.NotContains(t, body, text)
		}
	}

	status, list, _ := guestGet(t, app, "/guest")
	require.Equal(t, http.StatusOK, status, list)
	assert.Contains(t, list, "open-person")
	assert.Contains(t, list, "uid-person")
	assert.Contains(t, list, "4711-0")
	clean(t, list)

	links := regexp.MustCompile(`/guest/entry/[0-9a-f]{32}`).FindAllString(list, -1)
	require.Len(t, links, 2)

	for _, link := range links {
		status, body, _ := guestGet(t, app, link)
		require.Equal(t, http.StatusOK, status)
		assert.Contains(t, body, "471")
		clean(t, body)
	}

	t.Run("search does not confirm hidden values", func(t *testing.T) {
		status, body, _ := guestGet(t, app, "/guest?q=4711")
		require.Equal(t, http.StatusOK, status)
		assert.Contains(t, body, "open-person")

		for _, q := range []string{"secret", "4713-0", "hidden.test", "not-opened", "private", "internal", "surname"} {
			_, body, _ := guestGet(t, app, "/api/guest.json?q="+url.QueryEscape(q))
			assert.JSONEq(t, `{"total":0,"incomplete":false,"entries":[]}`, body, q)

			_, body, _ = guestGet(t, app, "/guest?q="+url.QueryEscape(q))
			assert.Contains(t, body, "No entries", q)
		}
	})

	t.Run("JSON has the same scope", func(t *testing.T) {
		status, body, _ := guestGet(t, app, "/api/guest.json")
		require.Equal(t, http.StatusOK, status)
		clean(t, body)

		var answer struct {
			Total   int
			Entries []guestJSONEntry
		}
		require.NoError(t, json.Unmarshal([]byte(body), &answer))
		assert.Equal(t, 2, answer.Total)
		assert.Equal(t, map[string][]string{"cn": {"open-person"}, "telephoneNumber": {"4711-0"}}, answer.Entries[0].Attributes)
	})

	t.Run("direct addresses", func(t *testing.T) {
		for _, name := range []string{"cn=secret-person," + guestStaffDN, "cn=open-person," + guestStaffDN, "x"} {
			status, body, _ := guestGet(t, app, "/guest/entry/"+url.PathEscape(name))
			assert.Equal(t, http.StatusNotFound, status)
			assert.NotContains(t, body, "4711-0")
		}
	})

	t.Run("every other route still needs a sign-in", func(t *testing.T) {
		assertGuestRoutesOnly(t, app)
	})

	t.Run("a session changes nothing on the guest pages", func(t *testing.T) {
		cookies := scopeSessionWith(t, app.sessionStore, scopeReaderDN, scopeReaderPass)

		for _, path := range []string{"/guest", links[0], "/api/guest.json", "/guest?q=secret"} {
			_, guest, _ := guestGet(t, app, path)
			status, signedIn, _ := guestGet(t, app, path, cookies...)
			assert.Equal(t, http.StatusOK, status, path)
			assert.Equal(t, guest, signedIn, path)
		}
	})

	t.Run("a login restriction guards the other routes and not the guest pages", func(t *testing.T) {
		app.loginAccess = newLoginAccess([]string{"somebody-else"}, nil)
		defer func() { app.loginAccess = nil }()

		cookies := scopeSessionWith(t, app.sessionStore, scopeReaderDN, scopeReaderPass)
		status, body, _ := guestGet(t, app, "/guest", cookies...)
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, list, body)
		assert.Empty(t, app.loginAccess.sessions, "the restriction does not run on a guest page")

		_, _, location := guestGet(t, app, "/users", cookies...)
		assert.Equal(t, "/login", location, "the refused user gets the guest pages and nothing else")
		assertGuestRoutesOnly(t, app)
	})

	t.Run("the caches stay apart", func(t *testing.T) {
		_, body, _ := guestGet(t, app, "/users", scopeSessionWith(t, app.sessionStore, scopeReaderDN, scopeReaderPass)...)
		assert.Contains(t, body, "secret-person", "the guest reading changes nothing for a signed-in user")
	})

	t.Run("the sign-in page offers it, and signing in works", func(t *testing.T) {
		_, body, _ := guestGet(t, app, "/login")
		assert.Contains(t, body, `href="/guest"`)
		assert.Contains(t, list, `href="/login"`)

		cookies := signInWithForm(t, app, "svc-reader", scopeReaderPass)

		status, body, _ := guestGet(t, app, "/users", cookies...)
		assert.Equal(t, http.StatusOK, status)
		assert.Contains(t, body, "secret-person")
	})

	t.Run("every page of the search is read", func(t *testing.T) {
		app.guests.pageSize = 1

		snapshot, err := app.guests.readAnonymously(t.Context())
		require.NoError(t, err)
		assert.Len(t, snapshot.entries, 2)
		assert.False(t, snapshot.truncated)

		app.guests.pageSize = guestDirectoryPageSize
	})

	t.Run("a size limit of the directory cuts the list", func(t *testing.T) {
		cfg := dialScope(t, env)
		require.NoError(t, cfg.Bind("cn=admin,cn=config", scopeAdminPass))

		limit := goldap.NewModifyRequest("olcDatabase={1}mdb,cn=config", nil)
		limit.Replace("olcSizeLimit", []string{"2"})
		require.NoError(t, cfg.Modify(limit))

		snapshot, err := app.guests.readAnonymously(t.Context())
		require.NoError(t, err)
		assert.Len(t, snapshot.entries, 1, "the base entry counts and has nothing to show")
		assert.True(t, snapshot.truncated)
	})
}

// A directory that refuses the anonymous bind, refuses the search or shows
// nothing makes browsing unavailable; no other account fills in.
func TestIntegration_AnonymousBrowsing_Unavailable(t *testing.T) {
	env := startScopeDirectoryWith(t, "olcAccess: to dn.subtree=\""+scopeBaseDN+"\"\n"+
		"  by dn.exact=\""+scopeReaderDN+"\" read\n  by anonymous auth\n  by * none\n")

	opts := env.serviceAccountOpts()
	opts.PinnedPath = "none"
	opts.SessionDuration = time.Hour
	opts.Anonymous = options.AnonymousBrowsing{Enabled: true, BaseDN: scopeBaseDN, Attributes: []string{"cn"}}

	app, err := NewApp(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })

	app.ldapCache.WarmupCache()
	require.NotEmpty(t, app.ldapCache.FindUsers(true), "the service account reads entries")

	assertUnavailable := func(t *testing.T) {
		t.Helper()

		for _, path := range []string{"/guest", "/guest?q=viewer", "/guest/entry/x", "/api/guest.json"} {
			status, body, _ := guestGet(t, app, path)
			assert.Equal(t, http.StatusServiceUnavailable, status, path)
			assert.Contains(t, body, guestUnavailableTitle, path)
			assert.NotContains(t, body, scopeHiddenCN, path)
		}
	}

	t.Run("entries hidden from anonymous", assertUnavailable)

	t.Run("anonymous bind disabled", func(t *testing.T) {
		cfg := dialScope(t, env)
		require.NoError(t, cfg.Bind("cn=admin,cn=config", scopeAdminPass))

		disallow := goldap.NewModifyRequest("cn=config", nil)
		disallow.Add("olcDisallows", []string{"bind_anon"})
		require.NoError(t, cfg.Modify(disallow))

		app.guests.expires = time.Time{}
		_, err := app.guests.load()
		require.ErrorContains(t, err, "anonymous browsing: bind:")
		assertUnavailable(t)
	})

	t.Run("directory unreachable", func(t *testing.T) {
		app.guests.server = unreachableLDAPServer
		app.guests.expires = time.Time{}
		assertUnavailable(t)
	})
}
