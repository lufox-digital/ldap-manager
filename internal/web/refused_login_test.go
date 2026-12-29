package web

import (
	"net/http"
	"slices"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

const refusedLoginText = "The directory refused the login of LDAP Manager's service account."

// refusedLoginApp is an app whose service account is a pooled client of a
// directory with the user alice.
func refusedLoginApp(t *testing.T) (*App, *signInDirectory, []*http.Cookie) {
	t.Helper()

	dir := &signInDirectory{codes: map[string]uint16{}}
	config := ldap.Config{Server: newWireDirectoryWithBind(t, dir.bind, dir.search).url(), BaseDN: testBaseDN}
	pool := ldap.DefaultPoolConfig()
	pool.MinConnections, pool.MaxIdleTime = 0, 500*time.Millisecond

	client, err := ldap.New(config, signInServiceDN, "right", ldap.WithConnectionPool(pool))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	app, store := setupFullTestApp(t)
	app.ldapConfig = config
	app.ldapReadonly = client
	app.serviceDN, app.servicePassword = signInServiceDN, "right" // pragma: allowlist secret
	app.ldapCache = ldap_cache.New(client)
	app.ldapCache.SetLoginTest(func() error { return app.testServiceAccount(time.Second) })

	return app, dir, createAuthSession(t, app, store)
}

// answerWith sets the result code of every further bind as dn.
func (s *signInDirectory) answerWith(dn string, code uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.codes[dn] = code
}

// refuseService makes the directory refuse the service account and waits until
// the pool has closed its connection from before.
func refuseService(t *testing.T, app *App, dir *signInDirectory) {
	t.Helper()

	dir.answerWith(signInServiceDN, goldap.LDAPResultInvalidCredentials)
	require.Eventually(t, func() bool { return app.ldapReadonly.GetPoolStats().TotalConnections == 0 },
		10*time.Second, 10*time.Millisecond)
	dir.bound()
}

func serviceLogins(dir *signInDirectory) int {
	return len(slices.DeleteFunc(dir.bound(), func(dn string) bool { return dn != signInServiceDN }))
}

func TestRefusedLogin_PausesTheRefreshUntilASignInFindsItWorking(t *testing.T) {
	for _, tc := range []struct{ name, username, password string }{
		{"signed in", "alice", "right"},
		{"wrong password", "alice", "wrong"},
		{"unknown user", "nobody", "right"},
		{"no search for an invalid name", "", "right"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, dir, _ := refusedLoginApp(t)
			refuseService(t, app, dir)

			for range 3 {
				app.ldapCache.Refresh()
			}
			assert.Equal(t, 1, serviceLogins(dir), "three refreshes")

			newMinute(app)
			_, _, err := app.authenticateUser(t.Context(), "alice", "right")
			require.ErrorIs(t, err, ldap.ErrClientBindRejected)
			serviceLogins(dir)
			app.ldapCache.Refresh()
			assert.Zero(t, serviceLogins(dir), "a refresh after a sign-in that found the login refused")

			dir.answerWith(signInServiceDN, goldap.LDAPResultSuccess)
			newMinute(app)
			_, _, _ = app.authenticateUser(t.Context(), tc.username, tc.password)
			_, refused := app.ldapCache.LoginRefused()
			assert.False(t, refused)
		})
	}
}

// Pages are read as the signed-in user, so only the data of the service
// account is old.
func TestRefusedLogin_IsShownOnThePages(t *testing.T) {
	app, dir, cookies := refusedLoginApp(t)
	page := func(path string) string {
		status, body := getBody(t, app, path, cookies, nil)
		require.Equal(t, http.StatusOK, status)

		return body
	}

	app.ldapCache.Refresh()
	assert.NotContains(t, page("/users"), refusedLoginText)

	refuseService(t, app, dir)
	app.ldapCache.Refresh()
	lastRefresh, _ := app.ldapCache.LoginRefused()

	for _, path := range []string{"/", "/users", "/groups", "/computers", "/directory"} {
		body := page(path)
		assert.Contains(t, body, refusedLoginText, path)
		assert.Contains(t, body, "administrator rights was at "+lastRefresh.Format("2006-01-02 15:04:05."), path)
	}

	_, login := getBody(t, app, "/login", nil, nil)
	assert.NotContains(t, login, refusedLoginText, "a visitor who is not signed in learns nothing about the account")

	dir.answerWith(signInServiceDN, goldap.LDAPResultSuccess)
	newMinute(app)
	_, _, err := app.authenticateUser(t.Context(), "alice", "right")
	require.NoError(t, err)
	app.ldapCache.Refresh()
	assert.NotContains(t, page("/users"), refusedLoginText)
}

// A start with a refused login has no earlier data.
func TestRefusedLogin_WithoutAnEarlierRefresh(t *testing.T) {
	app, dir, cookies := refusedLoginApp(t)
	refuseService(t, app, dir)
	app.ldapCache.Refresh()

	_, body := getBody(t, app, "/users", cookies, nil)
	assert.Contains(t, body, "There was no complete refresh of the administrator rights yet.")
	assert.NotContains(t, body, "Unknown")
}
