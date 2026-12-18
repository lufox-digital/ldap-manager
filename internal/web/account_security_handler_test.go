package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// securityPage renders the user page of Alice with the fake reader answering.
func securityPage(t *testing.T, readOnly bool, f *fakeSecurityClient, headers map[string]string, query string) string {
	t.Helper()

	app, store := setupFullTestApp(t)
	// Alice carries a lockoutTime in the cache snapshot, as Active Directory
	// leaves it after a lock ended.
	users := fixtureUsers()
	users[0].LockoutTime = time.Now().Add(-48 * time.Hour).Unix()
	cachetest.Seed(app.ldapCache, users, fixtureGroups(), []ldap.Computer{})
	app.readOnlyMode = readOnly
	app.ldapConfig.BaseDN = "dc=test,dc=local"
	app.ldapConfig.IsActiveDirectory = true
	app.securityClient = f
	cookies := createAuthSession(t, app, store)

	status, body := getBody(t, app, "/users/"+url.PathEscape(fxAliceDN)+query, cookies, headers)
	require.Equal(t, http.StatusOK, status)

	return body
}

func lockedAliceFixture() *fakeSecurityClient {
	f := newFakeSecurityClient()
	f.put(fxAliceDN, map[string][]string{
		"msDS-User-Account-Control-Computed": {"16"},
		"lockoutTime":                        {fileTime(time.Now().Add(-time.Minute))},
		"badPwdCount":                        {"4"},
		"pwdLastSet":                         {fileTime(time.Now().Add(-72 * time.Hour))},
	})

	return f
}

func TestUserPage_ShowsAccountSecurity(t *testing.T) {
	cases := map[string]struct {
		headers map[string]string
		query   string
	}{
		"full page":       {},
		"htmx fragment":   {headers: map[string]string{"HX-Request": "true"}, query: "?fragment=drawer"},
		"htmx full reply": {headers: map[string]string{"HX-Request": "true"}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			body := securityPage(t, false, lockedAliceFixture(), tc.headers, tc.query)

			has(t, body, `data-account-security`)
			has(t, body, `id="account-security-title"`)
			has(t, body, "<dl")
			has(t, body, "Locked")
			has(t, body, "4 recorded")
			has(t, body, "drawer__badge--danger", "the locked state has a badge")
		})
	}
}

// The e2e journeys look for one .drawer__kv list (Playwright rejects a locator
// that matches two); the section must not add a second.
func TestUserPage_SecurityListIsNotADrawerKV(t *testing.T) {
	body := securityPage(t, false, lockedAliceFixture(), nil, "")

	if n := strings.Count(body, `class="drawer__kv"`); n != 1 {
		t.Errorf("page has %d drawer__kv lists, want 1", n)
	}
}

// Part A is read-only, so the section is there in read-only mode too.
func TestUserPage_AccountSecurityInReadOnlyMode(t *testing.T) {
	body := securityPage(t, true, lockedAliceFixture(), map[string]string{"HX-Request": "true"}, "")

	has(t, body, `data-account-security`)
	has(t, body, "4 recorded")
}

// The header badge followed lockoutTime > 0, a value that stays after a lock
// ended. It follows the computed lock state now.
func TestUserPage_LockedBadgeFollowsTheLiveLockState(t *testing.T) {
	notLocked := newFakeSecurityClient()
	notLocked.put(fxAliceDN, map[string][]string{
		"msDS-User-Account-Control-Computed": {"0"},
		"lockoutTime":                        {fileTime(time.Now().Add(-48 * time.Hour))},
	})

	body := securityPage(t, false, notLocked, nil, "")
	lacks(t, body, `>locked</span>`)

	body = securityPage(t, false, lockedAliceFixture(), nil, "")
	has(t, body, `>locked</span>`)
}

func TestUserPage_UnreadableEntryStillRendersTheUserPage(t *testing.T) {
	body := securityPage(t, false, newFakeSecurityClient(), nil, "")

	has(t, body, "usr-alice")
	has(t, body, `data-account-security`)
	has(t, body, "cannot read this entry")
	lacks(t, body, `>locked</span>`)
}

func TestUserPage_EntryOutsideTheBaseIsNotRead(t *testing.T) {
	f := lockedAliceFixture()

	app, store := setupFullTestApp(t)
	seedDirectoryFixture(t, app)
	app.ldapConfig.BaseDN = "dc=elsewhere,dc=example"
	app.securityClient = f
	cookies := createAuthSession(t, app, store)

	_, body := getBody(t, app, "/users/"+url.PathEscape(fxAliceDN), cookies, nil)

	assert.Empty(t, f.requests, "no search for an entry outside the base")
	has(t, body, "outside the directory base")
}

// has and lacks report the needle only; a failed assert.Contains would print
// the whole page.
func has(t *testing.T, body, needle string, msg ...string) {
	t.Helper()

	if !strings.Contains(body, needle) {
		t.Errorf("page lacks %q %v", needle, msg)
	}
}

func lacks(t *testing.T, body, needle string, msg ...string) {
	t.Helper()

	if strings.Contains(body, needle) {
		t.Errorf("page has %q %v", needle, msg)
	}
}

// A directory that accepts the connection and then says nothing must not hold
// the page: dial and bind share the section's deadline, and the section reads
// Unknown while the rest of the page renders.
func TestUserPage_SilentDirectoryDoesNotHoldThePage(t *testing.T) {
	app, store := setupFullTestApp(t)
	cachetest.Seed(app.ldapCache, fixtureUsers(), fixtureGroups(), []ldap.Computer{})
	app.ldapConfig.BaseDN = "dc=test,dc=local"
	app.securityTimeout = 150 * time.Millisecond

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	closed := make(chan struct{})
	app.securityDial = func(_, _ string) (securityClient, func(), error) {
		<-release

		return newFakeSecurityClient(), func() { close(closed) }, nil
	}

	cookies := createAuthSession(t, app, store)

	started := time.Now()
	status, body := getBody(t, app, "/users/"+url.PathEscape(fxAliceDN), cookies, nil)
	elapsed := time.Since(started)

	require.Equal(t, http.StatusOK, status)
	assert.Less(t, elapsed, 2*time.Second, "the page waited for the dial")
	has(t, body, `data-account-security`)
	has(t, body, "The directory did not answer in time.")
	lacks(t, body, "Locked: Yes")

	// A client that arrives after the deadline is closed, not leaked.
	release <- struct{}{}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the late client was never closed")
	}
}

// A bind the directory rejects ends the session, as getUserLDAP does, so an old
// tab does not keep binding with a stale password and lock the account: the
// next page view sends no further bind.
func TestUserPage_RejectedBindInTheSectionEndsTheSession(t *testing.T) {
	app, store := setupFullTestApp(t)
	cachetest.Seed(app.ldapCache, fixtureUsers(), fixtureGroups(), []ldap.Computer{})
	app.ldapConfig.BaseDN = "dc=test,dc=local"

	binds := 0
	app.securityDial = func(_, _ string) (securityClient, func(), error) {
		binds++

		return nil, nil, goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
	}

	cookies := createAuthSession(t, app, store)
	path := "/users/" + url.PathEscape(fxAliceDN)

	status, body := getBody(t, app, path, cookies, nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "The directory rejected your sign-in.")
	require.Equal(t, 1, binds)

	status, _ = getBody(t, app, path, cookies, nil)
	assert.NotEqual(t, http.StatusOK, status, "the session ended, so the page is not served again")
	assert.Equal(t, 1, binds, "no further bind after the rejection")
}
