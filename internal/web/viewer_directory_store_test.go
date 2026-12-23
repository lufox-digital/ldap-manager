package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

func fiberAppForTest() *fiber.App { return fiber.New() }

// countingLoader returns a fresh snapshot per call and counts the calls.
func countingLoader(calls *int) func() (*ldap_cache.Manager, error) {
	return func() (*ldap_cache.Manager, error) {
		*calls++

		return emptyDirectory(), nil
	}
}

func TestViewerDirectories_ReusesSnapshotUntilExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(30 * time.Second)
	s.now = func() time.Time { return now }

	calls := 0
	first, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)

	second, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)
	assert.Same(t, first, second, "a snapshot is reused within its lifetime")
	assert.Equal(t, 1, calls)

	now = now.Add(30 * time.Second)
	third, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)
	assert.NotSame(t, first, third, "an expired snapshot is read again")
	assert.Equal(t, 2, calls)
}

func TestViewerDirectories_SnapshotsArePerDN(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	calls := 0
	a, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)
	b, err := s.get("cn=b", "pw", countingLoader(&calls))
	require.NoError(t, err)

	assert.NotSame(t, a, b, "two users never share a snapshot")
	assert.Equal(t, 2, calls)
}

func TestViewerDirectories_LoadErrorIsRememberedBriefly(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(time.Minute)
	s.now = func() time.Time { return now }

	failures := 0
	failing := func() (*ldap_cache.Manager, error) {
		failures++

		return nil, errors.New("search failed")
	}
	_, err := s.get("cn=a", "pw", failing)
	require.Error(t, err)

	_, err = s.get("cn=a", "pw", failing)
	require.Error(t, err, "a request right after a failure gets the same error")
	assert.Equal(t, 1, failures, "without running the failing read again")

	now = now.Add(viewerDirectoryFailureTTL)
	calls := 0
	dir, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)
	assert.NotNil(t, dir)
	assert.Equal(t, 1, calls, "after the failure time the directory is read again")
}

// A snapshot is tied to the credentials that read it: another password for
// the same DN, such as an old session after a password change, reads the
// directory itself and does not get the snapshot.
func TestViewerDirectories_OtherCredentialsReadAgain(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	calls := 0
	first, err := s.get("cn=a", "new-password", countingLoader(&calls))
	require.NoError(t, err)

	rejected := func() (*ldap_cache.Manager, error) { return nil, errors.New("invalid credentials") }
	_, err = s.get("cn=a", "old-password", rejected)
	require.Error(t, err, "the old password does not reach the snapshot read with the new one")

	again, err := s.get("cn=a", "new-password", countingLoader(&calls))
	require.NoError(t, err)
	assert.NotSame(t, first, again)
	assert.Equal(t, 2, calls)
}

func TestViewerDirectories_Invalidate(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	calls := 0
	_, _ = s.get("cn=a", "pw", countingLoader(&calls))
	_, _ = s.get("cn=b", "pw", countingLoader(&calls))
	require.Equal(t, 2, calls)

	s.invalidate("cn=a")
	_, _ = s.get("cn=a", "pw", countingLoader(&calls))
	_, _ = s.get("cn=b", "pw", countingLoader(&calls))
	assert.Equal(t, 3, calls, "only the dropped snapshot is read again")
}

// An entry that a request has looked up but not yet loaded is kept by the
// sweep, so the requests behind it share its load.
func TestViewerDirectories_SweepKeepsPendingEntries(t *testing.T) {
	s := newViewerDirectories(time.Second)
	entry := &viewerDirectory{pending: 1}
	s.entries["cn=a"] = entry

	s.mu.Lock()
	s.sweepLocked()
	s.mu.Unlock()

	assert.True(t, storeHolds(s, "cn=a"))
}

func TestViewerDirectories_SweepDropsExpiredEntries(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(time.Second)
	s.now = func() time.Time { return now }

	calls := 0
	_, _ = s.get("cn=a", "pw", countingLoader(&calls))
	now = now.Add(2 * time.Second)
	_, _ = s.get("cn=b", "pw", countingLoader(&calls))

	s.mu.Lock()
	_, kept := s.entries["cn=a"]
	s.mu.Unlock()
	assert.False(t, kept, "an expired snapshot of a user who left does not stay in memory")
}

func TestViewerDirectories_NilStoreLoadsEveryTime(t *testing.T) {
	var s *viewerDirectories

	calls := 0
	_, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)
	_, err = s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)
	assert.Equal(t, 2, calls)

	s.invalidate("cn=a")
}

func storeHolds(s *viewerDirectories, dn string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.entries[dn]

	return ok
}

func TestLogout_DropsTheViewersSnapshot(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.viewerDirs = newViewerDirectories(time.Minute)
	cookies := createAuthSession(t, app, store)
	const dn = "cn=john.doe,ou=users,dc=test,dc=com"

	resp := makeAuthRequest(t, app, "/users", cookies)
	_ = resp.Body.Close()
	require.True(t, storeHolds(app.viewerDirs, dn), "precondition: the page loaded a snapshot")

	resp = makeAuthRequest(t, app, "/logout", cookies)
	_ = resp.Body.Close()
	assert.False(t, storeHolds(app.viewerDirs, dn), "logout drops the snapshot")
}

// A change is applied to the acting user's snapshot and to the service
// account's cache; other users' snapshots stay until they expire.
func TestApplyDirectoryChange(t *testing.T) {
	app := &App{
		ldapCache:  emptyDirectory(),
		viewerDirs: newViewerDirectories(time.Minute),
	}
	own := emptyDirectory()

	calls := 0
	_, _ = app.viewerDirs.get("cn=actor", "pw", func() (*ldap_cache.Manager, error) { return own, nil })
	_, _ = app.viewerDirs.get("cn=other", "pw", countingLoader(&calls))

	var applied []*ldap_cache.Manager
	f := fiberAppForTest()
	f.Get("/", func(c fiber.Ctx) error {
		c.Locals("userDN", "cn=actor")
		c.Locals(viewerDirectoryLocal, own)
		app.applyDirectoryChange(c, func(m *ldap_cache.Manager) { applied = append(applied, m) })

		return nil
	})
	resp, err := f.Test(httptest.NewRequest(http.MethodGet, "/", nil))
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.Equal(t, []*ldap_cache.Manager{app.ldapCache, own}, applied)
	assert.True(t, storeHolds(app.viewerDirs, "cn=actor"), "the actor's snapshot is kept")
	assert.True(t, storeHolds(app.viewerDirs, "cn=other"), "a change does not make every user read the directory")
	assert.Equal(t, 1, calls)
}

// A request whose credentials the directory rejects goes back to the login
// page; it never renders a page from the service account's cache.
func TestRequireAuth_RejectedCredentialsRedirectToLogin(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		return nil, fmt.Errorf("failed to bind: %w",
			goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("")))
	}
	cookies := createAuthSession(t, app, store)

	req := httptest.NewRequest(http.MethodGet, "/users", nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	resp, err := app.fiber.Test(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "/login", resp.Header.Get("Location"))
}

// An unreachable directory or a failed search is no reason to sign in again:
// the request fails with 503 and the user stays signed in.
func TestRequireAuth_DirectoryUnavailableIs503(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		return nil, fmt.Errorf("%w: users: size limit exceeded", errDirectoryUnavailable)
	}
	cookies := createAuthSession(t, app, store)

	resp := makeAuthRequest(t, app, "/users", cookies)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Empty(t, resp.Header.Get("Location"))
}

// Logout needs no directory read, so a user can sign out while the directory
// is unreachable.
func TestLogout_WorksWhileTheDirectoryIsUnreachable(t *testing.T) {
	app, _ := newAppForCoverage(t)
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		return nil, errors.New("bind failed")
	}
	cookies := simulatedSession(t, app)

	resp := makeAuthRequest(t, app, "/logout", cookies)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	require.Equal(t, "/login", resp.Header.Get("Location"))

	// The session is gone: a protected page now redirects without trying a
	// directory read.
	loads := 0
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		loads++

		return emptyDirectory(), nil
	}
	resp = makeAuthRequest(t, app, "/users", cookies)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, 0, loads, "the destroyed session has no DN to read with")
}

// Concurrent requests of one user share one directory read.
func TestViewerDirectories_ConcurrentGetsLoadOnce(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	var mu sync.Mutex
	calls := 0
	load := func() (*ldap_cache.Manager, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)

		return emptyDirectory(), nil
	}

	var wg sync.WaitGroup
	results := make([]*ldap_cache.Manager, 20)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = s.get("cn=a", "pw", load)
		}(i)
	}
	wg.Wait()

	assert.Equal(t, 1, calls)
	for _, r := range results {
		assert.Same(t, results[0], r)
	}
}

// With the production loader, an unreachable directory gives 503, not the
// login page.
func TestRequireAuth_UnreachableDirectoryIs503(t *testing.T) {
	app, _ := newAppForCoverage(t)
	app.directoryLoader = nil
	app.viewerDirs = newViewerDirectories(time.Minute)
	cookies := simulatedSession(t, app)

	resp := makeAuthRequest(t, app, "/users", cookies)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

// A session without a password goes back to the login page without a
// directory read.
func TestRequireAuth_SessionWithoutPasswordRedirectsToLogin(t *testing.T) {
	app, _ := newAppForCoverage(t)
	loads := 0
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		loads++

		return emptyDirectory(), nil
	}
	cookies := sessionWith(t, app, "cn=fakeuser,dc=example,dc=com", "")

	resp := makeAuthRequest(t, app, "/users", cookies)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "/login", resp.Header.Get("Location"))
	assert.Equal(t, 0, loads)
}

// When the directory rejects the session's credentials, the session ends: a
// later request with the same cookie goes to the login page without binding
// again with the stale password.
func TestRequireAuth_RejectedCredentialsEndTheSession(t *testing.T) {
	app, _ := newAppForCoverage(t)
	loads := 0
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		loads++

		return nil, errors.New("invalid credentials")
	}
	app.viewerDirs = nil
	cookies := sessionWith(t, app, "cn=fakeuser,dc=example,dc=com", "stale")

	for range 2 {
		resp := makeAuthRequest(t, app, "/users", cookies)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.Equal(t, "/login", resp.Header.Get("Location"))
	}
	assert.Equal(t, 1, loads, "the second request finds no session and does not bind")
}

// Reloads after a change wait for each other: one user's parallel edits never
// read the whole directory more than once at the same time.
func TestViewerDirectories_ReloadsAfterAChangeRunOneAtATime(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	var mu sync.Mutex
	active, maxActive, loads := 0, 0, 0
	load := func() (*ldap_cache.Manager, error) {
		mu.Lock()
		active++
		loads++
		maxActive = max(maxActive, active)
		mu.Unlock()

		time.Sleep(10 * time.Millisecond)

		mu.Lock()
		active--
		mu.Unlock()

		return emptyDirectory(), nil
	}

	since := s.now() // every change ended before the first load starts
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			_, err := s.getLoadedSince("cn=a", "pw", since, load)
			assert.NoError(t, err)
		})
	}
	wg.Wait()

	assert.Equal(t, 1, maxActive, "loads of one user never run side by side")
	assert.Equal(t, 1, loads, "the first load started after every change and serves all of them")
}

// Parallel requests that reload after a change, such as inline edits, do not
// read the whole directory side by side.
func TestReloadViewerDirectory_ParallelReloadsRunOneAtATime(t *testing.T) {
	app, _ := newAppForCoverage(t)
	app.viewerDirs = newViewerDirectories(time.Minute)

	var mu sync.Mutex
	active, maxActive := 0, 0
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		mu.Lock()
		active++
		maxActive = max(maxActive, active)
		mu.Unlock()

		time.Sleep(10 * time.Millisecond)

		mu.Lock()
		active--
		mu.Unlock()

		return emptyDirectory(), nil
	}
	cookies := sessionWith(t, app, "cn=editor,dc=example,dc=com", "pw")

	helper := fiber.New()
	helper.Get("/__reload", func(c fiber.Ctx) error {
		return app.reloadViewerDirectory(c, "cn=editor,dc=example,dc=com")
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			req := httptest.NewRequest(http.MethodGet, "/__reload", nil)
			for _, ck := range cookies {
				req.AddCookie(ck)
			}
			resp, err := helper.Test(req)
			if assert.NoError(t, err) {
				_ = resp.Body.Close()
				assert.Equal(t, http.StatusOK, resp.StatusCode)
			}
		})
	}
	wg.Wait()

	assert.Equal(t, 1, maxActive)
}

// A snapshot loaded before a change is not reused for the request that made
// the change.
func TestViewerDirectories_LoadedBeforeSinceReadsAgain(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(time.Minute)
	s.now = func() time.Time { return now }

	calls := 0
	_, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)

	now = now.Add(time.Second)
	_, err = s.getLoadedSince("cn=a", "pw", now, countingLoader(&calls))
	require.NoError(t, err)
	assert.Equal(t, 2, calls, "the change came after the stored load")

	_, err = s.getLoadedSince("cn=a", "pw", now, countingLoader(&calls))
	require.NoError(t, err)
	assert.Equal(t, 2, calls, "a load that started at the change serves it")
}

// A reload that fails after a change keeps the valid snapshot for the
// user's next requests.
func TestViewerDirectories_FailedReloadKeepsValidSnapshot(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(time.Minute)
	s.now = func() time.Time { return now }

	calls := 0
	first, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)

	now = now.Add(time.Second)
	failing := func() (*ldap_cache.Manager, error) { return nil, errors.New("search failed") }
	_, err = s.getLoadedSince("cn=a", "pw", now, failing)
	require.Error(t, err)

	again, err := s.get("cn=a", "pw", countingLoader(&calls))
	require.NoError(t, err)
	assert.Same(t, first, again)
	assert.Equal(t, 1, calls)
}

// A load that started before a change does not serve it, even when it ends
// after the change.
func TestViewerDirectories_LoadStartedBeforeSinceDoesNotServeIt(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(time.Minute)
	s.now = func() time.Time { return now }

	slow := func() (*ldap_cache.Manager, error) {
		now = now.Add(2 * time.Second) // the change happens during the load

		return emptyDirectory(), nil
	}
	_, err := s.get("cn=a", "pw", slow)
	require.NoError(t, err)

	calls := 0
	_, err = s.getLoadedSince("cn=a", "pw", time.Unix(1001, 0), countingLoader(&calls))
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}

// Parallel reloads that fail while a valid snapshot exists share the first
// failure instead of each running the failing load.
func TestViewerDirectories_FailedReloadIsShared(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(time.Minute)
	s.now = func() time.Time { return now }

	_, err := s.get("cn=a", "pw", countingLoader(new(int)))
	require.NoError(t, err)

	now = now.Add(time.Second)
	since := now
	failures := 0
	failing := func() (*ldap_cache.Manager, error) {
		failures++

		return nil, errors.New("search failed")
	}
	for range 3 {
		_, err = s.getLoadedSince("cn=a", "pw", since, failing)
		require.Error(t, err)
	}
	assert.Equal(t, 1, failures)
}

// An authenticated page holds what the viewer's own bind reads, so a shared
// cache must not store it.
func TestRequireAuth_PagesAreNotStoredByCaches(t *testing.T) {
	app, _ := newAppForCoverage(t)
	cookies := simulatedSession(t, app)

	resp := makeAuthRequest(t, app, "/users", cookies)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "private, no-store", resp.Header.Get("Cache-Control"))
}

// A stored reload failure reaches only requests with the same credentials
// while the snapshot is valid.
func TestViewerDirectories_FailedReloadIsNotSharedBeyondItsSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
		later    time.Duration
	}{
		{"other credentials", "pw2", 0},
		{"after expiry", "pw", 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1000, 0)
			s := newViewerDirectories(time.Minute)
			s.now = func() time.Time { return now }

			_, err := s.get("cn=a", "pw", countingLoader(new(int)))
			require.NoError(t, err)

			now = now.Add(time.Second)
			since := now
			failing := func() (*ldap_cache.Manager, error) { return nil, errors.New("search failed") }
			_, err = s.getLoadedSince("cn=a", "pw", since, failing)
			require.Error(t, err)

			now = now.Add(tc.later)
			calls := 0
			_, err = s.getLoadedSince("cn=a", tc.password, since, countingLoader(&calls))
			require.NoError(t, err)
			assert.Equal(t, 1, calls)
		})
	}
}

// A change also reaches the stored snapshot when a concurrent reload replaced
// the one this request uses.
func TestApplyDirectoryChange_ReachesTheStoredSnapshot(t *testing.T) {
	app, _ := newAppForCoverage(t)
	app.ldapCache = nil
	app.viewerDirs = newViewerDirectories(time.Minute)

	stored := emptyDirectory()
	_, err := app.viewerDirs.get("cn=editor", "pw", func() (*ldap_cache.Manager, error) { return stored, nil })
	require.NoError(t, err)

	local := emptyDirectory()
	var applied []*ldap_cache.Manager
	helper := fiber.New()
	helper.Get("/", func(c fiber.Ctx) error {
		c.Locals("userDN", "cn=editor")
		c.Locals(viewerDirectoryLocal, local)
		app.applyDirectoryChange(c, func(m *ldap_cache.Manager) { applied = append(applied, m) })

		return nil
	})
	resp, err := helper.Test(httptest.NewRequest(http.MethodGet, "/", nil))
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.Len(t, applied, 2)
	assert.Same(t, local, applied[0])
	assert.Same(t, stored, applied[1])
}

// A write whose bind fails for a reason other than rejected credentials
// answers 503 and keeps the session.
func TestGetUserLDAP_UnreachableDirectoryIs503(t *testing.T) {
	app, _ := newAppForCoverage(t)
	app.ldapConfig = ldap.Config{Server: "ldap://127.0.0.1:1", BaseDN: "dc=example,dc=com"}
	app.ldapOpts = nil
	cookies := sessionWith(t, app, "cn=editor,dc=example,dc=com", "pw")

	var gotErr error
	var sessionKept bool
	helper := fiber.New()
	helper.Get("/", func(c fiber.Ctx) error {
		_, gotErr = app.getUserLDAP(c)
		sess, err := app.sessionStore.Get(c)
		if err == nil {
			sessionKept = sess.Get("dn") != nil
			sess.Release()
		}

		return nil
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	resp, err := helper.Test(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	var fe *fiber.Error
	require.ErrorAs(t, gotErr, &fe)
	assert.Equal(t, fiber.StatusServiceUnavailable, fe.Code)
	assert.True(t, sessionKept)
}

// sessionWith creates a session holding dn and password.
func sessionWith(t *testing.T, app *App, dn, password string) []*http.Cookie {
	t.Helper()

	helper := fiber.New()
	helper.Get("/__set-session", func(c fiber.Ctx) error {
		sess, err := app.sessionStore.Get(c)
		if err != nil {
			return err
		}
		sess.Set("dn", dn)
		sess.Set("password", password)

		return sess.Save()
	})

	resp, err := helper.Test(httptest.NewRequest(http.MethodGet, "/__set-session", nil))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	return resp.Cookies()
}

// A refused bind of a user reads as an authentication error, which ends the
// session. Neither a directory that is down nor a refused service account does.
func TestOpenAsUser_RefusedCredentialsAreAnAuthenticationError(t *testing.T) {
	dir := &signInDirectory{}
	app := &App{ldapConfig: ldap.Config{Server: newWireDirectoryWithBind(t, dir.bind, dir.search).url(), BaseDN: "dc=test,dc=local"}}

	_, err := app.openAsUser(signInAliceDN, "wrong")
	assert.True(t, ldap.IsAuthenticationError(err), "refused: %v", err)

	app.serviceDN, app.servicePassword = signInServiceDN, "wrong" // pragma: allowlist secret

	_, _, err = app.openLoginDirectory(signInAliceDN, "wrong")
	assert.True(t, ldap.IsAuthenticationError(err), "the user's own bind: %v", err)

	app.ldapReadonly = &ldap.LDAP{}

	_, _, err = app.openLoginDirectory(signInAliceDN, "right")
	require.Error(t, err, "the service account is refused")
	assert.False(t, ldap.IsAuthenticationError(err), "the service account: %v", err)

	app.ldapConfig.Server = unreachableLDAPServer

	_, err = app.openAsUser(signInAliceDN, "right")
	require.Error(t, err)
	assert.False(t, ldap.IsAuthenticationError(err), "a directory that is down: %v", err)
}

// The loader receives the session's own DN and password.
func TestRequireAuth_LoadsWithSessionCredentials(t *testing.T) {
	app, store := setupFullTestApp(t)

	var gotDN, gotPassword string
	app.directoryLoader = func(dn, password string) (*ldap_cache.Manager, error) {
		gotDN, gotPassword = dn, password // pragma: allowlist secret

		return emptyDirectory(), nil
	}
	cookies := createAuthSession(t, app, store)

	req := httptest.NewRequest(http.MethodGet, "/users", nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	resp, err := app.fiber.Test(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "cn=john.doe,ou=users,dc=test,dc=com", gotDN)
	assert.Equal(t, "testpass", gotPassword) // pragma: allowlist secret
}
