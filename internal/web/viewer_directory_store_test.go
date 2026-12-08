package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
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
	first, err := s.get("cn=a", countingLoader(&calls))
	require.NoError(t, err)

	second, err := s.get("cn=a", countingLoader(&calls))
	require.NoError(t, err)
	assert.Same(t, first, second, "a snapshot is reused within its lifetime")
	assert.Equal(t, 1, calls)

	now = now.Add(30 * time.Second)
	third, err := s.get("cn=a", countingLoader(&calls))
	require.NoError(t, err)
	assert.NotSame(t, first, third, "an expired snapshot is read again")
	assert.Equal(t, 2, calls)
}

func TestViewerDirectories_SnapshotsArePerDN(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	calls := 0
	a, err := s.get("cn=a", countingLoader(&calls))
	require.NoError(t, err)
	b, err := s.get("cn=b", countingLoader(&calls))
	require.NoError(t, err)

	assert.NotSame(t, a, b, "two users never share a snapshot")
	assert.Equal(t, 2, calls)
}

func TestViewerDirectories_LoadErrorIsNotCached(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	failing := func() (*ldap_cache.Manager, error) { return nil, errors.New("bind failed") }
	_, err := s.get("cn=a", failing)
	require.Error(t, err)

	calls := 0
	dir, err := s.get("cn=a", countingLoader(&calls))
	require.NoError(t, err)
	assert.NotNil(t, dir)
	assert.Equal(t, 1, calls, "the next request reads the directory again")
}

func TestViewerDirectories_Invalidate(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	calls := 0
	_, _ = s.get("cn=a", countingLoader(&calls))
	_, _ = s.get("cn=b", countingLoader(&calls))
	require.Equal(t, 2, calls)

	s.invalidate("cn=a")
	_, _ = s.get("cn=a", countingLoader(&calls))
	_, _ = s.get("cn=b", countingLoader(&calls))
	assert.Equal(t, 3, calls, "only the dropped snapshot is read again")
}

func TestViewerDirectories_InvalidateOthers(t *testing.T) {
	s := newViewerDirectories(time.Minute)

	calls := 0
	_, _ = s.get("cn=a", countingLoader(&calls))
	_, _ = s.get("cn=b", countingLoader(&calls))
	_, _ = s.get("cn=c", countingLoader(&calls))
	require.Equal(t, 3, calls)

	s.invalidateOthers("cn=a")
	_, _ = s.get("cn=a", countingLoader(&calls))
	assert.Equal(t, 3, calls, "the kept snapshot is reused")
	_, _ = s.get("cn=b", countingLoader(&calls))
	_, _ = s.get("cn=c", countingLoader(&calls))
	assert.Equal(t, 5, calls, "every other snapshot is read again")
}

func TestViewerDirectories_SweepDropsExpiredEntries(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newViewerDirectories(time.Second)
	s.now = func() time.Time { return now }

	calls := 0
	_, _ = s.get("cn=a", countingLoader(&calls))
	now = now.Add(2 * time.Second)
	_, _ = s.get("cn=b", countingLoader(&calls))

	s.mu.Lock()
	_, kept := s.entries["cn=a"]
	s.mu.Unlock()
	assert.False(t, kept, "an expired snapshot of a user who left does not stay in memory")
}

func TestViewerDirectories_NilStoreLoadsEveryTime(t *testing.T) {
	var s *viewerDirectories

	calls := 0
	_, err := s.get("cn=a", countingLoader(&calls))
	require.NoError(t, err)
	_, err = s.get("cn=a", countingLoader(&calls))
	require.NoError(t, err)
	assert.Equal(t, 2, calls)

	s.invalidate("cn=a")
	s.invalidateOthers("cn=a")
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
// account's cache; every other user's snapshot is dropped.
func TestApplyDirectoryChange(t *testing.T) {
	app := &App{
		ldapCache:  emptyDirectory(),
		viewerDirs: newViewerDirectories(time.Minute),
	}
	own := emptyDirectory()

	calls := 0
	_, _ = app.viewerDirs.get("cn=actor", func() (*ldap_cache.Manager, error) { return own, nil })
	_, _ = app.viewerDirs.get("cn=other", countingLoader(&calls))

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
	assert.False(t, storeHolds(app.viewerDirs, "cn=other"), "other users read the directory again")
}

// A request whose directory read fails goes back to the login page; it never
// renders a page from the service account's cache.
func TestRequireAuth_DirectoryReadFailureRedirectsToLogin(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		return nil, errors.New("bind failed")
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

// A search that fails after a successful bind is no reason to sign in again:
// the request fails with 503 and the user stays signed in.
func TestRequireAuth_DirectoryReadErrorIs503(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		return nil, fmt.Errorf("%w: users: size limit exceeded", errDirectoryRead)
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
			results[i], _ = s.get("cn=a", load)
		}(i)
	}
	wg.Wait()

	assert.Equal(t, 1, calls)
	for _, r := range results {
		assert.Same(t, results[0], r)
	}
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
