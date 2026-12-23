package web

import (
	"context"
	"errors"
	"io"
	"iter"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/session"
	"github.com/gofiber/storage/memory/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// securityApp is an app whose users are seeded and whose section reader is f.
func securityApp(t *testing.T, readOnly bool, f securityClient) (*App, []*http.Cookie) {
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

	return app, createAuthSession(t, app, store)
}

// securityFragment fetches the section the way the placeholder does.
func securityFragment(t *testing.T, readOnly bool, f securityClient) string {
	t.Helper()

	app, cookies := securityApp(t, readOnly, f)

	status, body := getBody(t, app, sectionPath, cookies, map[string]string{"HX-Request": "true"})
	require.Equal(t, http.StatusOK, status)

	return body
}

var sectionPath = "/account-security/" + url.PathEscape(fxAliceDN)

func lockedAliceFixture() *fakeSecurityClient {
	f := newFakeSecurityClient()
	f.put(fxAliceDN, map[string][]string{
		"msDS-User-Account-Control-Computed": {"16"},
		"lockoutTime":                        {fileTime(time.Now().Add(-time.Minute))},
		"badPwdCount":                        {"4"},
		"pwdLastSet":                         {fileTime(time.Now().Add(-72 * time.Hour))},
	})
	f.lock(fxAliceDN, ldap.AccountLockState{
		Status: ldap.AccountLocked, Kind: ldap.AccountLockActiveDirectory, LockedAt: time.Now().Add(-time.Minute).UTC(),
	})

	return f
}

// The page and the drawer render at once: they carry a placeholder that loads
// the section from its own route, and read nothing from the directory.
func TestUserPage_RendersAPlaceholderWithoutReadingTheSection(t *testing.T) {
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
			f := lockedAliceFixture()
			app, cookies := securityApp(t, false, f)

			status, body := getBody(t, app, "/users/"+url.PathEscape(fxAliceDN)+tc.query, cookies, tc.headers)
			require.Equal(t, http.StatusOK, status)

			has(t, body, "data-account-security-loading")
			has(t, body, `hx-get="`+sectionPath+`"`)
			has(t, body, `hx-trigger="load"`)
			has(t, body, "Reading the account security", "the placeholder has a text of its own")
			has(t, body, `href="/users/`+url.PathEscape(fxAliceDN)+`?security=inline"`, "link for browsers without JavaScript")
			lacks(t, body, "aria-live", "the swap announces nothing")
			lacks(t, body, "4 recorded")
			assert.Empty(t, f.requests, "the page did not wait for the directory")
		})
	}
}

// Without JavaScript the link of the placeholder shows the page with the
// section read inline.
func TestUserPage_InlineLinkReadsTheSectionWithThePage(t *testing.T) {
	app, cookies := securityApp(t, false, lockedAliceFixture())

	status, body := getBody(t, app, "/users/"+url.PathEscape(fxAliceDN)+"?security=inline", cookies, nil)
	require.Equal(t, http.StatusOK, status)

	has(t, body, "4 recorded")
	lacks(t, body, "data-account-security-loading")
	has(t, body, `>locked</span>`)
}

func TestAccountSecurityFragment_ShowsTheSection(t *testing.T) {
	body := securityFragment(t, false, lockedAliceFixture())

	has(t, body, `data-account-security`)
	has(t, body, `id="account-security-title"`)
	has(t, body, "<dl")
	has(t, body, "Locked")
	has(t, body, "4 recorded")
	has(t, body, "drawer__badge--danger", "the locked state has a badge")
	lacks(t, body, "aria-live", "no live region: the swap must not announce the whole section")
	lacks(t, body, "autofocus")
}

// The e2e journeys look for one .drawer__kv list (Playwright rejects a locator
// that matches two); the section must not add a second.
func TestAccountSecurityFragment_ListIsNotADrawerKV(t *testing.T) {
	body := securityFragment(t, false, lockedAliceFixture())

	lacks(t, body, `class="drawer__kv"`)
}

// Part A is read-only, so the section is there in read-only mode too.
func TestAccountSecurityFragment_InReadOnlyMode(t *testing.T) {
	body := securityFragment(t, true, lockedAliceFixture())

	has(t, body, `data-account-security`)
	has(t, body, "4 recorded")
}

func TestAccountSecurityFragment_NeedsASession(t *testing.T) {
	app, _ := securityApp(t, false, lockedAliceFixture())

	status, _ := getBody(t, app, sectionPath, nil, nil)
	assert.NotEqual(t, http.StatusOK, status)
}

// The header badge followed lockoutTime > 0, a value that stays after a lock
// ended. It follows the computed lock state now, and the fragment swaps it in
// out of band.
func TestAccountSecurityFragment_LockedBadgeFollowsTheLiveLockState(t *testing.T) {
	notLocked := newFakeSecurityClient()
	notLocked.put(fxAliceDN, map[string][]string{
		"msDS-User-Account-Control-Computed": {"0"},
		"lockoutTime":                        {fileTime(time.Now().Add(-48 * time.Hour))},
	})

	body := securityFragment(t, false, notLocked)
	has(t, body, `id="account-locked-badge"`)
	has(t, body, `hx-swap-oob="true"`)
	lacks(t, body, `>locked</span>`)

	body = securityFragment(t, false, lockedAliceFixture())
	has(t, body, `>locked</span>`)
}

// The header badge "must change password" followed the snapshot (pwdLastSet 0),
// which an account that never expires also has. It follows the live row now.
func TestAccountSecurityFragment_MustChangeBadgeFollowsTheLiveRow(t *testing.T) {
	const badge = `>must change password</span>`

	stale := func() (*App, []*http.Cookie) {
		app, cookies := securityApp(t, false, nil)
		users := fixtureUsers()
		users[0].MustChangePassword = true // pwdLastSet=0 in the snapshot // pragma: allowlist secret
		cachetest.Seed(app.ldapCache, users, fixtureGroups(), []ldap.Computer{})

		return app, cookies
	}

	t.Run("the page has no badge before the section is read", func(t *testing.T) {
		app, cookies := stale()
		_, body := getBody(t, app, "/users/"+url.PathEscape(fxAliceDN), cookies, nil)
		lacks(t, body, badge)
	})

	t.Run("a password that never expires shows no badge", func(t *testing.T) {
		f := newFakeSecurityClient()
		f.put(fxAliceDN, map[string][]string{"msDS-User-Account-Control-Computed": {"0"}, "pwdLastSet": {"0"}})
		app, cookies := stale()
		app.securityClient = f

		_, body := getBody(t, app, sectionPath, cookies, nil)
		has(t, body, `id="account-must-change-badge"`)
		lacks(t, body, badge)
	})

	t.Run("an expired password shows the badge", func(t *testing.T) {
		f := newFakeSecurityClient()
		f.put(fxAliceDN, map[string][]string{"msDS-User-Account-Control-Computed": {"8388608"}, "pwdLastSet": {"0"}})
		app, cookies := stale()
		app.securityClient = f

		_, body := getBody(t, app, sectionPath, cookies, nil)
		has(t, body, badge)
	})

	t.Run("an unreadable entry shows none", func(t *testing.T) {
		app, cookies := stale()
		app.securityClient = newFakeSecurityClient()

		_, body := getBody(t, app, sectionPath, cookies, nil)
		lacks(t, body, badge)
	})
}

func TestAccountSecurityFragment_UnreadableEntryStillAnswers(t *testing.T) {
	body := securityFragment(t, false, newFakeSecurityClient())

	has(t, body, `data-account-security`)
	has(t, body, "cannot read this entry")
	lacks(t, body, `>locked</span>`)
}

func TestAccountSecurityFragment_EntryOutsideTheBaseIsNotRead(t *testing.T) {
	f := lockedAliceFixture()
	app, cookies := securityApp(t, false, f)
	app.ldapConfig.BaseDN = "dc=elsewhere,dc=example"

	_, body := getBody(t, app, sectionPath, cookies, nil)

	assert.Empty(t, f.requests, "no search for an entry outside the base")
	has(t, body, "outside the directory base")
}

// htmx swaps only a 200 fragment, so every other answer of the section route
// is turned into one: an ended session redirects through HX-Redirect (htmx
// would follow a 303 and swap the login page into the section), and any other
// failure is the Unknown section.
func TestAccountSecurityFragment_HTMXAnswersAreAlwaysSwappable(t *testing.T) {
	hx := map[string]string{"HX-Request": "true"}

	requireRedirect := func(t *testing.T, app *App, cookies []*http.Cookie) {
		t.Helper()

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, sectionPath, http.NoBody)
		req.Header.Set("HX-Request", "true")

		for _, ck := range cookies {
			req.AddCookie(ck)
		}

		resp, err := app.fiber.Test(req)
		require.NoError(t, err)

		defer func() { _ = resp.Body.Close() }()

		raw, _ := io.ReadAll(resp.Body)

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "/login", resp.Header.Get("HX-Redirect"))
		assert.Empty(t, resp.Header.Get("Location"))
		assert.Empty(t, string(raw), "no login page in the body")
	}

	t.Run("no session redirects with HX-Redirect", func(t *testing.T) {
		app, _ := securityApp(t, false, lockedAliceFixture())

		requireRedirect(t, app, nil)
	})

	t.Run("rejected credentials end the session with HX-Redirect", func(t *testing.T) {
		app, cookies := securityApp(t, false, nil)
		app.securityClient = nil
		app.securityDial = func(_, _ string) (securityClient, func(), error) {
			return nil, nil, goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
		}

		// the request that finds the rejection shows it; the next one is sent away
		status, body := getBody(t, app, sectionPath, cookies, hx)
		assert.Equal(t, http.StatusOK, status)
		has(t, body, "The directory rejected your sign-in.")

		requireRedirect(t, app, cookies)
	})

	// The route needs the session, not the directory snapshot: a snapshot
	// load that never ends must not hold the section.
	t.Run("a stalled snapshot load does not hold the section", func(t *testing.T) {
		app, cookies := securityApp(t, false, lockedAliceFixture())

		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		app.directoryLoader = func(_, _ string) (*ldap_cache.Manager, error) {
			<-release

			return nil, errDirectoryUnavailable
		}

		started := time.Now()
		status, body := getBody(t, app, sectionPath, cookies, hx)

		assert.Equal(t, http.StatusOK, status)
		assert.Less(t, time.Since(started), 2*time.Second)
		has(t, body, "4 recorded")
	})

	// A malformed DN cannot reach the handler through a real request (the
	// router already decodes the path), so the 400 of the handler is driven
	// through the guard directly.
	t.Run("a 400 of the handler gives a 200 Unknown section for htmx and stays 400 otherwise", func(t *testing.T) {
		app, _ := securityApp(t, false, lockedAliceFixture())

		f := fiber.New()
		f.Get("/x", app.accountSecurityGuard, func(c fiber.Ctx) error {
			return sendError(c, fiber.StatusBadRequest, "Invalid link", "invalid user link")
		})

		for header, want := range map[string]int{"true": http.StatusOK, "": http.StatusBadRequest} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", http.NoBody)
			if header != "" {
				req.Header.Set("HX-Request", header)
			}

			resp, err := f.Test(req)
			require.NoError(t, err)

			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			assert.Equal(t, want, resp.StatusCode, "HX-Request %q", header)
			assert.Equal(t, header != "", strings.Contains(string(raw), "could not be loaded just now"), "HX-Request %q", header)
		}
	})
}

// failingDeleteStorage is a session storage that cannot delete a session.
type failingDeleteStorage struct {
	*memory.Storage
	fail atomic.Bool
}

func (s *failingDeleteStorage) DeleteWithContext(ctx context.Context, key string) error {
	if s.fail.Load() {
		return errors.New("storage down")
	}

	return s.Storage.DeleteWithContext(ctx, key)
}

func (s *failingDeleteStorage) Delete(key string) error {
	return s.DeleteWithContext(context.Background(), key)
}

// A rejected password is never bound again, also when the store cannot delete
// the session: the cookie stays valid, so the note has to stay.
func TestAccountSecurityFragment_RejectionHoldsWhenTheSessionCannotBeDeleted(t *testing.T) {
	storage := &failingDeleteStorage{Storage: memory.New()}
	storage.fail.Store(true)

	app, _ := securityApp(t, false, nil)
	app.securityClient = nil
	app.sessionStore = session.NewStore(session.Config{Storage: storage})
	app.securityTimeout = 100 * time.Millisecond
	app.directoryTimeout = 100 * time.Millisecond // the note outlives the longer deadline
	cookies := createAuthSession(t, app, app.sessionStore)

	var binds atomic.Int32

	app.securityDial = func(_, _ string) (securityClient, func(), error) {
		binds.Add(1)

		return nil, nil, goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
	}

	getBody(t, app, sectionPath, cookies, nil)
	require.Equal(t, int32(1), binds.Load())

	for range 2 {
		status, _ := getBody(t, app, sectionPath, cookies, nil)
		assert.NotEqual(t, http.StatusOK, status, "the old cookie is refused")
	}

	assert.Equal(t, int32(1), binds.Load(), "no further bind with the rejected password")
	assert.Equal(t, 1, noteCount(app), "the note stays while the session exists")

	// Once the store works, the next request ends the session and the note goes.
	storage.fail.Store(false)
	getBody(t, app, sectionPath, cookies, nil)
	assert.Eventually(t, func() bool { return noteCount(app) == 0 }, 3*time.Second, 20*time.Millisecond)
}

// A request that waits for the slot must not bind after the read ahead of it
// found the password rejected.
func TestAccountSecurityFragment_WaiterDoesNotBindAfterARejection(t *testing.T) {
	app, cookies, g := gatedSectionApp(t, 5*time.Second, goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("rejected")))

	var dials atomic.Int32

	app.securityClient = nil
	app.securityDial = func(_, _ string) (securityClient, func(), error) {
		dials.Add(1)

		return g, func() {}, nil
	}

	results := make(chan string, 2)

	for range 2 {
		go func() {
			_, body := getBody(t, app, sectionPath, cookies, nil)
			results <- body
		}()
	}

	require.Eventually(t, func() bool { return dials.Load() >= 1 }, 2*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	close(g.gate)

	for range 2 {
		select {
		case <-results:
		case <-time.After(5 * time.Second):
			t.Fatal("a request never finished")
		}
	}

	assert.Equal(t, int32(1), dials.Load(), "the waiter bound with a rejected password")
}

// A request whose time is up does not take a free slot and starts no read.
func TestAcquireSecuritySlot_ExpiredRequestTakesNoSlot(t *testing.T) {
	app, _ := securityApp(t, false, nil)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, ok := app.acquireSecuritySlot(ctx, "sid")
	assert.False(t, ok)

	release, ok := app.acquireSecuritySlot(t.Context(), "sid")
	assert.True(t, ok, "the slot is still free")
	release()
}

// The dial of the section ends with its deadline: a server that accepts the
// connection and never finishes the TLS handshake frees the slot in time.
func TestAccountSecurityFragment_DialEndsWithTheDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			t.Cleanup(func() { _ = c.Close() })
		}
	}()

	app, cookies := securityApp(t, false, nil)
	app.securityClient = nil
	app.ldapConfig.Server = "ldaps://" + ln.Addr().String()
	app.securityTimeout = 400 * time.Millisecond

	started := time.Now()
	_, body := getBody(t, app, sectionPath, cookies, nil)
	has(t, body, "data-account-security")

	// the worker, not only the request, must be over: the slot is free again
	require.Eventually(t, func() bool {
		release, ok := app.acquireSecuritySlot(context.Background(), "probe-"+t.Name())
		if ok {
			release()
		}

		app.securityMu.Lock()
		defer app.securityMu.Unlock()

		return len(app.securityFlights) == 0
	}, 2*time.Second, 10*time.Millisecond, "the dial outlived the deadline")
	assert.Less(t, time.Since(started), 1500*time.Millisecond)
}

// One read of the section per session is in flight; a second request waits for
// the first instead of opening another connection.
func TestAccountSecurityFragment_OneReadPerSessionInFlight(t *testing.T) {
	app, cookies, g := gatedSectionApp(t, 5*time.Second, nil)

	var dials atomic.Int32

	app.securityClient = nil
	app.securityDial = func(_, _ string) (securityClient, func(), error) {
		dials.Add(1)

		return g, func() {}, nil
	}

	results := make(chan string, 2)

	for range 2 {
		go func() {
			_, body := getBody(t, app, sectionPath, cookies, nil)
			results <- body
		}()
	}

	require.Eventually(t, func() bool { return dials.Load() >= 1 }, 2*time.Second, 5*time.Millisecond)
	time.Sleep(150 * time.Millisecond) // the second request must not have dialled meanwhile
	assert.Equal(t, int32(1), dials.Load(), "a second read started while the first was in flight")

	close(g.gate)

	for range 2 {
		select {
		case body := <-results:
			has(t, body, "data-account-security")
		case <-time.After(5 * time.Second):
			t.Fatal("a request never finished")
		}
	}

	assert.Equal(t, int32(2), dials.Load(), "the second request read after the first ended")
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
	status, body := getBody(t, app, sectionPath, cookies, nil)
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
	path := sectionPath

	status, body := getBody(t, app, path, cookies, nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "The directory rejected your sign-in.")
	require.Equal(t, 1, binds)

	status, _ = getBody(t, app, path, cookies, nil)
	assert.NotEqual(t, http.StatusOK, status, "the session ended, so the page is not served again")
	assert.Equal(t, 1, binds, "no further bind after the rejection")
}

// gatedSecurityClient answers the first search at once, as the entry read of
// the section does, and holds every later one (the policy read, a second
// connection of the library) until gate is closed, then fails with fail.
type gatedSecurityClient struct {
	*fakeSecurityClient
	gate  chan struct{}
	fail  error
	calls atomic.Int32
}

func (g *gatedSecurityClient) SearchIter(ctx context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	if g.calls.Add(1) == 1 {
		return g.fakeSecurityClient.SearchIter(ctx, req)
	}

	return func(yield func(*goldap.Entry, error) bool) {
		<-g.gate

		if g.fail != nil {
			yield(nil, g.fail)

			return
		}

		for entry, err := range g.fakeSecurityClient.SearchIter(ctx, req) {
			if !yield(entry, err) {
				return
			}
		}
	}
}

// gatedSectionApp is an app whose section reads through a gatedSecurityClient;
// the user entry names a policy, so the section opens a second read.
func gatedSectionApp(t *testing.T, timeout time.Duration, fail error) (*App, []*http.Cookie, *gatedSecurityClient) {
	t.Helper()

	app, store := setupFullTestApp(t)
	cachetest.Seed(app.ldapCache, fixtureUsers(), fixtureGroups(), []ldap.Computer{})
	app.ldapConfig.BaseDN = "dc=test,dc=local"
	app.securityTimeout = timeout
	// The note outlives the longer of the two deadlines; these tests are about
	// the security section's.
	app.directoryTimeout = timeout

	f := newFakeSecurityClient()
	f.put(fxAliceDN, map[string][]string{
		"pwdPolicySubentry": {secPolicyDN}, "pwdChangedTime": {ldapTime(time.Now().Add(-time.Hour))},
	})
	f.put(secPolicyDN, lockingPolicy("3600"))

	g := &gatedSecurityClient{fakeSecurityClient: f, gate: make(chan struct{}), fail: fail}
	app.securityClient = g

	return app, createAuthSession(t, app, store), g
}

// The section reads over several connections of the library; the deadline
// covers the whole read, so a directory that stalls on the second one does not
// hold the page.
func TestUserPage_StallOnTheSecondConnectionDoesNotHoldThePage(t *testing.T) {
	app, cookies, g := gatedSectionApp(t, 150*time.Millisecond, nil)
	t.Cleanup(func() { close(g.gate) })

	started := time.Now()
	status, body := getBody(t, app, sectionPath, cookies, nil)

	require.Equal(t, http.StatusOK, status)
	assert.Less(t, time.Since(started), 2*time.Second, "the page waited for the second connection")
	has(t, body, "The directory did not answer in time.")
}

// A rejected bind on any connection of the read ends the session, not only the
// first.
func TestUserPage_RejectedBindOnTheSecondConnectionEndsTheSession(t *testing.T) {
	app, cookies, g := gatedSectionApp(t, 5*time.Second, goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("rejected")))
	close(g.gate)

	path := sectionPath

	status, body := getBody(t, app, path, cookies, nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "The directory rejected your sign-in.")

	status, _ = getBody(t, app, path, cookies, nil)
	assert.NotEqual(t, http.StatusOK, status, "the session ended")
}

func noteCount(app *App) int {
	n := 0

	app.rejectedSessions.Range(func(_, _ any) bool { n++; return true })

	return n
}

// lateRejection drives a rejection that arrives after the deadline and waits
// until it is noted.
func lateRejection(t *testing.T) (*App, *session.Store, []*http.Cookie) {
	t.Helper()

	app, cookies, g := gatedSectionApp(t, 100*time.Millisecond,
		goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("rejected")))

	status, body := getBody(t, app, sectionPath, cookies, nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "The directory did not answer in time.")

	close(g.gate)
	require.Eventually(t, func() bool { return noteCount(app) == 1 }, 2*time.Second, 10*time.Millisecond,
		"the late rejection was noted")

	return app, app.sessionStore, cookies
}

// A rejection that arrives after the deadline cannot touch the finished
// request; the next request of that session ends it.
func TestUserPage_LateRejectedBindEndsTheSessionOnTheNextRequest(t *testing.T) {
	app, _, cookies := lateRejection(t)

	status, _ := getBody(t, app, sectionPath, cookies, nil)
	assert.NotEqual(t, http.StatusOK, status, "the next request ends the session")
	assert.Eventually(t, func() bool { return noteCount(app) == 0 }, 3*time.Second, 20*time.Millisecond, "the note goes once the session is gone")
}

// The note belongs to the session, not to the credentials: whoever signs in
// again with the same password gets a new session and is not thrown out.
func TestUserPage_LateRejectionNoteDoesNotHitANewSession(t *testing.T) {
	app, store, _ := lateRejection(t)

	fresh := createAuthSession(t, app, store)

	status, _ := getBody(t, app, sectionPath, fresh, nil)
	assert.Equal(t, http.StatusOK, status, "the first request of the new session succeeds")
}

// A note for a session that logs out is removed with it.
func TestUserPage_LateRejectionNoteEndsWithLogout(t *testing.T) {
	app, _, cookies := lateRejection(t)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/logout", http.NoBody)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.Eventually(t, func() bool { return noteCount(app) == 0 }, 3*time.Second, 20*time.Millisecond)
}

// A note for a session that never returns is gone after the session lifetime.
func TestUserPage_LateRejectionNoteExpiresWithTheSessionLifetime(t *testing.T) {
	app, cookies, g := gatedSectionApp(t, 50*time.Millisecond,
		goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("rejected")))
	app.sessionLifetime = 300 * time.Millisecond

	getBody(t, app, sectionPath, cookies, nil)
	close(g.gate)

	require.Eventually(t, func() bool { return noteCount(app) == 1 }, 2*time.Second, 10*time.Millisecond)
	assert.Eventually(t, func() bool { return noteCount(app) == 0 }, 3*time.Second, 20*time.Millisecond,
		"the note outlived the session lifetime")
}

// Fiber reuses request buffers, so a string taken from the request must be
// copied before the worker outlives the handler with it.
func TestAccountSecurityFor_WorkerKeepsACopyOfTheRequestStrings(t *testing.T) {
	app, cookies := securityApp(t, false, nil)
	app.securityClient = nil
	app.securityTimeout = 100 * time.Millisecond

	f := newFakeSecurityClient()
	f.put(fxAliceDN, map[string][]string{"badPwdCount": {"1"}})

	release := make(chan struct{})
	app.securityDial = func(_, _ string) (securityClient, func(), error) {
		<-release

		return f, func() {}, nil
	}

	buf := []byte(fxAliceDN)
	probe := fiber.New()
	probe.Get("/aliased", app.requireSession(), func(c fiber.Ctx) error {
		// a string that aliases a buffer, as c.Params does
		vm := app.accountSecurityFor(c, unsafe.String(&buf[0], len(buf))) //nolint:gosec // simulates a request buffer

		return c.SendString(vm.Note)
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/aliased", http.NoBody)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}

	resp, err := probe.Test(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	for i := range buf {
		buf[i] = 'x' // Fiber reuses the buffer for the next request
	}

	close(release)

	require.Eventually(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()

		return len(f.requests) > 0
	}, 2*time.Second, 10*time.Millisecond)

	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Equal(t, fxAliceDN, f.requests[0].BaseDN)
}

// An older timer must not remove the note of a later rejection of the same
// session.
func TestNoteRejectedSession_OlderTimerKeepsTheNewerNote(t *testing.T) {
	app, _ := securityApp(t, false, nil)
	app.sessionLifetime = 50 * time.Millisecond

	app.noteRejectedSession("sid")

	app.sessionLifetime = time.Hour // the newer note outlives the test

	app.noteRejectedSession("sid")

	time.Sleep(300 * time.Millisecond) // the first timer fired long ago

	assert.True(t, app.sessionRejected("sid"), "the first timer removed the newer note")
}
