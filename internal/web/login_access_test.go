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

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
	"github.com/netresearch/ldap-manager/internal/options"
)

const (
	accessBaseDN  = "dc=test,dc=local"
	accessGroupDN = "cn=access,ou=groups," + accessBaseDN
	accessOtherDN = "cn=other,ou=groups," + accessBaseDN
)

// fakeLoginDirectory answers the username lookup from users and the
// membership filter from members (group DN to member DNs).
type fakeLoginDirectory struct {
	users    map[string]string
	userErr  error
	members  map[string][]string
	groupErr map[string]error
	calls    int
}

func (f *fakeLoginDirectory) FindUserBySAMAccountNameContext(_ context.Context, username string) (*ldap.User, error) {
	f.calls++

	if f.userErr != nil {
		return nil, f.userErr
	}

	dn, ok := f.users[strings.ToLower(username)]
	if !ok {
		return nil, ldap.ErrUserNotFound
	}

	user := cachetest.NewUserWithDN(dn, username, username, true, nil)

	return &user, nil
}

func (f *fakeLoginDirectory) SearchIter(_ context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	f.calls++

	return func(yield func(*goldap.Entry, error) bool) {
		if err := f.groupErr[req.BaseDN]; err != nil {
			yield(nil, err)

			return
		}

		for _, member := range f.members[req.BaseDN] {
			if strings.Contains(req.Filter, "(member="+goldap.EscapeFilter(member)+")") {
				yield(goldap.NewEntry(req.BaseDN, nil), nil)

				return
			}
		}
	}
}

func TestLoginAccess_Admits(t *testing.T) {
	t.Parallel()

	noSuchObject := goldap.NewError(goldap.LDAPResultNoSuchObject, errors.New("no such object"))
	directory := func() *fakeLoginDirectory {
		return &fakeLoginDirectory{
			users:   map[string]string{"alice": fxAliceDN, "bob": fxBobDN},
			members: map[string][]string{accessGroupDN: {fxBobDN}},
		}
	}

	tests := []struct {
		name     string
		users    []string
		groups   []string
		change   func(*fakeLoginDirectory)
		dn       string
		username string
		admitted bool
		// unchecked: refused because a lookup failed, not because of a "no".
		unchecked bool
	}{
		{name: "listed user", users: []string{"alice"}, dn: fxAliceDN, username: "alice", admitted: true},
		{name: "listed user, other case", users: []string{"Alice"}, dn: fxAliceDN, username: "aLICE", admitted: true},
		{name: "user not listed", users: []string{"alice"}, dn: fxBobDN, username: "bob"},
		{name: "a name that only contains a listed one", users: []string{"ali"}, dn: fxAliceDN, username: "alice"},
		{name: "member of the group", groups: []string{accessGroupDN}, dn: fxBobDN, username: "bob", admitted: true},
		{name: "not a member of the group", groups: []string{accessGroupDN}, dn: fxAliceDN, username: "alice"},
		{name: "OR: only the user list matches", users: []string{"alice"}, groups: []string{accessGroupDN}, dn: fxAliceDN, username: "alice", admitted: true},
		{name: "OR: only the group matches", users: []string{"alice"}, groups: []string{accessGroupDN}, dn: fxBobDN, username: "bob", admitted: true},
		{name: "second group matches", groups: []string{accessOtherDN, accessGroupDN}, dn: fxBobDN, username: "bob", admitted: true},
		{
			name: "a failed group lookup refuses", groups: []string{accessGroupDN}, dn: fxBobDN, username: "bob",
			change:    func(f *fakeLoginDirectory) { f.groupErr = map[string]error{accessGroupDN: noSuchObject} },
			unchecked: true,
		},
		{
			name: "a failed lookup does not hide the group that admits", groups: []string{accessOtherDN, accessGroupDN},
			dn: fxBobDN, username: "bob",
			change:   func(f *fakeLoginDirectory) { f.groupErr = map[string]error{accessOtherDN: noSuchObject} },
			admitted: true,
		},
		{
			name: "a failed user lookup refuses", users: []string{"alice"}, dn: fxAliceDN, username: "alice",
			change:    func(f *fakeLoginDirectory) { f.userErr = errors.New("connection reset") },
			unchecked: true,
		},
		{
			name: "a duplicated username refuses", users: []string{"alice"}, dn: fxAliceDN, username: "alice",
			change:    func(f *fakeLoginDirectory) { f.userErr = ldap.ErrSAMAccountNameDuplicated },
			unchecked: true,
		},
		{
			name: "a listed name without a user entry admits nobody", users: []string{"admin"},
			dn: "cn=admin," + accessBaseDN, username: "admin",
		},
		{
			name: "an account without a user entry is admitted by its group", groups: []string{accessGroupDN},
			change:   func(f *fakeLoginDirectory) { f.members[accessGroupDN] = []string{"cn=admin," + accessBaseDN} },
			dn:       "cn=admin," + accessBaseDN,
			username: "admin", admitted: true,
		},
		{
			name: "an entry renamed to a listed name whose user the lookup does not find", users: []string{"alice"},
			change: func(f *fakeLoginDirectory) { delete(f.users, "alice") },
			dn:     "cn=alice," + accessBaseDN, username: "alice",
		},
		{
			name: "direct bind of another entry that carries a listed user's name", users: []string{"alice"},
			dn: "cn=alice," + accessBaseDN, username: "alice",
		},
		{
			name: "direct bind of an account that is not listed", users: []string{"alice"},
			dn: "cn=admin," + accessBaseDN, username: "admin",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := directory()
			if tt.change != nil {
				tt.change(f)
			}

			err := newLoginAccess(tt.users, tt.groups).admits(t.Context(), f, tt.dn, tt.username)

			switch {
			case tt.admitted:
				require.NoError(t, err)
			case tt.unchecked:
				require.Error(t, err)
				require.NotErrorIs(t, err, errLoginNotPermitted)
			default:
				require.ErrorIs(t, err, errLoginNotPermitted)
			}
		})
	}
}

// The log names the cause when a listed name does not admit the account.
func TestLoginAccess_RefusalOfAListedNameSaysWhy(t *testing.T) {
	t.Parallel()

	err := newLoginAccess([]string{"admin"}, nil).
		admits(t.Context(), &fakeLoginDirectory{}, "cn=admin,"+accessBaseDN, "admin")
	require.ErrorIs(t, err, errLoginNotPermitted)
	require.ErrorContains(t, err, "is listed, but the lookup found no user")
}

func TestNewLoginAccess_NilOnlyWithoutAnyRestriction(t *testing.T) {
	t.Parallel()

	assert.Nil(t, newLoginAccess(nil, nil))
	assert.NotNil(t, newLoginAccess([]string{"alice"}, nil))
	assert.NotNil(t, newLoginAccess(nil, []string{accessGroupDN}))

	require.NoError(t, (&App{}).checkLoginAccess(fxAliceDN, "alice", "pw", nil), "no restriction admits everyone")
}

// restrictedApp is the full test app with a restriction that reads from f.
// simulatedSession signs in as "fakeuser".
func restrictedApp(t *testing.T, f *fakeLoginDirectory, users ...string) *App {
	t.Helper()

	app, _ := setupFullTestApp(t)
	app.loginAccess = newLoginAccess(users, []string{accessGroupDN})
	app.loginAccess.open = func(_, _ string) (loginDirectory, func(), error) { return f, func() {}, nil }

	return app
}

const fakeUserDN = "cn=fakeuser,dc=example,dc=com"

func getWith(t *testing.T, app *App, path string, cookies []*http.Cookie) (status int, location string) {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	return resp.StatusCode, resp.Header.Get("Location")
}

// A session that exists already, as a persisted one does after a restart with
// a new restriction, is held to the restriction on its next request. The test
// walks every route NewApp registers, so a new route is covered by default.
func TestLoginRestriction_CoversEveryRoute(t *testing.T) {
	public := map[string]bool{
		"/login": true, "/logout": true, "/health": true, "/health/ready": true, "/health/live": true,
	}

	app, err := NewApp(&options.Opts{
		LDAP:            ldap.Config{Server: unreachableLDAPServer, BaseDN: accessBaseDN},
		PinnedPath:      "none",
		SessionDuration: time.Hour,
		AllowedUsers:    []string{"alice"},
		AllowedGroupDNs: []string{accessGroupDN},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"alice"}, app.loginAccess.users)
	require.Equal(t, []string{accessGroupDN}, app.loginAccess.groupDNs)
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })

	f := &fakeLoginDirectory{}
	app.loginAccess.open = func(_, _ string) (loginDirectory, func(), error) { return f, func() {}, nil }

	checked := 0

	for _, route := range app.fiber.GetRoutes(true) {
		if public[route.Path] || strings.HasPrefix(route.Path, "/static") || route.Method == http.MethodHead {
			continue
		}

		checked++

		t.Run(route.Method+" "+route.Path, func(t *testing.T) {
			f.calls = 0
			path := strings.ReplaceAll(route.Path, "*", "x")
			req := httptest.NewRequestWithContext(t.Context(), route.Method, path, http.NoBody)
			for _, c := range simulatedSession(t, app) {
				req.AddCookie(c)
			}

			resp, err := app.fiber.Test(req)
			require.NoError(t, err)
			_ = resp.Body.Close()

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			assert.Equal(t, "/login", resp.Header.Get("Location"))
			assert.Equal(t, 1, f.calls, "refused by the restriction, not by something else")
		})
	}

	assert.Greater(t, checked, 20, "the walk must see the application's routes")
}

func TestRequireAuth_NotPermittedSessionIsGone(t *testing.T) {
	app := restrictedApp(t, &fakeLoginDirectory{})
	cookies := simulatedSession(t, app)

	_, location := getWith(t, app, "/users", cookies)
	require.Equal(t, "/login", location)

	app.loginAccess = nil // lifting the restriction does not revive it

	_, location = getWith(t, app, "/users", cookies)
	assert.Equal(t, "/login", location)
}

func TestRequireAuth_PermittedByGroup(t *testing.T) {
	app := restrictedApp(t, &fakeLoginDirectory{members: map[string][]string{accessGroupDN: {fakeUserDN}}})

	status, _ := getWith(t, app, "/users", simulatedSession(t, app))
	assert.Equal(t, http.StatusOK, status)
}

func TestRequireAuth_FailedCheckRefusesAndKeepsTheSession(t *testing.T) {
	f := &fakeLoginDirectory{
		members:  map[string][]string{accessGroupDN: {fakeUserDN}},
		groupErr: map[string]error{accessGroupDN: errors.New("connection reset")},
	}
	app := restrictedApp(t, f)
	cookies := simulatedSession(t, app)

	status, _ := getWith(t, app, "/users", cookies)
	assert.Equal(t, http.StatusServiceUnavailable, status)

	f.groupErr = nil
	expireVerdicts(app)

	status, _ = getWith(t, app, "/users", cookies)
	assert.Equal(t, http.StatusOK, status)
}

// expireVerdicts makes the next request of every session run a new check.
func expireVerdicts(app *App) {
	for _, v := range app.loginAccess.sessions {
		v.expires = time.Now().Add(-time.Second)
	}
}

func TestRequireAuth_RemovedMemberLosesTheSession(t *testing.T) {
	f := &fakeLoginDirectory{members: map[string][]string{accessGroupDN: {fakeUserDN}}}
	app := restrictedApp(t, f)
	cookies := simulatedSession(t, app)

	status, _ := getWith(t, app, "/users", cookies)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, 1, f.calls)

	f.members = nil

	status, _ = getWith(t, app, "/users", cookies)
	require.Equal(t, http.StatusOK, status, "the answer is reused until it expires")
	require.Equal(t, 1, f.calls)

	expireVerdicts(app)

	_, location := getWith(t, app, "/users", cookies)
	assert.Equal(t, "/login", location)
	assert.Equal(t, 2, f.calls)
}

// Answers are kept per session, so one session's answer never serves another.
func TestLoginAccess_RecallIsPerSession(t *testing.T) {
	t.Parallel()

	l := newLoginAccess([]string{"alice"}, nil)

	require.NoError(t, l.recall("one", func(*atomic.Int32) error { return nil }))
	require.ErrorIs(t, l.recall("two", func(*atomic.Int32) error { return errLoginNotPermitted }), errLoginNotPermitted)
	require.NoError(t, l.recall("one", func(*atomic.Int32) error { return errLoginNotPermitted }), "reused")

	l.sessions["one"].expires = time.Now().Add(-time.Second)
	require.NoError(t, l.recall("three", func(*atomic.Int32) error { return nil }))
	assert.NotContains(t, l.sessions, "one", "expired answers are dropped")
}

// A request that has looked up its verdict and not locked it yet keeps it in the
// map, so the requests behind it share its check instead of starting another.
func TestLoginAccess_SweepKeepsAVerdictInUse(t *testing.T) {
	t.Parallel()

	l := newLoginAccess([]string{"alice"}, nil)
	pending := func() int {
		l.mu.Lock()
		defer l.mu.Unlock()

		return l.sessions["one"].pending
	}

	require.NoError(t, l.recall("one", func(*atomic.Int32) error {
		assert.Equal(t, 1, pending(), "the running request is counted")

		return nil
	}))
	require.Zero(t, pending(), "and counted off at its end")

	verdict := l.sessions["one"]
	verdict.expires = time.Now().Add(-time.Second)
	verdict.pending = 1
	require.NoError(t, l.recall("two", func(*atomic.Int32) error { return nil }))
	assert.Same(t, verdict, l.sessions["one"])

	verdict.pending = 0
	require.NoError(t, l.recall("three", func(*atomic.Int32) error { return nil }))
	assert.NotContains(t, l.sessions, "one")
}

// Without a service account the check uses the user's own bind; a directory
// that cannot be reached refuses.
func TestCheckLoginAccess_UnreachableDirectoryRefuses(t *testing.T) {
	t.Parallel()

	app := &App{
		ldapConfig:  ldap.Config{Server: unreachableLDAPServer, BaseDN: accessBaseDN},
		loginAccess: newLoginAccess([]string{"alice"}, nil),
	}

	err := app.checkLoginAccess(fxAliceDN, "alice", "pw", nil)
	require.Error(t, err)
	require.NotErrorIs(t, err, errLoginNotPermitted)
}

// A bind has no deadline of its own: a directory that accepts the connection
// and stays silent must not hold the requests of the session.
func TestCheckLoginAccess_SilentDirectoryEndsAtTheDeadline(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	app := restrictedApp(t, nil)
	app.ldapConfig = ldap.Config{Server: "ldap://" + listener.Addr().String(), BaseDN: accessBaseDN}
	app.loginAccess.open = nil
	app.loginAccess.timeout = 100 * time.Millisecond

	start := time.Now()
	status, _ := getWith(t, app, "/debug/cache", simulatedSession(t, app))

	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Less(t, time.Since(start), 900*time.Millisecond)
}

// While the directory has not answered, further requests of the session are
// refused without another connection.
func TestLoginAccess_SilentDirectoryHoldsOneConnectionPerSession(t *testing.T) {
	var opened atomic.Int32

	answer := make(chan struct{})
	app := restrictedApp(t, nil)
	app.loginAccess.timeout = 20 * time.Millisecond
	app.loginAccess.open = func(_, _ string) (loginDirectory, func(), error) {
		opened.Add(1)
		<-answer

		return &fakeLoginDirectory{members: map[string][]string{accessGroupDN: {fakeUserDN}}}, func() {}, nil
	}

	cookies := simulatedSession(t, app)

	for range 5 {
		status, _ := getWith(t, app, "/debug/cache", cookies)
		require.Equal(t, http.StatusServiceUnavailable, status)
		expireVerdicts(app)
	}

	assert.Equal(t, int32(1), opened.Load())

	close(answer)
	app.loginAccess.timeout = time.Second

	require.Eventually(t, func() bool {
		expireVerdicts(app)
		status, _ := getWith(t, app, "/debug/cache", cookies)

		return status == http.StatusOK
	}, 2*time.Second, 20*time.Millisecond, "the session goes on when the directory answers again")
}

// A connection that never gets its answer must not keep the session out once
// the directory answers new ones.
func TestLoginAccess_DeadConnectionDoesNotBlockTheSession(t *testing.T) {
	var opened atomic.Int32

	never := make(chan struct{})
	t.Cleanup(func() { close(never) })

	app := restrictedApp(t, nil)
	app.loginAccess.timeout = 100 * time.Millisecond
	app.loginAccess.retry = 200 * time.Millisecond
	app.loginAccess.open = func(_, _ string) (loginDirectory, func(), error) {
		if opened.Add(1) == 1 {
			<-never
		}

		return &fakeLoginDirectory{members: map[string][]string{accessGroupDN: {fakeUserDN}}}, func() {}, nil
	}

	cookies := simulatedSession(t, app)
	status, _ := getWith(t, app, "/debug/cache", cookies)
	require.Equal(t, http.StatusServiceUnavailable, status)

	require.Eventually(t, func() bool {
		expireVerdicts(app)
		status, _ := getWith(t, app, "/debug/cache", cookies)

		return status == http.StatusOK
	}, 2*time.Second, 20*time.Millisecond)
}

// With a service account the check binds it directly: the shared client's pool
// can be empty or exhausted, and then waits longer than the check may take.
func TestCheckLoginAccess_DoesNotWaitForThePool(t *testing.T) {
	env := skipIfNoLDAP(t)
	seedLDAPData(t, env)

	app, _ := setupLDAPTestApp(t, env)
	app.loginAccess = newLoginAccess(nil, []string{"cn=developers,ou=groups," + env.baseDN})
	require.NoError(t, app.ldapReadonly.Close())

	require.NoError(t, app.checkLoginAccess("cn=testuser2,ou=users,"+env.baseDN, "testuser2", "unused", nil))
}

// Only a definite "no" counts for the rate limiter, which blocks the whole
// address.
func TestLoginHandler_RestrictionAndRateLimiter(t *testing.T) {
	env := skipIfNoLDAP(t)
	seedLDAPData(t, env)

	for name, tc := range map[string]struct {
		group, message string
		status         int
	}{
		"not permitted counts":   {"cn=admins,ou=groups," + env.baseDN, "not permitted", http.StatusOK},
		"failed check, no count": {"cn=gone,ou=groups," + env.baseDN, "could not be checked", http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			app, _ := setupLDAPTestApp(t, env)
			app.loginAccess = newLoginAccess(nil, []string{tc.group})
			before := app.rateLimiter.GetRemainingAttempts("0.0.0.0", "testuser2")

			body, _, status := postLogin(t, app, "testuser2", "password2")
			require.Contains(t, body, tc.message)
			assert.Equal(t, tc.status, status)

			want := before
			if tc.message == "not permitted" {
				want--
			}

			assert.Equal(t, want, app.rateLimiter.GetRemainingAttempts("0.0.0.0", "testuser2"))
		})
	}
}

func postLogin(t *testing.T, app *App, username, password string) (body string, cookies []*http.Cookie, status int) {
	t.Helper()

	form := url.Values{"username": {username}, "password": {password}}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()

	return string(raw), resp.Cookies(), resp.StatusCode
}
