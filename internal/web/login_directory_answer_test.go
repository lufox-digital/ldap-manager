package web

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	signInServiceDN = "cn=service,dc=test,dc=local"
	signInAliceDN   = "uid=alice,ou=people,dc=test,dc=local"
	signInRefused   = "Invalid username or password."
	signInNoAnswer  = "The sign-in is not available at the moment. Please try again later."
)

// signInDirectory is a directory with the service account, the user alice and
// the account cn=admin, which has no user entry. codes overrides the result
// code of a bind per DN; every bind is recorded.
type signInDirectory struct {
	mu    sync.Mutex
	codes map[string]uint16
	binds []string
}

func (s *signInDirectory) bind(dn, password string) uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.binds = append(s.binds, dn)

	if code, ok := s.codes[dn]; ok {
		return code
	}

	switch dn {
	case signInServiceDN, signInAliceDN, "alice@test.local", "cn=admin,dc=test,dc=local":
		if password == "right" { // pragma: allowlist secret
			return goldap.LDAPResultSuccess
		}
	}

	return goldap.LDAPResultInvalidCredentials
}

func (s *signInDirectory) search(req wireSearch) []wireEntry {
	if !strings.Contains(req.filter, "=alice)") {
		return nil
	}

	return []wireEntry{{dn: signInAliceDN, attrs: [][2]string{
		{"objectClass", "inetOrgPerson"}, {"uid", "alice"}, {"cn", "alice"},
	}}}
}

// bound returns the DNs of the binds since the last call.
func (s *signInDirectory) bound() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	got := s.binds
	s.binds = nil

	return got
}

// signInApp is a login page in front of server, with the service account
// unless withService is false.
func signInApp(t *testing.T, server string, withService bool) *App {
	t.Helper()

	app := buildLoginApp(t)
	app.ldapConfig = ldap.Config{Server: server, BaseDN: "dc=test,dc=local"}
	app.ldapReadonly = nil

	if withService {
		cfg := app.ldapConfig
		cfg.SkipConnectionCheck = true

		client, err := ldap.New(cfg, signInServiceDN, "right")
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })

		app.ldapReadonly = client
	}

	return app
}

// signIn sends the login form and returns the status and the page.
func signIn(t *testing.T, app *App, username, password string) (int, string) {
	t.Helper()

	form := url.Values{"username": {username}, "password": {password}}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, string(body)
}

// counted returns the failed attempts that the sign-in limiter holds.
func counted(app *App) int {
	app.rateLimiter.mu.RLock()
	defer app.rateLimiter.mu.RUnlock()

	total := 0
	for _, entry := range app.rateLimiter.attempts {
		failures, pending := entry.total()
		total += failures + pending
	}

	return total
}

// closedPort is the address of a port that nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	defer func() { _ = listener.Close() }()

	return "ldap://" + listener.Addr().String()
}

// Only a refused password counts for the sign-in limit. When the directory
// does not answer or refuses the service account, the page says that the
// sign-in is not available, with status 503, and nothing is counted.
func TestSignIn_OnlyARefusedPasswordCounts(t *testing.T) {
	const (
		busy   = goldap.LDAPResultBusy
		wrong  = goldap.LDAPResultInvalidCredentials
		syntax = goldap.LDAPResultInvalidDNSyntax
	)

	cases := []struct {
		name       string
		noService  bool
		down       bool
		codes      map[string]uint16
		username   string
		password   string
		wantStatus int
	}{
		{name: "service account: accepted", username: "alice", password: "right", wantStatus: http.StatusSeeOther},
		{name: "service account: wrong password", username: "alice", password: "wrong", wantStatus: http.StatusOK},
		{name: "service account: unknown user", username: "nobody", password: "wrong", wantStatus: http.StatusOK},
		{name: "service account: impossible user name", username: "ali\tce", password: "wrong", wantStatus: http.StatusOK},
		{name: "service account: account without a user entry", username: "admin", password: "right", wantStatus: http.StatusSeeOther},
		{name: "service account: directory down", down: true, username: "alice", password: "right", wantStatus: http.StatusServiceUnavailable},
		{
			name: "service account: refused by the directory", codes: map[string]uint16{signInServiceDN: wrong},
			username: "alice", password: "right", wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "service account: directory busy at the user's bind", codes: map[string]uint16{signInAliceDN: busy},
			username: "alice", password: "right", wantStatus: http.StatusServiceUnavailable,
		},
		{name: "own bind: accepted", noService: true, username: "alice", password: "right", wantStatus: http.StatusSeeOther},
		{name: "own bind: wrong password", noService: true, username: "alice", password: "wrong", wantStatus: http.StatusOK},
		{name: "own bind: unknown user", noService: true, username: "nobody", password: "wrong", wantStatus: http.StatusOK},
		{name: "own bind: impossible user name", noService: true, username: "a=b", password: "wrong", wantStatus: http.StatusOK},
		{name: "own bind: account without a user entry", noService: true, username: "admin", password: "right", wantStatus: http.StatusSeeOther},
		{name: "own bind: directory down", noService: true, down: true, username: "alice", password: "right", wantStatus: http.StatusServiceUnavailable},
		{
			// OpenLDAP refuses the form user@domain as no DN; the binds by DN decide.
			name: "own bind: user@domain is no DN and the password is wrong", noService: true,
			codes: map[string]uint16{"alice@test.local": syntax}, username: "alice", password: "wrong", wantStatus: http.StatusOK,
		},
		{
			name: "own bind: every bind answered busy", noService: true,
			codes: map[string]uint16{
				"alice@test.local": busy, "cn=alice,dc=test,dc=local": busy, "uid=alice,dc=test,dc=local": busy,
			},
			username: "alice", password: "right", wantStatus: http.StatusServiceUnavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := &signInDirectory{codes: tc.codes}
			server := newWireDirectoryWithBind(t, dir.bind, dir.search).url()

			if tc.down {
				server = closedPort(t)
			}

			app := signInApp(t, server, !tc.noService)

			// More attempts than the limit allows.
			for range DefaultRateLimiterConfig().MaxAttempts + 1 {
				status, body := signIn(t, app, tc.username, tc.password)
				require.Equal(t, tc.wantStatus, status)

				if tc.wantStatus == http.StatusServiceUnavailable {
					assert.Contains(t, body, signInNoAnswer)
					assert.NotContains(t, body, "aria-invalid", "the fields are not wrong")
					assert.Zero(t, counted(app), "no answer about the password counts nothing")
				}

				if tc.wantStatus == http.StatusOK {
					assert.Contains(t, body, signInRefused)
					assert.Equal(t, 1, counted(app), "a refused password counts")

					break
				}
			}
		})
	}
}

// A sign-in ends when the directory stops answering, wherever it does, and the
// attempt is given back.
func TestSignIn_EndsWhenTheDirectoryGoesSilent(t *testing.T) {
	const (
		aliceUPN    = "alice@test.local"
		aliceDirect = "cn=alice,dc=test,dc=local"
	)

	silentFor := func(dns ...string) func(string) bool {
		return func(dn string) bool { return slices.Contains(dns, dn) }
	}
	everywhere := func(string) bool { return true }
	nowhere := func(string) bool { return false }

	for name, tc := range map[string]struct {
		noService    bool
		silentBind   func(dn string) bool
		silentSearch bool
		codes        map[string]uint16
	}{
		"service account: everywhere":          {silentBind: everywhere, silentSearch: true},
		"service account: search for the user": {silentBind: nowhere, silentSearch: true},
		"service account: bind as the user":    {silentBind: silentFor(signInAliceDN)},
		"own bind: everywhere":                 {noService: true, silentBind: everywhere, silentSearch: true},
		"own bind: lookup after user@domain": {
			noService: true, silentBind: nowhere, silentSearch: true,
			codes: map[string]uint16{aliceUPN: goldap.LDAPResultSuccess},
		},
		"own bind: direct bind after user@domain": {
			noService: true, silentBind: silentFor(aliceDirect),
			codes: map[string]uint16{aliceUPN: goldap.LDAPResultInvalidDNSyntax},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var silent atomic.Bool

			dir := &signInDirectory{codes: tc.codes}
			held := make(chan struct{})
			wire := newWireDirectoryWithBind(t, func(dn, password string) uint16 {
				if silent.Load() && tc.silentBind(dn) {
					<-held
				}

				return dir.bind(dn, password)
			}, func(req wireSearch) []wireEntry {
				if silent.Load() && tc.silentSearch {
					<-held
				}

				return dir.search(req)
			})

			t.Cleanup(func() { close(held) })

			app := signInApp(t, wire.url(), !tc.noService)
			app.signInTimeout = 300 * time.Millisecond

			silent.Store(true)

			type answer struct {
				status int
				page   string
			}

			answered := make(chan answer, 1)

			go func() {
				status, page := postSignIn(app, "alice")
				answered <- answer{status, page}
			}()

			select {
			case got := <-answered:
				assert.Equal(t, http.StatusServiceUnavailable, got.status)
				assert.Contains(t, got.page, signInNoAnswer)
				assert.Zero(t, counted(app), "the attempt is given back")
			case <-time.After(5 * time.Second):
				t.Fatal("the sign-in outlasts its deadline")
			}
		})
	}
}

// A bind that says nothing about the account ends the sign-in as an outage. The
// attempt is given back only when nothing was refused before, or guesses would
// be free while the directory is busy.
func TestSignIn_OutageBetweenTheBinds(t *testing.T) {
	const (
		aliceUPN = "alice@test.local"
		aliceCN  = "cn=alice,dc=test,dc=local"
		aliceUID = "uid=alice,dc=test,dc=local"
		adminCN  = "cn=admin,dc=test,dc=local"
		syntax   = goldap.LDAPResultInvalidDNSyntax
		refused  = goldap.LDAPResultInvalidCredentials
	)

	for outage, code := range map[string]uint16{
		"busy": goldap.LDAPResultBusy, "unavailable": goldap.LDAPResultUnavailable,
		"other": goldap.LDAPResultOther, "operations error": goldap.LDAPResultOperationsError,
	} {
		for name, tc := range map[string]struct {
			withService bool
			username    string
			codes       map[string]uint16
			wantCount   int
		}{
			"first bind, guesses refused": {
				username: "alice", codes: map[string]uint16{aliceUPN: code, aliceCN: refused, aliceUID: refused},
			},
			"first direct bind": {
				username: "alice", codes: map[string]uint16{aliceUPN: syntax, aliceCN: code, aliceUID: refused},
			},
			"second direct bind after a refused one": {
				username: "alice", codes: map[string]uint16{aliceUPN: syntax, aliceCN: refused, aliceUID: code}, wantCount: 1,
			},
			"direct bind after the user's account refused": {
				username: "alice", codes: map[string]uint16{aliceUPN: refused, aliceCN: code}, wantCount: 1,
			},
			"service account: bind as the user": {
				withService: true, username: "alice", codes: map[string]uint16{signInAliceDN: code},
			},
			"service account: direct bind of an account without a user entry": {
				withService: true, username: "admin", codes: map[string]uint16{adminCN: code}, wantCount: 1,
			},
			"service account: direct bind after the user's account refused": {
				withService: true, username: "alice", codes: map[string]uint16{signInAliceDN: refused, aliceCN: code}, wantCount: 1,
			},
		} {
			t.Run(outage+"/"+name, func(t *testing.T) {
				dir := &signInDirectory{codes: tc.codes}
				app := signInApp(t, newWireDirectoryWithBind(t, dir.bind, dir.search).url(), tc.withService)

				status, page := signIn(t, app, tc.username, "right")
				assert.Equal(t, http.StatusServiceUnavailable, status)
				assert.Contains(t, page, signInNoAnswer)
				assert.Equal(t, tc.wantCount, counted(app))
			})
		}
	}
}

// A known and an unknown user name get the same answers, one after the other and
// up to the block, when the directory is busy at the direct bind.
func TestSignIn_BusyDirectBindDoesNotTellNamesApart(t *testing.T) {
	const busy = goldap.LDAPResultBusy

	for _, withService := range []bool{true, false} {
		answers := func(username string) (got []string) {
			dir := &signInDirectory{codes: map[string]uint16{"cn=" + username + ",dc=test,dc=local": busy}}
			app := signInApp(t, newWireDirectoryWithBind(t, dir.bind, dir.search).url(), withService)

			for range DefaultRateLimiterConfig().MaxAttempts + 2 {
				status, page := signIn(t, app, username, "wrong")
				got = append(got, strconv.Itoa(status)+strings.ReplaceAll(page, username, "NAME"))
			}

			return got
		}

		known := answers("alice")
		assert.Equal(t, known, answers("ghost"))
		assert.Contains(t, known[0], signInNoAnswer)
		assert.True(t, strings.HasPrefix(known[len(known)-1], strconv.Itoa(http.StatusTooManyRequests)), "the attempts count")
	}
}

// Directories answer a name that they cannot bind in two ways: it is no DN, or
// no entry has it. Both lead to the next form of the name.
func TestSignIn_NamesTheDirectoryCannotBind(t *testing.T) {
	const missing, syntax = goldap.LDAPResultNoSuchObject, goldap.LDAPResultInvalidDNSyntax

	codes := map[string]uint16{
		"alice@test.local": syntax, "cn=alice,dc=test,dc=local": missing, "uid=alice,dc=test,dc=local": missing,
		"admin@test.local": missing,
	}

	for username, want := range map[string]int{"alice": http.StatusOK, "admin": http.StatusSeeOther} {
		dir := &signInDirectory{codes: codes}
		app := signInApp(t, newWireDirectoryWithBind(t, dir.bind, dir.search).url(), false)

		status, page := signIn(t, app, username, "right")
		assert.Equal(t, want, status, username)

		if want == http.StatusOK {
			assert.Contains(t, page, signInRefused, "an unknown user reads like a wrong password")
			assert.Equal(t, 1, counted(app))
		}
	}
}

// A login restriction that a busy directory leaves open refuses nobody for good.
func TestSignIn_RestrictionWithABusyDirectory(t *testing.T) {
	for name, access := range map[string]*loginAccess{
		"user":  newLoginAccess([]string{"alice"}, nil),
		"group": newLoginAccess(nil, []string{accessGroupDN}),
	} {
		t.Run(name, func(t *testing.T) {
			dir := &signInDirectory{}
			wire := newWireDirectoryWithBind(t, dir.bind, dir.search)
			app := signInApp(t, wire.url(), true)
			app.loginAccess = access
			app.loginAccess.open = func(dn, password string) (loginDirectory, func(), error) {
				wire.failSearch.Store(uint32(goldap.LDAPResultBusy))

				app.serviceDN, app.servicePassword = signInServiceDN, "right" // pragma: allowlist secret

				return app.openLoginDirectory(dn, password)
			}

			status, page := signIn(t, app, "alice", "right")
			assert.Equal(t, http.StatusServiceUnavailable, status)
			assert.Contains(t, page, "could not be checked")
			assert.Zero(t, counted(app))
		})
	}
}

// A page that told an unknown user from a wrong password would list the
// accounts of the directory.
func TestSignIn_UnknownUserAndWrongPasswordReadTheSame(t *testing.T) {
	for _, withService := range []bool{true, false} {
		dir := &signInDirectory{}
		app := signInApp(t, newWireDirectoryWithBind(t, dir.bind, dir.search).url(), withService)

		_, known := signIn(t, app, "alice", "wrong")
		_, unknown := signIn(t, app, "ghost", "wrong")

		assert.Equal(t, strings.ReplaceAll(known, "alice", "NAME"), strings.ReplaceAll(unknown, "ghost", "NAME"))
	}
}

// Nothing is counted while the service account does not work, so no password
// may be checked either: the direct bind stays out.
func TestSignIn_NoPasswordIsCheckedWithoutTheServiceAccount(t *testing.T) {
	dir := &signInDirectory{codes: map[string]uint16{signInServiceDN: goldap.LDAPResultInvalidCredentials}}
	app := signInApp(t, newWireDirectoryWithBind(t, dir.bind, dir.search).url(), true)

	status, _ := signIn(t, app, "admin", "right")
	assert.Equal(t, http.StatusServiceUnavailable, status)

	bound := dir.bound()
	require.NotEmpty(t, bound, "the service account was tried")

	for _, dn := range bound {
		assert.Equal(t, signInServiceDN, dn)
	}
}

// The login restriction refuses an account for good, which counts, or it could
// not be checked, which does not.
func TestSignIn_RestrictionNotChecked(t *testing.T) {
	for name, tc := range map[string]struct {
		members    []string
		openErr    error
		wantStatus int
		wantCount  int
		wantText   string
	}{
		"admitted":    {members: []string{signInAliceDN}, wantStatus: http.StatusSeeOther},
		"refused":     {wantStatus: http.StatusOK, wantCount: 1, wantText: "Your account is not permitted"},
		"not checked": {openErr: io.ErrUnexpectedEOF, wantStatus: http.StatusServiceUnavailable, wantText: "could not be checked"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := &signInDirectory{}
			app := signInApp(t, newWireDirectoryWithBind(t, dir.bind, dir.search).url(), true)
			app.loginAccess = newLoginAccess(nil, []string{accessGroupDN})
			app.loginAccess.open = func(_, _ string) (loginDirectory, func(), error) {
				return &fakeLoginDirectory{members: map[string][]string{accessGroupDN: tc.members}}, func() {}, tc.openErr
			}

			status, body := signIn(t, app, "alice", "right")
			assert.Equal(t, tc.wantStatus, status)
			assert.Contains(t, body, tc.wantText)
			assert.Equal(t, tc.wantCount, counted(app))
		})
	}
}

// The directory accepted the password, but the entry could not be read. That
// is no wrong password, whatever a second bind would answer.
func TestSignIn_OwnBindAcceptedButLookupFails(t *testing.T) {
	dir := &signInDirectory{}
	wire := newWireDirectoryWithBind(t, dir.bind, dir.search)
	wire.failSearch.Store(uint32(goldap.LDAPResultBusy))

	app := signInApp(t, wire.url(), false)

	status, body := signIn(t, app, "alice", "right")
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Contains(t, body, signInNoAnswer)
	assert.Zero(t, counted(app))

	for _, dn := range dir.bound() {
		assert.Equal(t, "alice@test.local", dn, "no bind under another name")
	}
}

// Two entries with one user name let nobody sign in. The page must not show
// that the name exists, so it reads like a wrong password and counts; the
// operator finds the cause in the log.
func TestSignIn_AmbiguousUserNameReadsLikeAWrongPassword(t *testing.T) {
	for name, withService := range map[string]bool{"service account": true, "own bind": false} {
		t.Run(name, func(t *testing.T) {
			dir := &signInDirectory{}
			app := signInApp(t, newWireDirectoryWithBind(t, dir.bind, func(req wireSearch) []wireEntry {
				if !strings.Contains(req.filter, "=alice)") {
					return nil
				}

				return append(dir.search(req), wireEntry{dn: "uid=alice,ou=old,dc=test,dc=local", attrs: [][2]string{
					{"objectClass", "inetOrgPerson"}, {"uid", "alice"}, {"cn", "alice"},
				}})
			}).url(), withService)

			buf := captureLog(t)
			status, ambiguous := signIn(t, app, "alice", "right")
			logged := buf.String()

			assert.Equal(t, http.StatusOK, status)
			assert.Equal(t, 1, counted(app))
			assert.Contains(t, logged, `"level":"error"`)
			assert.Contains(t, logged, "several entries have this user name")
			assert.Contains(t, logged, `"username":"alice"`)

			_, unknown := signIn(t, app, "ghost", "wrong")
			assert.Equal(t, strings.ReplaceAll(unknown, "ghost", "NAME"), strings.ReplaceAll(ambiguous, "alice", "NAME"))
		})
	}
}
