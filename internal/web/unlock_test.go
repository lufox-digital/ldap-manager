package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
	"github.com/netresearch/ldap-manager/internal/options"
)

const (
	unlockActorDN    = "cn=john.doe,ou=users,dc=test,dc=com" // the session of createAuthSession
	unlockGroupDN    = "cn=helpdesk,ou=groups,dc=test,dc=local"
	unlockAdminGroup = "cn=admins,ou=groups,dc=test,dc=local"
)

// fakeUnlockClient is the signed-in user's own client: it reads the fake
// directory and records every unlock it is asked for.
type fakeUnlockClient struct {
	*fakeSecurityClient
	unlocks   []string
	unlockErr error
	// onUnlock changes the fake directory when the unlock succeeds.
	onUnlock func()
	// requestsAtUnlock is how many search requests the client had seen when
	// the unlock arrived.
	requestsAtUnlock int
	// deadlinesAtUnlock is how many request deadlines were recorded then, and
	// unlockDeadline the deadline of the context of the write.
	deadlinesAtUnlock int
	unlockDeadline    time.Time
}

func (f *fakeUnlockClient) UnlockUserContext(ctx context.Context, dn string) error {
	f.mu.Lock()
	f.unlocks = append(f.unlocks, dn)
	f.requestsAtUnlock = len(f.requests)
	f.deadlinesAtUnlock = len(f.deadlines)
	f.unlockDeadline, _ = ctx.Deadline()
	f.mu.Unlock()

	if f.unlockErr != nil {
		return f.unlockErr
	}

	if f.onUnlock != nil {
		f.onUnlock()
	}

	return nil
}

var memberFilterRe = regexp.MustCompile(`^\(\|\(member=(.*)\)\(uniqueMember=(.*)\)\)$`)

// SearchIter answers the membership filter of the admin group check from the
// stored member and uniqueMember values, and every other request as the
// security fake does.
func (f *fakeUnlockClient) SearchIter(ctx context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	m := memberFilterRe.FindStringSubmatch(req.Filter)
	if m == nil {
		return f.fakeSecurityClient.SearchIter(ctx, req)
	}

	return func(yield func(*goldap.Entry, error) bool) {
		f.mu.Lock()
		f.requests = append(f.requests, req)
		f.mu.Unlock()

		if err := f.failures[strings.ToLower(req.BaseDN)]; err != nil {
			yield(nil, err)

			return
		}

		stored, ok := f.entries[strings.ToLower(req.BaseDN)]
		if !ok {
			yield(nil, goldap.NewError(goldap.LDAPResultNoSuchObject, errors.New("no such object")))

			return
		}

		for _, attr := range []string{"member", "uniqueMember"} {
			for _, v := range stored[attr] {
				if strings.EqualFold(v, m[1]) {
					yield(goldap.NewEntry(req.BaseDN, nil), nil)

					return
				}
			}
		}
	}
}

func (f *fakeUnlockClient) unlockCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.unlocks...)
}

// lockedAlice is a locked Active Directory account that the fake unlocks.
func lockedAlice() *fakeUnlockClient {
	base := lockedAliceFixture()
	// Active Directory returns the groups of an ordinary account.
	base.entries[strings.ToLower(fxAliceDN)]["memberOf"] = []string{fxMidDN}
	u := &fakeUnlockClient{fakeSecurityClient: base}
	u.onUnlock = func() {
		base.put(fxAliceDN, map[string][]string{
			"msDS-User-Account-Control-Computed": {"0"},
			"lockoutTime":                        {"0"},
			"badPwdCount":                        {"0"},
			"pwdLastSet":                         {fileTime(time.Now().Add(-72 * time.Hour))},
		})
		base.lock(fxAliceDN, ldap.AccountLockState{Status: ldap.AccountNotLocked})
	}

	return u
}

// unlockApp is an app whose own-bind client is u. adminCheck says nobody is an
// administrator unless a test changes it.
func unlockApp(t *testing.T, readOnly bool, u *fakeUnlockClient) (*App, []*http.Cookie) {
	t.Helper()

	app, cookies := securityApp(t, readOnly, u)
	app.unlockClient = u
	app.adminCheck = func(string) bool { return false }

	return app, cookies
}

func postForm(t *testing.T, app *App, path string, cookies []*http.Cookie, form url.Values, headers map[string]string) (int, string) {
	t.Helper()

	resp, body := postFormResponse(t, app, path, cookies, form, headers)

	return resp.StatusCode, body
}

// postFormResponse is postForm with the response headers.
func postFormResponse(t *testing.T, app *App, path string, cookies []*http.Cookie, form url.Values, headers map[string]string) (*http.Response, string) {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp, string(body)
}

var htmxHeader = map[string]string{"HX-Request": "true"}

// postPlain sends the form without htmx, as a browser without JavaScript does.
// The answer must be a redirect to the user page, whatever the outcome, so that
// a reload does not send the unlock again. It returns the status and body of
// the page the redirect leads to, requested with the same session.
func postPlain(t *testing.T, app *App, cookies []*http.Cookie, form url.Values) (int, string) {
	t.Helper()

	resp, body := postFormResponse(t, app, "/users/unlock", cookies, form, nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "a plain form post is answered with a redirect: %s", body)
	require.Equal(t, "/users/"+url.PathEscape(form.Get("target_dn"))+"?security=inline", resp.Header.Get("Location"))

	return getBody(t, app, resp.Header.Get("Location"), append(append([]*http.Cookie{}, cookies...), resp.Cookies()...), nil)
}

func unlockForm(dn string) url.Values { return url.Values{"target_dn": {dn}} }

// lockedBuffer is a log sink that is safe for the goroutines of a request.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// captureLog routes the global logger into a buffer for the test.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()

	buf := &lockedBuffer{}
	previous := log.Logger
	log.Logger = zerolog.New(buf)

	t.Cleanup(func() { log.Logger = previous })

	return buf
}

// auditLines returns the unlock audit lines of the log.
func auditLines(logged string) []string {
	var out []string

	for _, line := range strings.Split(logged, "\n") {
		if strings.Contains(line, `"event":"account_unlock"`) {
			out = append(out, line)
		}
	}

	return out
}

// simple-ldap-go replaces the go-ldap error of some result codes with a
// sentinel (3, 32, 34, 49, 52, 81), so the result code is read with
// GetLDAPResultCode and the sentinel decides the outcome.
func TestClassifyUnlockError_ReadsTheCodeAndSentinelsOfTheLibrary(t *testing.T) {
	cases := map[string]struct {
		code   uint16
		result string
		known  bool // the unlock may have been applied
	}{
		"no such object":   {goldap.LDAPResultNoSuchObject, unlockNotFound, false},
		"unavailable":      {goldap.LDAPResultUnavailable, unlockUnavailable, false},
		"server down":      {goldap.LDAPResultServerDown, unlockConnectionLost, true},
		"access denied":    {goldap.LDAPResultInsufficientAccessRights, unlockRefusedDir, false},
		"constraint":       {goldap.LDAPResultConstraintViolation, unlockRefusedDir, false},
		"time limit":       {goldap.LDAPResultTimeLimitExceeded, unlockRefusedDir, false},
		"client side code": {goldap.ErrorNetwork, unlockConnectionLost, true},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			wrapped := ldap.WrapLDAPError("UnlockUser", "ldap.test", goldap.NewError(tc.code, errors.New("detail")))

			refusal, code := classifyUnlockError(wrapped)

			assert.Equal(t, tc.result, refusal.result)
			assert.Equal(t, tc.code, code, "the result code is read through the library's wrapper")
			assert.Equal(t, tc.known, refusal.outcomeUnknown())

			// The same code as the go-ldap error itself, unwrapped.
			refusal, code = classifyUnlockError(goldap.NewError(tc.code, errors.New("detail")))
			assert.Equal(t, tc.code, code)
			assert.NotEqual(t, unlockFailed, refusal.result)
		})
	}
}

// The unlock reads nothing from the viewer's directory snapshot, so a session
// is enough: a snapshot that cannot be loaded does not stop the unlock or send
// a valid session to the login page.
func TestUnlock_DoesNotLoadTheViewerSnapshot(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)

	var loads atomic.Int32

	app.directoryLoader = func(_, _ string) (*ldap_cache.Manager, error) {
		loads.Add(1)

		return nil, errDirectoryUnavailable
	}

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	has(t, body, "Unlock sent.")
	assert.Equal(t, []string{fxAliceDN}, u.unlockCalls())
	assert.Zero(t, loads.Load(), "no directory snapshot was loaded for the unlock")
}

func TestUnlock_UnlocksAndShowsTheStateReadAfterwards(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)
	logged := captureLog(t)

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []string{fxAliceDN}, u.unlockCalls(), "one unlock, for the account that was asked")
	has(t, body, "Unlock sent.")
	has(t, body, "id=\"account-unlock-result\"")
	has(t, body, `role="status"`)
	has(t, body, "None recorded", "the failed attempts are the ones read afterwards")
	lacks(t, body, "data-unlock-form", "an unlocked account offers no unlock")
	lacks(t, body, ">locked</span>", "the header badge follows the state read afterwards")
	has(t, body, `hx-swap-oob="true"`)

	lines := auditLines(logged.String())
	require.Len(t, lines, 1)
	assert.JSONEq(t, fmt.Sprintf(
		`{"level":"info","event":"account_unlock","actor":%q,"target":%q,"action":"unlock","result":"unlocked","message":"account unlock"}`,
		unlockActorDN, fxAliceDN), lines[0])
}

// The page shows what the directory says afterwards, not what the request
// hoped for: an accepted unlock after which the account still reads locked is
// reported as such, and the form is offered again.
func TestUnlock_AcceptedButStillLockedIsReportedAsRead(t *testing.T) {
	u := lockedAlice()
	u.onUnlock = nil
	app, cookies := unlockApp(t, false, u)

	_, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	has(t, body, "Not unlocked.")
	has(t, body, "still reads as locked")
	has(t, body, "data-unlock-form")
	has(t, body, ">locked</span>")
}

// Only a lock the section reads as removable is sent to the directory. A hand
// made request for an account that does not read as locked changes nothing and
// is logged as refused, not as an unlock.
func TestUnlock_AccountThatDoesNotReadAsLockedIsNotUnlocked(t *testing.T) {
	u := lockedAlice()
	u.put(fxAliceDN, map[string][]string{
		"msDS-User-Account-Control-Computed": {"0"},
		"lockoutTime":                        {"0"},
		"badPwdCount":                        {"0"},
		"memberOf":                           {fxMidDN},
	})
	u.lock(fxAliceDN, ldap.AccountLockState{Status: ldap.AccountNotLocked})
	app, cookies := unlockApp(t, false, u)
	logged := captureLog(t)

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, u.unlockCalls(), "nothing was sent to the directory")
	has(t, body, "Not unlocked.")
	has(t, body, "does not read this account as locked")
	lacks(t, body, "data-unlock-form")

	lines := auditLines(logged.String())
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"level":"warn"`)
	assert.Contains(t, lines[0], `"result":"refused_not_locked"`)

	status, body = postPlain(t, app, cookies, unlockForm(fxAliceDN))
	assert.Equal(t, http.StatusOK, status)
	has(t, body, "does not read this account as locked")
	assert.Empty(t, u.unlockCalls())
}

// An OpenLDAP account reads "No lock recorded" once the stamp is gone, not the
// literal "No": the state was read, so the result must not say it was not.
func TestUnlock_OpenLDAPStateReadAfterTheUnlockIsNotReportedUnreadable(t *testing.T) {
	u := &fakeUnlockClient{fakeSecurityClient: newFakeSecurityClient()}
	u.put(fxAliceDN, map[string][]string{
		"pwdAccountLockedTime": {ldapTime(time.Now().Add(-time.Minute))}, "pwdPolicySubentry": {secPolicyDN},
	})
	u.put(secPolicyDN, lockingPolicy("3600"))
	u.lock(fxAliceDN, ldap.AccountLockState{
		Status: ldap.AccountLocked, Kind: ldap.AccountLockDuration, LockedAt: time.Now().Add(-time.Minute), Until: time.Now().Add(59 * time.Minute),
	})
	u.onUnlock = func() {
		u.put(fxAliceDN, map[string][]string{"pwdPolicySubentry": {secPolicyDN}})
		u.lock(fxAliceDN, ldap.AccountLockState{Status: ldap.AccountNotLocked})
	}
	app, cookies := unlockApp(t, false, u)
	app.ldapConfig.IsActiveDirectory = false

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	assert.Len(t, u.unlockCalls(), 1)
	has(t, body, "Unlock sent.")
	has(t, body, "The state read afterwards is shown below.")
	lacks(t, body, "could not be read")
}

// A temporary lockout after failed sign-ins beside the lock stamp: the unlock
// removes the stamp, and the state read afterwards shows the temporary lock,
// which ends by itself. The write worked, so the result is no refusal.
func TestUnlock_TemporaryLockoutThatOutlastsTheUnlockIsNoRefusal(t *testing.T) {
	tmpEnd := time.Now().Add(30 * time.Minute).UTC()

	u := &fakeUnlockClient{fakeSecurityClient: newFakeSecurityClient()}
	u.put(fxAliceDN, map[string][]string{
		"pwdAccountLockedTime": {ldapTime(time.Now().Add(-time.Minute))}, "pwdAccountTmpLockoutEnd": {ldapTime(tmpEnd)},
		"pwdPolicySubentry": {secPolicyDN},
	})
	u.put(secPolicyDN, lockingPolicy("3600"))
	u.lock(fxAliceDN, ldap.AccountLockState{
		Status: ldap.AccountLocked, Kind: ldap.AccountLockDuration, LockedAt: time.Now().Add(-time.Minute),
		Until: time.Now().Add(59 * time.Minute), TemporaryUntil: tmpEnd,
	})
	u.onUnlock = func() {
		u.put(fxAliceDN, map[string][]string{"pwdAccountTmpLockoutEnd": {ldapTime(tmpEnd)}, "pwdPolicySubentry": {secPolicyDN}})
		u.lock(fxAliceDN, ldap.AccountLockState{
			Status: ldap.AccountLocked, Kind: ldap.AccountLockTemporary, Until: tmpEnd, TemporaryUntil: tmpEnd,
		})
	}
	app, cookies := unlockApp(t, false, u)
	app.ldapConfig.IsActiveDirectory = false
	logged := captureLog(t)

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	assert.Len(t, u.unlockCalls(), 1)
	has(t, body, "Unlock sent.")
	has(t, body, "The temporary lock after failed sign-ins lasts until "+formatSecurityTime(tmpEnd)+" and ends by itself.")
	lacks(t, body, "Not unlocked.")
	lacks(t, body, "data-unlock-form")

	lines := auditLines(logged.String())
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"result":"unlocked"`)
}

// A lock state that cannot be read is not "not locked": the refusal says so,
// and the directory is not asked.
func TestUnlock_LockStateThatCannotBeReadIsNotUnlocked(t *testing.T) {
	u := &fakeUnlockClient{fakeSecurityClient: newFakeSecurityClient()}
	u.put(fxAliceDN, map[string][]string{
		"pwdAccountLockedTime": {ldapTime(time.Now().Add(-time.Minute))}, "pwdPolicySubentry": {secPolicyDN},
	}) // the policy entry is not readable, so the lock row reads Unknown
	app, cookies := unlockApp(t, false, u)
	app.ldapConfig.IsActiveDirectory = false
	logged := captureLog(t)

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, u.unlockCalls())
	has(t, body, "Not unlocked.")
	has(t, body, "lock state of this account could not be read just now")
	lacks(t, body, "does not read this account as locked")

	lines := auditLines(logged.String())
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"result":"refused_state_not_readable"`)
}

// An accepted unlock whose state cannot be read afterwards is not reported as
// a success the section then contradicts with "Unknown" rows.
func TestUnlock_AcceptedButStateNotReadableAfterwards(t *testing.T) {
	u := lockedAlice()
	u.onUnlock = func() { u.failures[strings.ToLower(fxAliceDN)] = errors.New("connection reset by SECRET-HOST") }
	app, cookies := unlockApp(t, false, u)

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	assert.Len(t, u.unlockCalls(), 1)
	has(t, body, "The directory accepted the request, but the state could not be read afterwards")
	lacks(t, body, "The state read afterwards is shown below")
	lacks(t, body, "Not unlocked.", "the unlock was accepted")
	lacks(t, body, "SECRET")
}

func TestUnlock_RereadsWithTheUsersOwnBindAfterTheWrite(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)

	before := len(u.requests)
	postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	u.mu.Lock()
	defer u.mu.Unlock()

	lockReads := func(reqs []*goldap.SearchRequest) int {
		var reads int

		for _, req := range reqs {
			if req.Scope == goldap.ScopeBaseObject && strings.EqualFold(req.BaseDN, fxAliceDN) &&
				len(req.Attributes) > 0 && req.Attributes[0] == adComputedAttr {
				reads++
			}
		}

		return reads
	}

	assert.Equal(t, 1, lockReads(u.requests[before:u.requestsAtUnlock]), "the lock was read once before the write")
	assert.Equal(t, 1, lockReads(u.requests[u.requestsAtUnlock:]), "the section was read once more after the write")
}

func TestUnlock_RefusalOfTheDirectoryIsShownAndNotRetried(t *testing.T) {
	u := lockedAlice()
	u.unlockErr = fmt.Errorf("unlock: %w", goldap.NewError(goldap.LDAPResultInsufficientAccessRights, errors.New("denied for attribute lockoutTime")))
	app, cookies := unlockApp(t, false, u)
	logged := captureLog(t)

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status, "htmx drops the body of an error status")
	has(t, body, "Not unlocked.")
	has(t, body, "The directory refused the unlock for your account")
	lacks(t, body, "lockoutTime", "no text of the directory error on the page")
	assert.Len(t, u.unlockCalls(), 1, "a refusal is not retried, and never with another account")
	has(t, body, "data-unlock-form", "the account is still locked, the form stays")

	lines := auditLines(logged.String())
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"level":"warn"`)
	assert.Contains(t, lines[0], `"result":"refused_by_directory"`)
	assert.Contains(t, lines[0], `"ldap_result":50`)
	assert.NotContains(t, lines[0], "lockoutTime")

	status, body = postPlain(t, app, cookies, unlockForm(fxAliceDN))
	assert.Equal(t, http.StatusOK, status)
	has(t, body, "The directory refused the unlock for your account", "the page the redirect leads to shows the refusal")
}

func TestUnlock_OtherOutcomes(t *testing.T) {
	cases := map[string]struct {
		err    error
		result string
		text   string
		title  string // the lead of the result; "Not unlocked." when empty
	}{
		"administrative lock": {
			err:    fmt.Errorf("unlock %q: pwdAccountLockedTime %q is no time: %w", fxAliceDN, "SECRET-STAMP", ldap.ErrAccountAdministrativelyLocked),
			result: unlockAdminLock, text: "An administrator set this lock on purpose",
		},
		"unsupported server": {
			err: ldap.ErrUnlockNotSupported, result: unlockUnsupported,
			text: "does not support unlocking",
		},
		"account not found": {
			err: fmt.Errorf("%w: %s", ldap.ErrUserNotFound, fxAliceDN), result: unlockNotFound,
			text: "not found, or your account cannot read it",
		},
		"no answer in time": {
			err: fmt.Errorf("unlock: %w", context.DeadlineExceeded), result: unlockTimedOut,
			text: "may still have been applied", title: "Outcome unknown.",
		},
		"any other failure": {
			err: errors.New("connection reset by SECRET-HOST"), result: unlockFailed,
			text: "The unlock failed.",
		},
		"client side error code: connection lost": {
			err:    fmt.Errorf("unlock: %w", goldap.NewError(goldap.ErrorNetwork, errors.New("SECRET connection closed"))),
			result: "outcome_unknown_connection", text: "may still have been applied", title: "Outcome unknown.",
		},
		"a DN the library refuses": {
			err:    fmt.Errorf("unlock: %w: %w", ldap.ErrInvalidDN, errors.New("SECRET DN format invalid")),
			result: unlockInvalidDN, text: "cannot use the name of this account",
		},
		"other result code of the directory": {
			err:    goldap.NewError(goldap.LDAPResultConstraintViolation, errors.New("SECRET-DETAIL")),
			result: unlockRefusedDir, text: "The directory refused the unlock.",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			u := lockedAlice()
			u.unlockErr = tc.err
			app, cookies := unlockApp(t, false, u)
			logged := captureLog(t)

			status, body := postPlain(t, app, cookies, unlockForm(fxAliceDN))

			assert.Equal(t, http.StatusOK, status)

			if tc.title == "" {
				has(t, body, "Not unlocked.")
			} else {
				has(t, body, tc.title)
				lacks(t, body, "Not unlocked.", "an unknown outcome is not reported as a refusal")
			}

			has(t, body, tc.text)
			assert.Len(t, u.unlockCalls(), 1)
			lacks(t, body, "SECRET", "the error text stays off the page")

			lines := auditLines(logged.String())
			require.Len(t, lines, 1)
			assert.Contains(t, lines[0], `"result":"`+tc.result+`"`)
			assert.NotContains(t, lines[0], "SECRET", "the error text stays out of the log")
		})
	}
}

func TestUnlock_ReadOnlyModeRefusesAndOffersNothing(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, true, u)
	logged := captureLog(t)

	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), nil)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "read-only mode")
	assert.Empty(t, u.unlockCalls())

	status, body = postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)
	assert.Equal(t, http.StatusOK, status, "htmx drops the body of an error status")
	has(t, body, "Not unlocked.")
	has(t, body, "read-only mode")
	lacks(t, body, "data-unlock-form")

	lines := auditLines(logged.String())
	require.Len(t, lines, 2, "a refused request has its line, whatever the client")

	for _, line := range lines {
		assert.Contains(t, line, `"result":"refused_read_only"`)
		assert.Contains(t, line, `"actor":"`+unlockActorDN+`"`)
	}

	status, body = getBody(t, app, sectionPath, cookies, htmxHeader)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "drawer__badge--danger", "the lock is still shown")
	lacks(t, body, "data-unlock-form")
	lacks(t, body, "/users/unlock")
}

func TestUnlock_OneAccountPerRequest(t *testing.T) {
	cases := map[string]url.Values{
		"none":                    {},
		"two":                     {"target_dn": {fxAliceDN, fxBobDN}},
		"the same twice":          {"target_dn": {fxAliceDN, fxAliceDN}},
		"not a DN":                {"target_dn": {"alice"}},
		"outside the directory":   {"target_dn": {"cn=alice,ou=people,dc=other,dc=org"}},
		"a control character":     {"target_dn": {"cn=alice\n,ou=people,dc=test,dc=local"}},
		"an empty value":          {"target_dn": {""}},
		"a field under a new key": {"user_dn": {fxAliceDN}},
	}

	for name, form := range cases {
		t.Run(name, func(t *testing.T) {
			u := lockedAlice()
			app, cookies := unlockApp(t, false, u)

			status, _ := postForm(t, app, "/users/unlock", cookies, form, nil)
			assert.Equal(t, http.StatusBadRequest, status)

			status, body := postForm(t, app, "/users/unlock", cookies, form, htmxHeader)
			assert.Equal(t, http.StatusOK, status, "htmx drops the body of an error status")
			has(t, body, "Not unlocked.")
			has(t, body, "one valid account")
			assert.Empty(t, u.unlockCalls(), "nothing was written")
		})
	}
}

func TestUnlock_UnlockGroup(t *testing.T) {
	seed := func(app *App, groups ...[]string) {
		g := fixtureGroups()
		if len(groups) > 0 {
			g = append(g, cachetest.NewGroupWithDN(unlockGroupDN, "helpdesk", groups[0]))
		}

		cachetest.Seed(app.ldapCache, fixtureUsers(), g, []ldap.Computer{})
	}

	// seedActor puts the acting user into the cache with the given groups
	// (memberOf), and the unlock group with the given member list.
	seedActor := func(app *App, members []string, memberOf ...string) {
		actor := cachetest.NewUserWithDN(unlockActorDN, "john", "john.doe", true, memberOf)

		cachetest.Seed(app.ldapCache, append(fixtureUsers(), actor),
			append(fixtureGroups(), cachetest.NewGroupWithDN(unlockGroupDN, "helpdesk", members)), []ldap.Computer{})
	}

	cases := map[string]struct {
		configure func(app *App)
		unlocked  bool
		result    string
		text      string
	}{
		"group unset: the directory decides": {
			configure: func(app *App) { seed(app) },
			unlocked:  true, result: unlockOK,
		},
		"member of the group": {
			configure: func(app *App) { app.unlockGroupDN = unlockGroupDN; seed(app, []string{unlockActorDN}) },
			unlocked:  true, result: unlockOK,
		},
		"member, written in another case": {
			configure: func(app *App) {
				app.unlockGroupDN = strings.ToUpper(unlockGroupDN)
				seed(app, []string{unlockActorDN})
			},
			unlocked: true, result: unlockOK,
		},
		"member by the memberOf of the actor only": {
			configure: func(app *App) {
				app.unlockGroupDN = unlockGroupDN
				seedActor(app, []string{fxBobDN}, unlockGroupDN)
			},
			unlocked: true, result: unlockOK,
		},
		"group without a readable member list, memberOf names it": {
			configure: func(app *App) {
				app.unlockGroupDN = unlockGroupDN
				seedActor(app, nil, unlockGroupDN)
			},
			unlocked: true, result: unlockOK,
		},
		"group without a readable member list": {
			configure: func(app *App) {
				app.unlockGroupDN = unlockGroupDN
				seedActor(app, nil)
			},
			result: unlockGroupUnchecked, text: "cannot be checked right now",
		},
		"not a member": {
			configure: func(app *App) { app.unlockGroupDN = unlockGroupDN; seed(app, []string{fxBobDN}) },
			result:    unlockRefusedGroup, text: "your account is not one of them",
		},
		"group missing from the cache": {
			configure: func(app *App) { app.unlockGroupDN = unlockGroupDN; seed(app) },
			result:    unlockGroupUnchecked, text: "cannot be checked right now",
		},
		"no cache of the service account": {
			configure: func(app *App) { app.unlockGroupDN = unlockGroupDN; app.ldapCache = nil },
			result:    unlockGroupUnchecked, text: "cannot be checked right now",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			u := lockedAlice()
			app, cookies := unlockApp(t, false, u)
			tc.configure(app)
			logged := captureLog(t)

			_, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

			if tc.unlocked {
				assert.Len(t, u.unlockCalls(), 1)
				has(t, body, "Unlock sent.")
			} else {
				assert.Empty(t, u.unlockCalls(), "the directory was not asked")
				has(t, body, "Not unlocked.")
				has(t, body, tc.text)
			}

			lines := auditLines(logged.String())
			require.Len(t, lines, 1)
			assert.Contains(t, lines[0], `"result":"`+tc.result+`"`)
		})
	}
}

func TestUnlock_PrivilegedTarget(t *testing.T) {
	adminGroupEntry := func(members ...string) map[string][]string {
		return map[string][]string{"member": members}
	}

	cases := map[string]struct {
		target   map[string][]string // attributes of the target the user's own bind reads
		group    map[string][]string // the admin group as the user's own bind reads it; nil: not visible
		cache    []string            // members of the admin group in the service account's cache
		admin    bool                // the acting user is an administrator
		failList error               // the group read fails
		hide     bool                // the admin group is not visible to the user's bind
		want     string
	}{
		"adminCount 1": {target: map[string][]string{"adminCount": {"1"}}, want: unlockRefusedPriv},
		"adminCount 1, acting user is an admin": {
			target: map[string][]string{"adminCount": {"1"}}, admin: true, want: unlockOK,
		},
		"adminCount 0": {target: map[string][]string{"adminCount": {"0"}}, want: unlockOK},
		// What decides the privilege cannot be read: the unlock is refused
		// unless the acting user is an administrator.
		"adminCount and memberOf hidden": {
			target: map[string][]string{"memberOf": nil}, want: unlockTargetUnreadable,
		},
		"adminCount and memberOf hidden, acting user is an admin": {
			target: map[string][]string{"memberOf": nil}, admin: true, want: unlockOK,
		},
		"memberOf hidden, adminCount 0": {target: map[string][]string{"memberOf": nil, "adminCount": {"0"}}, want: unlockOK},
		"memberOf the admin group":      {target: map[string][]string{"memberOf": {strings.ToUpper(unlockAdminGroup)}}, want: unlockRefusedPriv},
		"memberOf another group":        {target: map[string][]string{"memberOf": {fxMidDN}}, want: unlockOK},
		"listed by member":              {target: map[string][]string{}, group: adminGroupEntry(fxAliceDN), want: unlockRefusedPriv},
		"listed by uniqueMember":        {target: map[string][]string{}, group: map[string][]string{"uniqueMember": {fxAliceDN}}, want: unlockRefusedPriv},
		"listed, acting user is admin":  {target: map[string][]string{}, group: adminGroupEntry(fxAliceDN), admin: true, want: unlockOK},
		"group lists others":            {target: map[string][]string{}, group: adminGroupEntry(fxBobDN), want: unlockOK},
		// The entry is visible, its member list is not: the answer "not listed"
		// would be no answer.
		"admin group member list hidden": {
			target: map[string][]string{}, group: map[string][]string{"cn": {"admins"}}, want: unlockTargetUnreadable,
		},
		"admin group member list hidden, acting user is admin": {
			target: map[string][]string{}, group: map[string][]string{"cn": {"admins"}}, admin: true, want: unlockOK,
		},
		"listed, written in another case": {
			target: map[string][]string{}, group: adminGroupEntry(strings.ToUpper(fxAliceDN)), want: unlockRefusedPriv,
		},
		"admin group not visible":                       {target: map[string][]string{}, hide: true, want: unlockTargetUnreadable},
		"admin group not visible, acting user is admin": {target: map[string][]string{}, hide: true, admin: true, want: unlockOK},
		"admin group: access denied": {
			target: map[string][]string{}, failList: goldap.NewError(goldap.LDAPResultInsufficientAccessRights, errors.New("denied")),
			want: unlockTargetUnreadable,
		},
		"admin group: access denied, acting user is admin": {
			target: map[string][]string{}, failList: goldap.NewError(goldap.LDAPResultInsufficientAccessRights, errors.New("denied")),
			admin: true, want: unlockOK,
		},
		"memberOf names another group, admin group not visible": {
			target: map[string][]string{"memberOf": {fxMidDN}}, hide: true, want: unlockTargetUnreadable,
		},
		// The service account's cache lists the target, the acting user's bind
		// does not see it: a refusal on the cache's word would tell a user
		// that a hidden account is privileged.
		"only the cache lists the target": {target: map[string][]string{}, cache: []string{fxAliceDN}, want: unlockOK},
		"group read fails": {
			target: map[string][]string{}, failList: errors.New("connection reset"), want: unlockTargetUnreadable,
		},
		// An administrator needs no group read, so a failing one does not stop them.
		"group read fails, acting user is admin": {
			target: map[string][]string{}, failList: errors.New("connection reset"), admin: true, want: unlockOK,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			u := lockedAlice()
			u.entries[strings.ToLower(fxAliceDN)] = mergeAttrs(u.entries[strings.ToLower(fxAliceDN)], tc.target)

			switch {
			case tc.group != nil:
				u.put(unlockAdminGroup, tc.group)
			case !tc.hide:
				u.put(unlockAdminGroup, adminGroupEntry(fxBobDN))
			}

			if tc.failList != nil {
				u.failures[strings.ToLower(unlockAdminGroup)] = tc.failList
			}

			app, cookies := unlockApp(t, false, u)
			app.adminGroupDN = unlockAdminGroup
			app.adminCheck = func(dn string) bool { return tc.admin && dn == unlockActorDN }
			cachetest.Seed(app.ldapCache, fixtureUsers(),
				append(fixtureGroups(), cachetest.NewGroupWithDN(unlockAdminGroup, "admins", tc.cache)), []ldap.Computer{})
			logged := captureLog(t)

			status, body := postPlain(t, app, cookies, unlockForm(fxAliceDN))

			lines := auditLines(logged.String())
			require.Len(t, lines, 1)
			assert.Contains(t, lines[0], `"result":"`+tc.want+`"`)
			assert.Equal(t, http.StatusOK, status)

			if tc.want == unlockOK {
				assert.Len(t, u.unlockCalls(), 1)

				return
			}

			assert.Empty(t, u.unlockCalls(), "the directory was not asked to unlock")
			has(t, body, "Not unlocked.")
		})
	}
}

func mergeAttrs(base, extra map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range base {
		out[k] = v
	}

	for k, v := range extra {
		out[k] = v
	}

	return out
}

// Without an admin group the check rests on adminCount alone, and the filter
// of the group read carries the DN escaped.
func TestUnlock_WithoutAdminGroupOnlyAdminCountCounts(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)
	app.adminGroupDN = ""
	u.put(unlockAdminGroup, map[string][]string{"member": {fxAliceDN}})

	postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), nil)

	assert.Len(t, u.unlockCalls(), 1)

	for _, req := range u.requests {
		assert.NotEqual(t, strings.ToLower(unlockAdminGroup), strings.ToLower(req.BaseDN), "no group read")
	}
}

// stubGroup answers the read of a group entry with the given attribute and
// values, and the search for the member with listed, or with filterErr.
type stubGroup struct {
	attr      string
	values    []string
	listed    bool
	filterErr error
	requests  []*goldap.SearchRequest
}

func (g *stubGroup) SearchIter(_ context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	g.requests = append(g.requests, req)

	return func(yield func(*goldap.Entry, error) bool) {
		if req.Filter == "(objectClass=*)" {
			yield(goldap.NewEntry(req.BaseDN, map[string][]string{g.attr: g.values}), nil)

			return
		}

		if g.filterErr != nil {
			yield(nil, g.filterErr)

			return
		}

		if g.listed {
			yield(goldap.NewEntry(req.BaseDN, nil), nil)
		}
	}
}

// Values that are visible do not make the list whole: a list cut into ranges
// and a comparison that differs from the server's leave a member unseen. The server's own answer decides then, and
// "listed" is the OR of both answers.
func TestListedInGroup_VisibleValuesAreNoProofOfNotListed(t *testing.T) {
	const target = "cn=Smith\\, J (a)*,ou=people,dc=test,dc=local"

	cases := map[string]struct {
		g        stubGroup
		listed   bool
		readable bool
		requests int // searches: the read, and the question to the server
	}{
		"listed in the values, any case and spacing": {
			g:      stubGroup{attr: "member", values: []string{"CN=SMITH\\, J (A)*, OU=people,DC=test,dc=local"}},
			listed: true, readable: true, requests: 1,
		},
		"uniqueMember": {
			g:      stubGroup{attr: "uniqueMember", values: []string{target}},
			listed: true, readable: true, requests: 1,
		},
		"uniqueMember with a unique identifier": {
			g:      stubGroup{attr: "uniqueMember", values: []string{target + "#'0101'B"}},
			listed: true, readable: true, requests: 1,
		},
		"values do not list it, the server does (partial list)": {
			g:      stubGroup{attr: "member", values: []string{fxBobDN}, listed: true},
			listed: true, readable: true, requests: 2,
		},
		"cut list, the server lists it": {
			g:      stubGroup{attr: "member;range=0-1", values: []string{fxBobDN}, listed: true},
			listed: true, readable: true, requests: 2,
		},
		"a spelling that differs only in escaping, the server lists it": {
			g:      stubGroup{attr: "member", values: []string{"cn=Smith\\2C J (a)\\2A,ou=people,dc=test,dc=local"}, listed: true},
			listed: true, readable: true, requests: -1,
		},
		// Spellings of one DN that the comparison here does not equate but the
		// server's distinguishedNameMatch does (an attribute written as its OID).
		"a spelling the comparison here does not equate, the server lists it": {
			g:      stubGroup{attr: "member", values: []string{"2.5.4.3=Smith\\, J (a)*,ou=people,dc=test,dc=local"}, listed: true},
			listed: true, readable: true, requests: 2,
		},
		"neither lists it": {
			g:        stubGroup{attr: "member", values: []string{fxBobDN}},
			readable: true, requests: 2,
		},
		"the server refuses the question": {
			g: stubGroup{
				attr: "member", values: []string{fxBobDN},
				filterErr: goldap.NewError(goldap.LDAPResultInsufficientAccessRights, errors.New("denied")),
			},
			requests: 2,
		},
		"no member attribute": {g: stubGroup{attr: "cn", values: []string{"admins"}, listed: true}, requests: 1},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			listed, readable, err := listedInGroup(t.Context(), &tc.g, unlockAdminGroup, target)

			require.NoError(t, err)
			assert.Equal(t, tc.listed, listed)
			assert.Equal(t, tc.readable, readable)

			if tc.requests >= 0 {
				require.Len(t, tc.g.requests, tc.requests)
			}

			read := tc.g.requests[0]
			assert.Equal(t, goldap.ScopeBaseObject, read.Scope)
			assert.Equal(t, "(objectClass=*)", read.Filter)
			assert.Equal(t, []string{"member", "uniqueMember"}, read.Attributes)

			if len(tc.g.requests) == 2 {
				filter := tc.g.requests[1].Filter
				assert.Contains(t, filter, `\5c`)
				assert.Contains(t, filter, `\28a\29`)
				assert.Contains(t, filter, `\2a`)
				assert.Equal(t, []string{"1.1"}, tc.g.requests[1].Attributes)
			}
		})
	}
}

func TestUnlock_TargetThatCannotBeReadIsNotUnlocked(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)
	delete(u.entries, strings.ToLower(fxAliceDN))
	logged := captureLog(t)

	status, body := postPlain(t, app, cookies, unlockForm(fxAliceDN))

	assert.Equal(t, http.StatusOK, status)
	assert.Empty(t, u.unlockCalls())
	has(t, body, "cannot read this account")
	assert.Contains(t, logged.String(), `"result":"refused_target_not_readable"`)
}

// The audit line never carries a password, and names neither attribute values
// nor the error text; it is written for a refusal as it is for a success.
func TestUnlock_LogLineHasTheFourFieldsAndNothingElse(t *testing.T) {
	for name, err := range map[string]error{"success": nil, "refusal": ldap.ErrUnlockNotSupported} {
		t.Run(name, func(t *testing.T) {
			u := lockedAlice()
			u.unlockErr = err
			app, cookies := unlockApp(t, false, u)
			logged := captureLog(t)

			postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), nil)

			lines := auditLines(logged.String())
			require.Len(t, lines, 1)

			for _, field := range []string{"actor", "target", "action", "result"} {
				assert.Contains(t, lines[0], `"`+field+`":`)
			}

			if err == nil {
				assert.Contains(t, lines[0], `"level":"info"`)
			} else {
				assert.Contains(t, lines[0], `"level":"warn"`, "a refusal is a warning")
			}

			assert.NotContains(t, logged.String(), "testpass", "no password")
			assert.NotContains(t, lines[0], "badPwdCount")
		})
	}
}

// The unlock reaches the directory through the unlock client alone, which is
// the signed-in user's own client; the service account's client is not part
// of the handler.
func TestUnlock_NeverUsesTheServiceAccount(t *testing.T) {
	u := lockedAlice()
	u.unlockErr = ldap.ErrUnlockNotSupported
	app, cookies := unlockApp(t, false, u)
	require.Nil(t, app.ldapReadonly)

	postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	assert.Len(t, u.unlockCalls(), 1, "one attempt, no second one")
}

// A plain form post is answered with a redirect to the user page, and the
// outcome is shown once there: a reload of the page, which asks for the page
// again and does not post the form, neither unlocks again nor repeats the
// outcome.
func TestUnlock_PlainFormPostRedirectsAndShowsTheOutcomeOnce(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)

	resp, _ := postFormResponse(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)

	location := resp.Header.Get("Location")
	require.Equal(t, "/users/"+url.PathEscape(fxAliceDN)+"?security=inline", location)
	assert.Len(t, u.unlockCalls(), 1)

	all := append(append([]*http.Cookie{}, cookies...), resp.Cookies()...)

	status, body := getBody(t, app, location, all, nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "<!doctype html>")
	has(t, body, "drawer--full")
	has(t, body, "Unlock sent.")
	lacks(t, body, "data-account-security-loading")

	status, body = getBody(t, app, location, all, nil)
	require.Equal(t, http.StatusOK, status)
	lacks(t, body, "Unlock sent.", "a reload does not repeat the outcome")
	assert.Len(t, u.unlockCalls(), 1, "and does not unlock again")
}

// The outcome that a plain post keeps belongs to the account it was made for.
func TestUnlock_OutcomeOfAnotherAccountIsNotShown(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)

	resp, _ := postFormResponse(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)

	all := append(append([]*http.Cookie{}, cookies...), resp.Cookies()...)

	_, body := getBody(t, app, "/users/"+url.PathEscape(fxBobDN)+"?security=inline", all, nil)
	lacks(t, body, "Unlock sent.")

	// The page of another account did not use the outcome up: the page of the
	// account it belongs to still shows it, once.
	alicePage := "/users/" + url.PathEscape(fxAliceDN) + "?security=inline"

	_, body = getBody(t, app, alicePage, all, nil)
	has(t, body, "Unlock sent.")

	_, body = getBody(t, app, alicePage, all, nil)
	lacks(t, body, "Unlock sent.")
}

func TestAccountSecurityFragment_OffersTheUnlockOnlyForALiftableLock(t *testing.T) {
	t.Run("locked Active Directory account", func(t *testing.T) {
		app, cookies := unlockApp(t, false, lockedAlice())

		_, body := getBody(t, app, sectionPath, cookies, htmxHeader)

		has(t, body, "data-unlock-form")
		has(t, body, `action="/users/unlock"`)
		has(t, body, `hx-post="/users/unlock"`)
		has(t, body, `name="target_dn" value="`+fxAliceDN+`"`)
		has(t, body, `name="csrf_token"`)
		has(t, body, "Failed sign-in attempts: 4 recorded.", "the count stands next to the button as text")
		has(t, body, "<details", "the confirmation is a disclosure")
		has(t, body, ">Confirm unlock</button>")
		has(t, body, "does not enable a disabled account and does not change the password")
		lacks(t, body, "aria-live")
		lacks(t, body, "autofocus")
	})

	t.Run("account that is not locked", func(t *testing.T) {
		u := lockedAlice()
		u.onUnlock()
		app, cookies := unlockApp(t, false, u)

		_, body := getBody(t, app, sectionPath, cookies, htmxHeader)

		lacks(t, body, "data-unlock-form")
	})

	t.Run("directory that shows no lock state", func(t *testing.T) {
		u := lockedAlice()
		u.put(fxAliceDN, map[string][]string{})
		u.lock(fxAliceDN, ldap.AccountLockState{Status: ldap.AccountLockUnknown, Reason: ldap.AccountLockAttributeNotReadable})
		app, cookies := unlockApp(t, false, u)

		_, body := getBody(t, app, sectionPath, cookies, htmxHeader)

		has(t, body, "Unknown")
		lacks(t, body, "data-unlock-form")
	})
}

func TestAccountSecurityFragment_OpenLDAPLocks(t *testing.T) {
	stamp := func(at time.Time) map[string][]string {
		return map[string][]string{"pwdAccountLockedTime": {ldapTime(at)}, "pwdPolicySubentry": {secPolicyDN}}
	}

	lockedAt := time.Now().Add(-time.Minute).UTC()
	locked := func(kind ldap.AccountLockKind) ldap.AccountLockState {
		return ldap.AccountLockState{Status: ldap.AccountLocked, Kind: kind, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}
	}

	cases := map[string]struct {
		user   map[string][]string
		policy string
		lock   ldap.AccountLockState
		form   bool
		admin  bool
	}{
		"lock stamp within the duration": {user: stamp(lockedAt), policy: "3600", lock: locked(ldap.AccountLockDuration), form: true},
		"lock stamp without a duration": {
			user: stamp(lockedAt), policy: "0", form: true,
			lock: ldap.AccountLockState{Status: ldap.AccountLocked, Kind: ldap.AccountLockUntilUnlocked, LockedAt: lockedAt},
		},
		"administrative lock": {
			user: map[string][]string{"pwdAccountLockedTime": {"000001010000Z"}, "pwdPolicySubentry": {secPolicyDN}}, policy: "3600", admin: true,
			lock: ldap.AccountLockState{Status: ldap.AccountLocked, Kind: ldap.AccountLockAdministrative, AdministrativeLockRecorded: true},
		},
		"temporary lock after failures": {
			user: map[string][]string{
				"pwdAccountTmpLockoutEnd": {ldapTime(time.Now().Add(time.Hour))}, "pwdPolicySubentry": {secPolicyDN},
			},
			policy: "3600",
			lock:   ldap.AccountLockState{Status: ldap.AccountLocked, Kind: ldap.AccountLockTemporary, Until: time.Now().Add(time.Hour)},
		},
		// The unlock removes the stamp; the temporary lockout stays until it ends.
		"temporary lockout beside the lock stamp": {
			user: stamp(lockedAt), policy: "3600", form: true,
			lock: ldap.AccountLockState{
				Status: ldap.AccountLocked, Kind: ldap.AccountLockDuration, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour),
				TemporaryUntil: time.Now().Add(30 * time.Minute),
			},
		},
		"validity window passed": {
			user: map[string][]string{
				"pwdEndTime": {ldapTime(time.Now().Add(-time.Hour))}, "pwdPolicySubentry": {secPolicyDN},
			},
			policy: "3600",
			lock:   ldap.AccountLockState{Status: ldap.AccountNotLocked},
		},
		// The library reads no lock, but the validity window locks; the unlock
		// does not remove that.
		"validity window passed beside a lock stamp": {
			user: map[string][]string{
				"pwdEndTime": {ldapTime(time.Now().Add(-time.Hour))}, "pwdAccountLockedTime": {ldapTime(lockedAt)},
				"pwdPolicySubentry": {secPolicyDN},
			},
			policy: "3600",
			lock:   locked(ldap.AccountLockDuration),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			u := &fakeUnlockClient{fakeSecurityClient: newFakeSecurityClient()}
			u.put(fxAliceDN, tc.user)
			u.put(secPolicyDN, lockingPolicy(tc.policy))
			u.lock(fxAliceDN, tc.lock)
			app, cookies := unlockApp(t, false, u)
			app.ldapConfig.IsActiveDirectory = false

			_, body := getBody(t, app, sectionPath, cookies, htmxHeader)

			has(t, body, "drawer__badge--danger", "all of them read Locked: Yes")
			assert.Equal(t, tc.form, strings.Contains(body, "data-unlock-form"))
			assert.Equal(t, tc.admin, strings.Contains(body, "data-unlock-administrative"))
		})
	}
}

func TestLockKinds(t *testing.T) {
	now := securityNow

	adClient := func(state ldap.AccountLockState) *fakeSecurityClient {
		f := adUser(map[string][]string{"msDS-User-Account-Control-Computed": {"16"}})
		f.lock(secUserDN, state)

		return f
	}

	ad := buildAccountSecurity(t.Context(), adClient(ldap.AccountLockState{
		Status: ldap.AccountLocked, Kind: ldap.AccountLockActiveDirectory,
	}), true, secUserDN, now)
	assert.Equal(t, ldap.AccountLockActiveDirectory, ad.LockKind)

	notLocked := buildAccountSecurity(t.Context(), adClient(ldap.AccountLockState{Status: ldap.AccountNotLocked}), true, secUserDN, now)
	assert.Equal(t, ldap.AccountLockKindNone, notLocked.LockKind)

	f := policyClient(map[string][]string{"pwdAccountLockedTime": {"000001010000Z"}}, lockingPolicy("3600"))
	f.lock(secUserDN, ldap.AccountLockState{
		Status: ldap.AccountLocked, Kind: ldap.AccountLockAdministrative, AdministrativeLockRecorded: true,
	})
	permanent := buildPpolicy(t, f)
	assert.True(t, permanent.Locked)
	assert.Equal(t, ldap.AccountLockAdministrative, permanent.LockKind)
}

// csrfUnlockApp mounts the unlock route behind the real session and CSRF
// middleware, as setupRoutes does, and returns the cookies and the token the
// section carries.
func csrfUnlockApp(t *testing.T) (app *App, cookies []*http.Cookie, token string, u *fakeUnlockClient) {
	t.Helper()

	app, store := setupCSRFBulkTestApp(t)
	u = lockedAlice()
	app.securityClient = u
	app.unlockClient = u
	app.adminCheck = func(string) bool { return false }
	app.ldapConfig.BaseDN = "dc=test,dc=local"
	app.ldapConfig.IsActiveDirectory = true

	// A new router: the bulk harness has put its CSRF group in front of
	// everything, and the routes go in production order here.
	app.fiber = fiber.New(fiber.Config{ErrorHandler: handle500})

	csrf := createCSRFConfig(&options.Opts{CookieSecure: false}, store)
	app.registerAccountSecurityRoute(app.fiber, app.requireSession(), csrf)
	app.registerUnlockRoute(app.fiber, app.requireSession(), csrf)
	protected := app.fiber.Group("/", app.RequireAuth(), csrf)
	app.registerDirectoryWriteRoutes(protected)

	session := createAuthSession(t, app, store)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, sectionPath, http.NoBody)
	req.Header.Set("HX-Request", "true")

	for _, c := range session {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	m := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(string(raw))
	require.NotNil(t, m, "the form carries the token")

	return app, append(append([]*http.Cookie{}, session...), resp.Cookies()...), m[1], u
}

// A guard names its own refusal: an expired token is reported as an expired
// token also in read-only mode, where the CSRF middleware stops the request
// before the write guard runs, and a valid token reaches the write guard.
func TestUnlock_GuardsReportTheirOwnRefusal(t *testing.T) {
	app, all, token, u := csrfUnlockApp(t)
	app.readOnlyMode = true
	logged := captureLog(t)

	_, body := postForm(t, app, "/users/unlock", all,
		url.Values{"target_dn": {fxAliceDN}, "csrf_token": {"wrong"}}, htmxHeader)
	has(t, body, "security token")
	lacks(t, body, "read-only mode")

	_, body = postForm(t, app, "/users/unlock", all,
		url.Values{"target_dn": {fxAliceDN}, "csrf_token": {token}}, htmxHeader)
	has(t, body, "read-only mode")
	lacks(t, body, "security token")

	assert.Empty(t, u.unlockCalls())

	lines := auditLines(logged.String())
	require.Len(t, lines, 2)
	assert.Contains(t, lines[0], `"result":"refused_csrf"`)
	assert.Contains(t, lines[1], `"result":"refused_read_only"`)
}

// The decision about the unlock group comes from the one snapshot of the group.
func TestGroupMembership_DecidesFromOneSnapshot(t *testing.T) {
	cases := map[string]struct {
		members          []string
		allowed, checked bool
	}{
		"listed, written in another case": {[]string{fxBobDN, strings.ToUpper(unlockActorDN)}, true, true},
		"others listed":                   {[]string{fxBobDN}, false, true},
		"list without members":            {nil, false, false},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			group := cachetest.NewGroupWithDN(unlockGroupDN, "helpdesk", tc.members)

			allowed, checked := groupMembership(&group, unlockActorDN)

			assert.Equal(t, tc.allowed, allowed)
			assert.Equal(t, tc.checked, checked)
		})
	}
}

// The form carries a token, and the token of the section is the one the CSRF
// middleware accepts: a post without it is refused, a post with it unlocks.
func TestUnlock_NeedsTheCSRFTokenTheSectionCarries(t *testing.T) {
	app, all, token, u := csrfUnlockApp(t)
	logged := captureLog(t)

	status, _ := postForm(t, app, "/users/unlock", all, unlockForm(fxAliceDN), nil)
	assert.Equal(t, http.StatusForbidden, status, "no token")
	assert.Empty(t, u.unlockCalls())

	status, _ = postForm(t, app, "/users/unlock", all, url.Values{"target_dn": {fxAliceDN}, "csrf_token": {"wrong"}}, nil)
	assert.Equal(t, http.StatusForbidden, status, "a wrong token")
	assert.Empty(t, u.unlockCalls())

	status, body := postForm(t, app, "/users/unlock", all, url.Values{"target_dn": {fxAliceDN}, "csrf_token": {token}}, htmxHeader)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "Unlock sent.")
	assert.Equal(t, []string{fxAliceDN}, u.unlockCalls())

	lines := auditLines(logged.String())
	require.Len(t, lines, 3, "the two refused requests and the unlock")
	assert.Contains(t, lines[0], `"result":"refused_csrf"`)
	assert.Contains(t, lines[1], `"result":"refused_csrf"`)
	assert.Contains(t, lines[2], `"result":"unlocked"`)
}

// htmx drops the body of an error status and follows a redirect, so a request
// the middleware refuses must still get an answer it can swap: a readable
// refusal in the section, or the instruction to go to the login page.
func TestUnlock_HtmxGetsASwappableAnswerWhenTheRequestIsRefusedEarly(t *testing.T) {
	t.Run("expired CSRF token", func(t *testing.T) {
		app, all, _, u := csrfUnlockApp(t)
		logged := captureLog(t)

		for name, form := range map[string]url.Values{
			"no token":    unlockForm(fxAliceDN),
			"stale token": {"target_dn": {fxAliceDN}, "csrf_token": {"stale"}},
		} {
			resp, body := postFormResponse(t, app, "/users/unlock", all, form, htmxHeader)

			assert.Equal(t, http.StatusOK, resp.StatusCode, name)
			assert.Empty(t, resp.Header.Get("HX-Redirect"), name)
			has(t, body, "Not unlocked.")
			has(t, body, "Reload the page")
			has(t, body, "id=\"account-unlock-result\"")
			lacks(t, body, "data-unlock-form", "a form with the expired token is not offered again")
		}

		assert.Empty(t, u.unlockCalls())
		assert.Len(t, auditLines(logged.String()), 2, "each refused request is logged")
	})

	t.Run("expired session", func(t *testing.T) {
		app, _, token, u := csrfUnlockApp(t)
		logged := captureLog(t)

		resp, body := postFormResponse(t, app, "/users/unlock", nil,
			url.Values{"target_dn": {fxAliceDN}, "csrf_token": {token}}, htmxHeader)

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "/login", resp.Header.Get("HX-Redirect"))
		lacks(t, body, "<form", "the login page is not swapped into the section")
		assert.Empty(t, u.unlockCalls())

		resp, _ = postFormResponse(t, app, "/users/unlock", nil, unlockForm(fxAliceDN), nil)
		assert.Empty(t, resp.Header.Get("HX-Redirect"), "a plain form post is redirected as before")
		assert.NotEqual(t, http.StatusOK, resp.StatusCode)

		lines := auditLines(logged.String())
		require.Len(t, lines, 2, "both requests are logged")

		for _, line := range lines {
			assert.Contains(t, line, `"result":"refused_session"`)
			assert.Contains(t, line, `"actor":""`, "nobody is signed in")
		}
	})
}

// blockingUnlockClient does not answer the write until released and ignores its
// context, as the library does for a Modify that is already on the wire.
type blockingUnlockClient struct {
	*fakeUnlockClient
	release chan struct{}
	closed  atomic.Bool
}

func (b *blockingUnlockClient) UnlockUserContext(ctx context.Context, dn string) error {
	_ = b.fakeUnlockClient.UnlockUserContext(ctx, dn)

	<-b.release

	return nil
}

func (b *blockingUnlockClient) Close() error {
	b.closed.Store(true)

	return nil
}

// The library checks the context only before it sends the Modify, so a write
// that does not return must not hold the request: it ends at the deadline with
// an unknown outcome, and the client is closed only when the write has ended.
func TestUnlock_WriteThatDoesNotReturnEndsWithOutcomeUnknown(t *testing.T) {
	u := lockedAlice()
	u.onUnlock = nil
	blocked := &blockingUnlockClient{fakeUnlockClient: u, release: make(chan struct{})}
	app, cookies := unlockApp(t, false, u)
	app.unlockClient = blocked
	app.unlockWriteTimeout = 100 * time.Millisecond
	logged := captureLog(t)

	var once sync.Once

	free := func() { once.Do(func() { close(blocked.release) }) }
	t.Cleanup(free)

	start := time.Now()
	status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

	require.Equal(t, http.StatusOK, status)
	assert.Less(t, time.Since(start), 900*time.Millisecond, "the request did not wait for the write")
	has(t, body, "Outcome unknown.")
	lacks(t, body, "Not unlocked.")

	lines := auditLines(logged.String())
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"result":"outcome_unknown_timeout"`)
	assert.False(t, blocked.closed.Load(), "the client is still in use by the write")

	free()
	require.Eventually(t, blocked.closed.Load, 2*time.Second, 10*time.Millisecond, "the client is closed once the write ended")
	assert.Len(t, auditLines(logged.String()), 1, "the late end of the write logs nothing more")
}

// An answer and the end of the context that are both ready must give the
// answer: select alone picks one at random.
func TestUnlock_AnswerThatIsThereWhenTheContextEndsIsNotATimeout(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()

	for i := range 1000 {
		done := make(chan error, 1)
		done <- nil

		require.NoError(t, awaitUnlock(ended, done), "iteration %d", i)
	}

	expired, cancelExpired := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancelExpired()

	<-expired.Done()

	require.ErrorIs(t, awaitUnlock(expired, make(chan error, 1)), context.DeadlineExceeded, "no answer by the deadline")
	require.NotErrorIs(t, awaitUnlock(ended, make(chan error, 1)), context.DeadlineExceeded, "a cancelled context is no timeout")

	// And through the worker: a client that answers at once.
	app := &App{}
	u := &fakeUnlockClient{fakeSecurityClient: newFakeSecurityClient()}

	for i := range 1000 {
		require.NoError(t, app.writeUnlock(u, func() {}, fxAliceDN, time.Now().Add(time.Minute)), "iteration %d", i)
	}
}

// A sign-in that ended or was rejected while the client was opened goes to the
// sign-in page, for htmx as HX-Redirect and for a plain form as a redirect,
// and nothing is sent to the directory.
func TestUnlock_EndedSignInGoesToTheSignInPage(t *testing.T) {
	u := lockedAlice()
	app, cookies := unlockApp(t, false, u)
	app.unlockClient = nil
	app.unlockOpen = func(fiber.Ctx) (unlockClient, func(), error) {
		return nil, nil, fiber.NewError(fiber.StatusUnauthorized, "LDAP credentials rejected, please re-login")
	}
	logged := captureLog(t)

	resp, body := postFormResponse(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "/login", resp.Header.Get("HX-Redirect"))
	lacks(t, body, "Not unlocked.")

	resp, _ = postFormResponse(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), nil)
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "/login", resp.Header.Get("Location"))
	assert.Empty(t, resp.Header.Get("HX-Redirect"))

	assert.Empty(t, u.unlockCalls())
	assert.Len(t, auditLines(logged.String()), 2, "both requests are logged")

	// Any other failure to open the client stays a message in the section.
	app.unlockOpen = func(fiber.Ctx) (unlockClient, func(), error) {
		return nil, nil, fiber.NewError(fiber.StatusServiceUnavailable, "LDAP server unavailable")
	}

	resp, body = postFormResponse(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, resp.Header.Get("HX-Redirect"))
	has(t, body, "Not unlocked.")
}

// One limit covers the reads before the write, the write and the dial; the
// read after the write gets what is left, with a floor, so that the page
// still shows the state.
func TestUnlock_OneLimitForTheReadsAndTheWrite(t *testing.T) {
	cases := map[string]struct {
		limit    time.Duration
		delay    time.Duration // each read of the account takes this long
		finalMin time.Duration // the read after the write ends at least this long after the start
		finalMax time.Duration
	}{
		"limit longer than the floor": {limit: 3 * time.Second, delay: 300 * time.Millisecond, finalMin: 2700 * time.Millisecond, finalMax: 3500 * time.Millisecond},
		"limit shorter than the floor": {
			limit: 500 * time.Millisecond, finalMin: 1900 * time.Millisecond, finalMax: 2600 * time.Millisecond,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			u := lockedAlice()
			app, cookies := unlockApp(t, false, u)
			app.unlockWriteTimeout = tc.limit
			u.delayDN, u.delayDNFor = fxAliceDN, tc.delay

			start := time.Now()
			status, body := postForm(t, app, "/users/unlock", cookies, unlockForm(fxAliceDN), htmxHeader)

			require.Equal(t, http.StatusOK, status)
			has(t, body, "Unlock sent.")

			u.mu.Lock()
			defer u.mu.Unlock()

			const slack = 250 * time.Millisecond

			require.NotZero(t, u.deadlinesAtUnlock, "the state is read before the write")
			require.Greater(t, len(u.deadlines), u.deadlinesAtUnlock, "and after it")

			assert.LessOrEqual(t, u.unlockDeadline.Sub(start), tc.limit+slack, "the write ends with the limit of the request")

			for i, deadline := range u.deadlines {
				require.False(t, deadline.IsZero(), "read %d has a deadline", i)

				left := deadline.Sub(start)

				if i < u.deadlinesAtUnlock {
					assert.LessOrEqual(t, left, tc.limit+slack, "read %d before the write ends with the limit of the request", i)

					continue
				}

				assert.GreaterOrEqual(t, left, tc.finalMin, "read %d after the write", i)
				assert.LessOrEqual(t, left, tc.finalMax, "read %d after the write", i)
			}
		})
	}
}

// The library refuses a DN that its own check rejects, such as one with an
// empty component, although go-ldap parses it. No form is offered for it.
func TestAccountSecurityFragment_NoUnlockFormForADNTheLibraryRefuses(t *testing.T) {
	const awkward = "cn=Smith\\,,ou=people,dc=test,dc=local"

	require.NoError(t, validateEntryDN(awkward), "the DN passes the application's own check")

	_, err := ldap.ValidateDN(awkward)
	require.Error(t, err, "and not the library's")

	u := lockedAlice()
	u.put(awkward, map[string][]string{
		"msDS-User-Account-Control-Computed": {"16"},
		"lockoutTime":                        {fileTime(time.Now().Add(-time.Minute))},
		"badPwdCount":                        {"4"},
		"pwdLastSet":                         {fileTime(time.Now().Add(-72 * time.Hour))},
	})
	app, cookies := unlockApp(t, false, u)

	// The library refuses the DN (ErrInvalidDN), so the lock state cannot be
	// read for it.
	_, body := getBody(t, app, "/account-security/"+url.PathEscape(awkward), cookies, htmxHeader)
	has(t, body, "cannot use the name of this account")
	lacks(t, body, "data-unlock-form")

	_, body = getBody(t, app, sectionPath, cookies, htmxHeader)
	has(t, body, "data-unlock-form", "a DN the library accepts keeps its form")
}
