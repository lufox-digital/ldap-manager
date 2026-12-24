package web

import (
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// heldDirectory accepts connections and closes them, without an answer, when
// release is closed. reached gets a value per connection.
func heldDirectory(t *testing.T) (server string, reached <-chan struct{}, release func()) {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	open, seen := make(chan struct{}), make(chan struct{}, 1000)
	free := sync.OnceFunc(func() { close(open) })

	t.Cleanup(func() {
		free()
		_ = listener.Close()
	})

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			seen <- struct{}{}

			go func() {
				<-open
				_ = conn.Close()
			}()
		}
	}()

	return "ldap://" + listener.Addr().String(), seen, free
}

// heldLoginApp is a login page whose password checks wait for release.
func heldLoginApp(t *testing.T) (app *App, reached <-chan struct{}, release func()) {
	t.Helper()

	server, reached, release := heldDirectory(t)
	app = buildLoginApp(t)
	app.ldapReadonly = nil
	app.ldapConfig = ldap.Config{Server: server, BaseDN: "dc=test,dc=local"}

	return app, reached, release
}

func signInForm(username string) string {
	return url.Values{"username": {username}, "password": {"wrong"}}.Encode()
}

// postSignIn sends the sign-in form to the app and returns the status, or 0.
func postSignIn(app *App, username string) (status int, page string) {
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(signInForm(username)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := app.fiber.Test(req, fiber.TestConfig{Timeout: 0})
	if err != nil {
		return 0, err.Error()
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err.Error()
	}

	return resp.StatusCode, html.UnescapeString(string(body))
}

// Attempts at the same moment cannot exceed a limit together: the ones above it
// are refused before their password is checked.
func TestSignInLimit_HoldsForAttemptsAtTheSameMoment(t *testing.T) {
	const attempts = 100

	config := DefaultRateLimiterConfig()

	for name, tc := range map[string]struct {
		username func(i int) string
		admitted int
	}{
		"one user name":        {func(int) string { return "alice" }, config.MaxAttempts},
		"different user names": {func(i int) string { return "user" + strconv.Itoa(i) }, config.MaxAddressAttempts},
	} {
		t.Run(name, func(t *testing.T) {
			type answer struct {
				status int
				page   string
			}

			app, reached, release := heldLoginApp(t)
			answers := make(chan answer, attempts)

			for i := range attempts {
				go func() {
					status, page := postSignIn(app, tc.username(i))
					answers <- answer{status, page}
				}()
			}

			// The refused ones answer while the admitted ones still wait.
			for range attempts - tc.admitted {
				select {
				case got := <-answers:
					require.Equal(t, http.StatusTooManyRequests, got.status)
					require.Contains(t, got.page, "Please try again in a moment.", "nobody is blocked yet")
				case <-time.After(10 * time.Second):
					t.Fatal("more attempts than the limit wait for the directory")
				}
			}

			for range tc.admitted {
				select {
				case <-reached:
				case <-time.After(10 * time.Second):
					t.Fatal("fewer attempts than the limit reached the directory")
				}
			}

			assert.Empty(t, reached, "no other attempt reached the directory")
			release()

			for range tc.admitted {
				assert.NotEqual(t, http.StatusTooManyRequests, (<-answers).status)
			}
		})
	}
}

// A client that goes away gets its attempt not back: the directory may check
// the password all the same.
func TestSignInLimit_CancelledAttemptStaysCounted(t *testing.T) {
	limit := DefaultRateLimiterConfig().MaxAttempts
	app, reached, release := heldLoginApp(t)

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	served := make(chan error, 1)

	go func() { served <- app.fiber.Listener(listener, fiber.ListenConfig{DisableStartupMessage: true}) }()

	t.Cleanup(func() {
		// The handlers wait for the directory, and the server waits for them.
		release()
		assert.NoError(t, app.fiber.ShutdownWithTimeout(10*time.Second))
		assert.NoError(t, <-served)
	})

	for range limit {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", listener.Addr().String())
		require.NoError(t, err)

		form := signInForm("alice")
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://app/login", strings.NewReader(form))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		require.NoError(t, req.Write(conn))

		<-reached
		require.NoError(t, conn.Close())
	}

	assert.Zero(t, app.rateLimiter.GetRemainingAttempts("127.0.0.1", "alice"))

	attempt, reason := app.rateLimiter.Reserve("127.0.0.1", "alice")
	assert.Nil(t, attempt, "a further attempt is not admitted")
	assert.Equal(t, limitRunning, reason)
}

const limitedIP = "192.0.2.1"

// newLimiter is a limiter with the default limits, and functions that make one
// failed and one successful attempt from limitedIP and return the limit met.
func newLimiter(t *testing.T) (rl *RateLimiter, fail, succeed func(username string) limitReason) {
	t.Helper()

	rl = NewRateLimiter(DefaultRateLimiterConfig())
	t.Cleanup(rl.Stop)

	fail = func(username string) limitReason {
		attempt, reason := rl.Reserve(limitedIP, username)
		if attempt == nil {
			return reason
		}

		return attempt.Fail()
	}
	succeed = func(username string) limitReason {
		attempt, reason := rl.Reserve(limitedIP, username)
		if attempt != nil {
			attempt.Succeed()
		}

		return reason
	}

	return rl, fail, succeed
}

func TestSignInAttempt_IsSettledOnce(t *testing.T) {
	rl, _, _ := newLimiter(t)

	attempt, _ := rl.Reserve(limitedIP, "alice")
	require.NotNil(t, attempt)
	assert.Equal(t, 4, rl.GetRemainingAttempts(limitedIP, "alice"), "a running attempt counts")

	attempt.Release()
	attempt.Fail()
	assert.Equal(t, 5, rl.GetRemainingAttempts(limitedIP, "alice"), "given back, and not counted afterwards")
	assert.Empty(t, rl.attempts)

	attempt, _ = rl.Reserve(limitedIP, "alice")
	attempt.Fail()
	attempt.Release()
	attempt.Succeed()
	assert.Equal(t, 4, rl.GetRemainingAttempts(limitedIP, "alice"), "a counted failure is not given back")
}

// The end of the window and the cleanup forget failures, never an attempt that
// still runs.
func TestSignInAttempt_RunningOneOutlastsTheWindow(t *testing.T) {
	rl, _, _ := newLimiter(t)

	first, _ := rl.Reserve(limitedIP, "alice")
	second, _ := rl.Reserve(limitedIP, "alice")
	first.Fail()

	second.name.firstSeen = time.Now().Add(-2 * DefaultRateLimiterConfig().WindowPeriod)
	rl.cleanup()

	assert.Equal(t, 4, rl.GetRemainingAttempts(limitedIP, "alice"), "the failure is forgotten, the running attempt is not")
	assert.Equal(t, limitNone, second.Fail())
	assert.Equal(t, 4, rl.GetRemainingAttempts(limitedIP, "alice"))
}

// The limit per user name blocks that name from that address and nothing else.
func TestRateLimiter_BlocksAUserNameFromAnAddress(t *testing.T) {
	rl, fail, succeed := newLimiter(t)

	for range 4 {
		require.Equal(t, limitNone, fail("alice"))
	}

	assert.Equal(t, limitName, fail("alice"))
	assert.Equal(t, limitName, succeed("alice"), "blocked, also with the right password")
	assert.False(t, rl.IsBlocked(limitedIP))
	assert.Equal(t, limitNone, succeed("bob"), "another name from the same address")

	elsewhere, _ := rl.Reserve("192.0.2.2", "alice")
	assert.NotNil(t, elsewhere, "the same name from another address")

	rl.attempts[limitedIP].names[nameKeyOf("alice")].blockedAt = time.Now().Add(-2 * DefaultRateLimiterConfig().BlockPeriod)
	assert.Equal(t, limitNone, succeed("alice"), "the block ends with its period")
}

// The limit per address stops somebody who tries one name after the other.
func TestRateLimiter_StopsManyNamesFromOneAddress(t *testing.T) {
	rl, fail, succeed := newLimiter(t)
	limit := DefaultRateLimiterConfig().MaxAddressAttempts

	for i := range 25 {
		reason := fail("name" + strconv.Itoa(i))
		if i < limit-1 {
			require.Equal(t, limitNone, reason, i)
		} else {
			require.Equal(t, limitAddress, reason, i)
		}
	}

	assert.True(t, rl.IsBlocked(limitedIP))
	assert.Len(t, rl.attempts[limitedIP].names, limit, "refused names take no memory")

	rl.attempts[limitedIP].blockedAt = time.Now().Add(-2 * DefaultRateLimiterConfig().BlockPeriod)
	assert.False(t, rl.IsBlocked(limitedIP))
	assert.Equal(t, limitNone, succeed("alice"), "the block ends with its period")
	assert.Empty(t, rl.attempts, "and starts afresh")
}

// The block of an address lasts its whole period, also when the windows of the
// failures that led to it end before.
func TestRateLimiter_AddressBlockOutlastsTheWindowOfItsFailures(t *testing.T) {
	for name, end := range map[string]func(rl *RateLimiter, running *signInAttempt){
		"cleanup": func(rl *RateLimiter, running *signInAttempt) { rl.cleanup() },
		"settle":  func(_ *RateLimiter, running *signInAttempt) { running.Release() },
	} {
		t.Run(name, func(t *testing.T) {
			rl, fail, _ := newLimiter(t)

			for i := range DefaultRateLimiterConfig().MaxAddressAttempts {
				fail("name" + strconv.Itoa(i))
			}

			require.True(t, rl.IsBlocked(limitedIP))

			entry := rl.attempts[limitedIP]
			for _, name := range entry.names {
				name.firstSeen = time.Now().Add(-2 * DefaultRateLimiterConfig().WindowPeriod)
			}

			// An attempt that ends while the address is blocked.
			running := &signInAttempt{limiter: rl, key: limitedIP, ip: limitedIP, entry: entry, name: &nameAttempts{pending: 1}}
			end(rl, running)

			assert.True(t, rl.IsBlocked(limitedIP))
			assert.Equal(t, limitAddress, fail("alice"))

			entry.blockedAt = time.Now().Add(-2 * DefaultRateLimiterConfig().BlockPeriod)
			rl.cleanup()
			assert.Empty(t, rl.attempts, "nothing stays after the block")
		})
	}
}

// A sign-in clears the failures of its own user name only: with an account of
// one's own nobody gets further attempts on other accounts.
func TestSignInAttempt_SuccessForgetsOnlyItsOwnName(t *testing.T) {
	for name, other := range map[string]func(i int) string{
		"one account":   func(int) string { return "bob" },
		"many accounts": func(i int) string { return "name" + strconv.Itoa(i) },
	} {
		t.Run(name, func(t *testing.T) {
			rl, fail, succeed := newLimiter(t)
			checked := 0

			for i := range 40 {
				attempt, _ := rl.Reserve(limitedIP, other(i))
				if attempt != nil {
					checked++

					attempt.Fail()
				}

				if i%2 == 0 && checked < DefaultRateLimiterConfig().MaxAddressAttempts-1 {
					fail("alice")
				}

				if !rl.IsBlocked(limitedIP) {
					require.Equal(t, limitNone, succeed("alice"), i)
				}
			}

			want := DefaultRateLimiterConfig().MaxAttempts
			if name == "many accounts" {
				want = DefaultRateLimiterConfig().MaxAddressAttempts
			}

			assert.Equal(t, want, checked)
		})
	}
}

// Other spellings of one name count together.
func TestRateLimiter_SpellingsOfOneName(t *testing.T) {
	for _, other := range []string{"RENÉE", " renée", "renée\t", "\u00a0renée ", "rene\u0301e", "ｒｅｎéｅ", "re\u200bnée", "re\x00née\x7f", "rene\u200d\u0301e"} {
		assert.Equal(t, nameKeyOf("renée"), nameKeyOf(other), "%q", other)
	}

	for _, other := range []string{"renée  li", "renée\tli", "renée \u200b li", "renée\u3000li"} {
		assert.Equal(t, nameKeyOf("renée li"), nameKeyOf(other), "%q", other)
	}

	for _, other := range []string{"renee", "ren ée", "renée1", ""} {
		assert.NotEqual(t, nameKeyOf("renée"), nameKeyOf(other), "%q", other)
	}
}

// signInDirectoryApp is a login page in front of a directory that accepts every
// password and has the entry uid=alice.
func signInDirectoryApp(t *testing.T) *App {
	t.Helper()

	dir := newWireDirectory(t, func(req wireSearch) []wireEntry {
		if !strings.Contains(req.filter, "=alice)") {
			return nil
		}

		return []wireEntry{{dn: "uid=alice,ou=people,dc=test,dc=local", attrs: [][2]string{
			{"objectClass", "inetOrgPerson"}, {"uid", "alice"}, {"cn", "alice"},
		}}}
	})

	app := buildLoginApp(t)
	app.ldapReadonly = nil
	app.ldapConfig = ldap.Config{Server: dir.url(), BaseDN: "dc=test,dc=local"}

	return app
}

// People behind one address who mistype their name do not lock out each other.
func TestSignInLimit_MistypedNamesLockOutNobody(t *testing.T) {
	app := signInDirectoryApp(t)

	for person := range 7 {
		// No account can have this name, so the attempt fails without a bind.
		status, page := postSignIn(app, "no=body"+strconv.Itoa(person))
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, page, "Invalid username or password.")

		status, _ = postSignIn(app, "alice")
		require.Equal(t, http.StatusSeeOther, status, "person %d", person)
	}
}

// The handler settles the attempts, and says which limit is reached.
func TestSignInLimit_AnswersNameTheLimit(t *testing.T) {
	const impossible = "no=body"

	app := signInDirectoryApp(t)

	for range 4 {
		status, _ := postSignIn(app, impossible)
		require.Equal(t, http.StatusOK, status)

		status, _ = postSignIn(app, "alice")
		require.Equal(t, http.StatusSeeOther, status)
	}

	byName := "Too many failed sign-ins with this user name from your address. Check the user name, or try again in 15 minutes."

	status, page := postSignIn(app, impossible)
	assert.Equal(t, http.StatusOK, status, "the fifth password was checked")
	assert.Contains(t, page, byName)

	status, page = postSignIn(app, impossible)
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.Contains(t, page, byName)

	status, _ = postSignIn(app, "alice")
	assert.Equal(t, http.StatusSeeOther, status)

	for i := range 15 {
		_, page = postSignIn(app, impossible+strconv.Itoa(i))
	}

	byAddress := "Too many failed sign-ins from your address. Please try again in 15 minutes."
	assert.Contains(t, page, byAddress)

	status, page = postSignIn(app, "alice")
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.Contains(t, page, byAddress)
}

// A name can belong to a user and to an account right below the base DN. The
// sign-in of the second does not clear the failed attempts on the first.
func TestSignInLimit_DirectBindClearsNothing(t *testing.T) {
	app := signInDirectoryApp(t)

	for username, want := range map[string]int{"alice": 5, "service": 3} {
		for range 2 {
			attempt, _ := app.rateLimiter.Reserve("0.0.0.0", username)
			attempt.Fail()
		}

		status, _ := postSignIn(app, username)
		require.Equal(t, http.StatusSeeOther, status)
		assert.Equal(t, want, app.rateLimiter.GetRemainingAttempts("0.0.0.0", username), username)
	}
}

// What a client sends as its name does not stay in memory: a form can carry a
// long one.
func TestSignInAttempt_KeepsNoLongName(t *testing.T) {
	rl, fail, _ := newLimiter(t)

	long := strings.Repeat("a", 4000)
	fail(long + "b")
	fail(long + "c")

	assert.Len(t, rl.attempts[limitedIP].names, 2, "names that differ at the end only")
	assert.NotContains(t, fmt.Sprint(rl.attempts[limitedIP].names), "aaaa")
}

// multipartForm encodes fields as multipart/form-data.
func multipartForm(t *testing.T, fields map[string]string) (body, contentType string) {
	t.Helper()

	var form strings.Builder

	writer := multipart.NewWriter(&form)
	for name, value := range fields {
		require.NoError(t, writer.WriteField(name, value))
	}

	require.NoError(t, writer.Close())

	return form.String(), writer.FormDataContentType()
}

// The sign-in reads both encodings of a form.
func TestLoginHandler_ReadsBothFormEncodings(t *testing.T) {
	multipartBody, multipartType := multipartForm(t, map[string]string{"username": "alice", "password": "x"})

	for name, tc := range map[string]struct{ body, contentType string }{
		"urlencoded": {signInForm("alice"), "application/x-www-form-urlencoded"},
		"multipart":  {multipartBody, multipartType},
	} {
		t.Run(name, func(t *testing.T) {
			app := signInDirectoryApp(t)

			// The values of the form count, whatever the address says.
			req := httptest.NewRequest(http.MethodPost, "/login?username=no%3Dbody", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)

			resp, err := app.fiber.Test(req)
			require.NoError(t, err)

			_ = resp.Body.Close()

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			assert.Equal(t, "/", resp.Header.Get("Location"))
		})
	}
}

// Any web page can make a browser open an address, so credentials in the
// address of the sign-in page are no attempt: nothing is checked or counted.
func TestSignInLimit_CredentialsInTheAddressAreNoAttempt(t *testing.T) {
	const address = "/login?username=alice&password=x" // pragma: allowlist secret

	const urlencoded = "application/x-www-form-urlencoded"

	app := signInDirectoryApp(t)
	otherField, otherType := multipartForm(t, map[string]string{"other": "field"})
	signIn, signInType := multipartForm(t, map[string]string{"username": "alice", "password": "x"})

	for name, tc := range map[string]struct{ method, target, form, contentType string }{
		"GET":                           {http.MethodGet, address, "", urlencoded},
		"HEAD":                          {http.MethodHead, address, "", urlencoded},
		"POST without a form":           {http.MethodPost, address, "", urlencoded},
		"POST with other fields":        {http.MethodPost, address, "other=field", urlencoded},
		"multipart with other fields":   {http.MethodPost, address, otherField, otherType},
		"GET that has a form":           {http.MethodGet, "/login", signInForm("alice"), urlencoded},
		"GET that has a multipart form": {http.MethodGet, "/login", signIn, signInType},
	} {
		t.Run(name, func(t *testing.T) {
			for range DefaultRateLimiterConfig().MaxAttempts {
				req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.form))
				req.Header.Set("Sec-Fetch-Site", "cross-site")
				req.Header.Set("Content-Type", tc.contentType)

				resp, err := app.fiber.Test(req)
				require.NoError(t, err)

				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)

				_ = resp.Body.Close()

				require.Equal(t, http.StatusOK, resp.StatusCode, "the form, not a session")
				assert.NotContains(t, string(body), "alice")
			}

			assert.Empty(t, app.rateLimiter.attempts)
		})
	}

	status, _ := postSignIn(app, "alice")
	assert.Equal(t, http.StatusSeeOther, status)
}
