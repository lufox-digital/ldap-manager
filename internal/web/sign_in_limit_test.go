package web

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// Attempts at the same moment cannot exceed the limit together: the ones above
// it are refused before their password is checked.
func TestSignInLimit_HoldsForAttemptsAtTheSameMoment(t *testing.T) {
	const attempts = 40

	limit := DefaultRateLimiterConfig().MaxAttempts
	app, reached, release := heldLoginApp(t)
	statuses := make(chan int, attempts)

	for range attempts {
		go func() {
			req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(signInForm("alice")))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			resp, err := app.fiber.Test(req, fiber.TestConfig{Timeout: 0})
			if err != nil {
				statuses <- 0

				return
			}

			_ = resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}

	// The refused ones answer while the admitted ones still wait.
	for range attempts - limit {
		select {
		case status := <-statuses:
			require.Equal(t, http.StatusTooManyRequests, status)
		case <-time.After(10 * time.Second):
			t.Fatal("more attempts than the limit wait for the directory")
		}
	}

	for range limit {
		<-reached
	}

	assert.Empty(t, reached, "no other attempt reached the directory")
	release()

	for range limit {
		assert.NotEqual(t, http.StatusTooManyRequests, <-statuses)
	}
}

// A client that goes away gets its attempt not back: the directory may check
// the password all the same.
func TestSignInLimit_CancelledAttemptStaysCounted(t *testing.T) {
	limit := DefaultRateLimiterConfig().MaxAttempts
	app, reached, _ := heldLoginApp(t)

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = app.fiber.Listener(listener, fiber.ListenConfig{DisableStartupMessage: true}) }()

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

	assert.Zero(t, app.rateLimiter.GetRemainingAttempts("127.0.0.1"))
	assert.Nil(t, app.rateLimiter.Reserve("127.0.0.1", "alice"), "a further attempt is not admitted")
}

func TestSignInAttempt_IsSettledOnce(t *testing.T) {
	rl := NewRateLimiter(DefaultRateLimiterConfig())
	t.Cleanup(rl.Stop)

	const ip = "192.0.2.1"

	attempt := rl.Reserve(ip, "alice")
	require.NotNil(t, attempt)
	assert.Equal(t, 4, rl.GetRemainingAttempts(ip), "a running attempt counts")

	attempt.Release()
	attempt.Fail()
	assert.Equal(t, 5, rl.GetRemainingAttempts(ip), "given back, and not counted afterwards")
	assert.Empty(t, rl.attempts)

	attempt = rl.Reserve(ip, "alice")
	attempt.Fail()
	attempt.Release()
	attempt.Succeed()
	assert.Equal(t, 4, rl.GetRemainingAttempts(ip), "a counted failure is not given back")
}

// The end of the window and the cleanup forget failures, never an attempt that
// still runs.
func TestSignInAttempt_RunningOneOutlastsTheWindow(t *testing.T) {
	config := DefaultRateLimiterConfig()
	config.MaxAttempts = 2
	rl := NewRateLimiter(config)
	t.Cleanup(rl.Stop)

	const ip = "192.0.2.1"

	first, second := rl.Reserve(ip, "alice"), rl.Reserve(ip, "alice")
	first.Fail()

	rl.attempts[ip].firstSeen = time.Now().Add(-2 * config.WindowPeriod)
	rl.cleanup()

	assert.Equal(t, 1, rl.GetRemainingAttempts(ip), "the failure is forgotten, the running attempt is not")
	assert.False(t, second.Fail())
	assert.Equal(t, 1, rl.GetRemainingAttempts(ip))
}

// A sign-in forgets the failures of its own user name only: with an account of
// one's own nobody gets further attempts on other accounts.
func TestSignInAttempt_SuccessForgetsOnlyItsOwnName(t *testing.T) {
	rl := NewRateLimiter(DefaultRateLimiterConfig())
	t.Cleanup(rl.Stop)

	const ip = "192.0.2.1"

	fail := func(name string) bool { return rl.Reserve(ip, name).Fail() }

	fail("bob")
	fail("carol")
	fail("Alice")
	assert.Equal(t, 2, rl.GetRemainingAttempts(ip))

	rl.Reserve(ip, "aLICE").Succeed()
	assert.Equal(t, 3, rl.GetRemainingAttempts(ip), "one name in another case, the others stay")

	fail("bob")
	fail("dave")
	rl.Reserve(ip, "alice").Succeed()
	assert.True(t, fail("bob"), "five failures of others, with sign-ins in between")
	assert.Nil(t, rl.Reserve(ip, "alice"))
}

// The handler settles a sign-in as the limiter expects.
func TestSignInLimit_SignInKeepsTheFailuresOfOthers(t *testing.T) {
	dir := newWireDirectory(t, func(req wireSearch) []wireEntry {
		return []wireEntry{{dn: "uid=alice,dc=test,dc=local", attrs: [][2]string{
			{"objectClass", "inetOrgPerson"}, {"uid", "alice"}, {"cn", "alice"},
		}}}
	})

	app := buildLoginApp(t)
	app.ldapReadonly = nil
	app.ldapConfig = ldap.Config{Server: dir.url(), BaseDN: "dc=test,dc=local"}

	post := func(username string) int {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(signInForm(username)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		resp, err := app.fiber.Test(req)
		require.NoError(t, err)

		_ = resp.Body.Close()

		return resp.StatusCode
	}

	// No account can have this name, so the attempt fails without a bind.
	const impossible = "no=body"

	for range 4 {
		require.Equal(t, http.StatusOK, post(impossible))
		require.Equal(t, http.StatusSeeOther, post("alice"))
	}

	require.Equal(t, http.StatusOK, post(impossible), "the fifth failure")
	assert.Equal(t, http.StatusTooManyRequests, post("alice"))
}

// What a client sends as its name does not stay in memory: a form can carry a
// long one.
func TestSignInAttempt_KeepsNoLongName(t *testing.T) {
	rl := NewRateLimiter(DefaultRateLimiterConfig())
	t.Cleanup(rl.Stop)

	const ip = "192.0.2.1"

	long := strings.Repeat("a", 4000)
	rl.Reserve(ip, long+"b").Fail()
	rl.Reserve(ip, long+"c").Fail()

	assert.Len(t, rl.attempts[ip].failures, 2, "names that differ at the end only")
	assert.NotContains(t, fmt.Sprint(rl.attempts[ip].failures), "aaaa")
}
