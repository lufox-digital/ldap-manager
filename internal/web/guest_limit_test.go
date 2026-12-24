package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

// guestLimitApp is an application with one open entry that takes the address of
// a client from X-Forwarded-For. fiber.App.Test connects from 0.0.0.0.
func guestLimitApp(t *testing.T) *App {
	t.Helper()

	app := guestApp(t, options.AnonymousBrowsing{Enabled: true, BaseDN: accessBaseDN, Attributes: []string{"cn"}}, "0.0.0.0/32")
	app.guests.read = func(context.Context) (*guestSnapshot, error) {
		snapshot := &guestSnapshot{}
		app.guests.collect(snapshot, []*goldap.Entry{
			goldap.NewEntry("cn=ada,"+accessBaseDN, map[string][]string{"cn": {"Ada"}}),
		})

		return snapshot, nil
	}

	return app
}

// guestRequest asks for path as a browser at address does.
func guestRequest(t *testing.T, app *App, address, path string) (*http.Response, string) {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
	req.Header.Set(fiber.HeaderXForwardedFor, address)
	req.Header.Set(fiber.HeaderAccept, "text/html,*/*;q=0.8")

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)

	return resp, readBody(t, resp)
}

// The three guest addresses share one count per client address, and each
// answers a request above it in its own form.
func TestGuestLimit_CoversEveryGuestRoute(t *testing.T) {
	const visitor, neighbour = "192.0.2.1", "192.0.2.2"

	app := guestLimitApp(t)
	limiter, clock := limiterWithClock(3, 5*time.Second)
	app.guestLimiter = limiter

	paths := []string{"/guest?q=ada", "/guest/entry/" + app.guests.idOf("cn=ada,"+accessBaseDN), "/api/guest.json"}
	for _, path := range paths {
		resp, body := guestRequest(t, app, visitor, path)
		require.Equal(t, http.StatusOK, resp.StatusCode, path)
		require.Contains(t, body, "Ada", path)
	}

	const message = "Too many requests in a short time. Try again in 5 seconds."

	for _, path := range paths {
		resp, body := guestRequest(t, app, visitor, path)
		assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, path)
		assert.Equal(t, "5", resp.Header.Get(fiber.HeaderRetryAfter), path)
		assert.Equal(t, "no-store", resp.Header.Get(fiber.HeaderCacheControl), path)
		assert.NotContains(t, body, "Ada", path)

		if path != "/api/guest.json" {
			assert.Contains(t, resp.Header.Get(fiber.HeaderContentType), "text/html", path)
			assert.Contains(t, body, `<h1 class="error-card__title">Too many requests</h1>`, path)
			assert.Contains(t, body, message, path)

			continue
		}

		assert.Contains(t, resp.Header.Get(fiber.HeaderContentType), "application/json")

		var answer map[string]string
		require.NoError(t, json.Unmarshal([]byte(body), &answer))
		assert.Equal(t, map[string]string{"error": message}, answer)
	}

	for _, path := range paths {
		resp, _ := guestRequest(t, app, neighbour, path)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "another address has a count of its own: "+path)
	}

	clock.advance(5 * time.Second)

	resp, _ := guestRequest(t, app, visitor, "/guest")
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the count recovers")
}

// The key is the one of the sign-in limiter: an IPv6 client counts with its /64.
func TestGuestLimit_CountsIPv6PerNetwork(t *testing.T) {
	app := guestLimitApp(t)
	app.guestLimiter, _ = limiterWithClock(1, time.Second)

	for _, step := range []struct {
		address string
		status  int
	}{
		{"2001:db8:1:2::1", http.StatusOK},
		{"2001:db8:1:2:ffff::9", http.StatusTooManyRequests},
		{"2001:db8:1:3::1", http.StatusOK},
	} {
		resp, _ := guestRequest(t, app, step.address, "/guest")
		assert.Equal(t, step.status, resp.StatusCode, step.address)
	}
}

// The application starts with the limit on. A visitor who uses it up can still
// sign in, and takes nothing from the search limit of the signed-in users.
func TestGuestLimit_IsOnAndApartFromTheOthers(t *testing.T) {
	const visitor = "192.0.2.1"

	app := guestLimitApp(t)
	clock := &testClock{at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	app.guestLimiter.now = clock.now

	for i := range 120 { // the number that the user guide names
		resp, _ := guestRequest(t, app, visitor, "/guest")
		require.Equal(t, http.StatusOK, resp.StatusCode, "request %d", i+1)
	}

	resp, _ := guestRequest(t, app, visitor, "/guest")
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)

	resp, _ = guestRequest(t, app, visitor, "/login")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, app.rateLimiter.attempts, "a guest request is no attempt to sign in")
	assert.Empty(t, app.searchLimiter.full, "a guest request is no search of a user")

	// The rate that the user guide names: not before half a second, and then one.
	clock.advance(499 * time.Millisecond)

	resp, _ = guestRequest(t, app, visitor, "/guest")
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "no request before half a second")

	clock.advance(time.Millisecond)

	for _, status := range []int{http.StatusOK, http.StatusTooManyRequests} {
		resp, _ = guestRequest(t, app, visitor, "/guest")
		assert.Equal(t, status, resp.StatusCode, "one more request every half second")
	}
}

// An address that the sign-in limit blocks can browse, with its whole burst.
func TestGuestLimit_IgnoresFailedSignIns(t *testing.T) {
	const visitor = "192.0.2.1"

	app := guestLimitApp(t)
	app.guestLimiter, _ = limiterWithClock(2, time.Second)

	for i := range DefaultRateLimiterConfig().MaxAddressAttempts {
		attempt, _ := app.rateLimiter.Reserve(visitor, string(rune('a'+i)))
		require.NotNil(t, attempt)
		attempt.Fail()
	}

	resp, _ := guestRequest(t, app, visitor, "/login")
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "the address is blocked for the sign-in")

	for range 2 {
		resp, _ = guestRequest(t, app, visitor, "/guest")
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}
}
