package web

import (
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

// overOneConnection serves f and sends the requests one after the other over one
// connection. What Fiber returns to a handler can be a string over the memory of
// the request, and the next request on the connection overwrites it.
func overOneConnection(t *testing.T, f *fiber.App, requests ...*http.Request) {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = f.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()

	t.Cleanup(func() { _ = f.Shutdown() })

	client := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1}, Timeout: 10 * time.Second}

	for i, req := range requests {
		req.URL.Scheme, req.URL.Host = "http", ln.Addr().String()

		var reused bool

		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}

		resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		require.NoError(t, err)
		require.Equal(t, i > 0, reused, "reuse of the connection by request %d", i+1)

		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
}

// Behind a trusted proxy the sign-in limiter counts the failures of each address
// apart, also when the memory of the address is reused.
func TestRateLimiter_KeepsItsOwnCopyOfTheAddress(t *testing.T) {
	limiter := NewRateLimiter(oneLimitConfig())
	t.Cleanup(limiter.Stop)

	const failing, other = "192.0.2.10", "192.0.2.20"

	var requests []*http.Request

	for range DefaultRateLimiterConfig().MaxAttempts {
		for _, address := range []string{failing, other} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/seen", http.NoBody)
			require.NoError(t, err)
			req.Header.Set("X-Forwarded-For", address)
			requests = append(requests, req)
		}
	}

	f := createFiberApp(&options.Opts{TrustedProxies: []string{"127.0.0.0/8"}})
	f.Get("/seen", func(c fiber.Ctx) error {
		if c.IP() == failing {
			recordFailure(limiter, c.IP())
		}

		return c.SendStatus(fiber.StatusOK)
	})
	overOneConnection(t, f, requests...)

	assert.True(t, limiter.IsBlocked(failing))
	assert.Equal(t, DefaultRateLimiterConfig().MaxAttempts, limiter.GetRemainingAttempts(other, "alice"), "no failure of this address")
	assert.Len(t, limiter.attempts, 1)
}
