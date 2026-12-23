package web

import (
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

// clientAddress is the address the app reads from a request that reaches it
// over a connection from 127.0.0.1 with these X-Forwarded-For lines.
func clientAddress(t *testing.T, trusted []string, forwardedFor ...string) string {
	t.Helper()

	f := createFiberApp(&options.Opts{TrustedProxies: trusted})

	var seen string

	f.Get("/seen", func(c fiber.Ctx) error {
		seen = strings.Clone(c.IP()) // Fiber reuses the memory of the request

		return c.SendStatus(fiber.StatusOK)
	})

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/seen", http.NoBody)
	require.NoError(t, err)

	for _, line := range forwardedFor {
		req.Header.Add("X-Forwarded-For", line)
	}

	overOneConnection(t, f, req)

	return seen
}

// The address of a client is the last one in X-Forwarded-For that is no trusted
// proxy: each proxy appends the address it was reached from, so only what
// stands behind the last untrusted address was written by a trusted proxy.
// Without such an address it is that of the nearest known peer, never empty and
// never the header as a whole.
func TestClientAddress(t *testing.T) {
	const (
		peer   = "127.0.0.1" // the proxy that the app talks to
		second = "10.0.0.2"  // a proxy in front of it
		client = "203.0.113.9"
		chosen = "198.51.100.7" // written by the client itself
	)

	trusted := []string{"127.0.0.0/8", second, "2001:db8:ffff::/48"}

	for name, tc := range map[string]struct {
		header []string
		want   string
	}{
		"no header":                           {nil, peer},
		"empty header":                        {[]string{""}, peer},
		"proxy replaces the header":           {[]string{client}, client},
		"proxy appends":                       {[]string{chosen + ", " + client}, client},
		"proxy appends without a space":       {[]string{chosen + "," + client}, client},
		"proxy appends as a line of its own":  {[]string{chosen, client}, client},
		"two trusted proxies":                 {[]string{client + ", " + second}, client},
		"two trusted proxies, client's own":   {[]string{chosen + ", " + client + ", " + second}, client},
		"client names a trusted proxy":        {[]string{second + ", " + client}, client},
		"second proxy is not trusted":         {[]string{client + ", 10.0.0.3"}, "10.0.0.3"},
		"IPv6 client behind an IPv6 proxy":    {[]string{chosen + ", 2001:db8::9, 2001:db8:ffff::1"}, "2001:db8::9"},
		"only trusted proxies":                {[]string{second}, second},
		"no address":                          {[]string{"unknown"}, peer},
		"no address behind a chosen one":      {[]string{chosen + ", unknown"}, peer},
		"address with a port":                 {[]string{chosen + ", " + client + ":4711"}, peer},
		"no address in front of the client's": {[]string{"unknown, " + client}, client},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, clientAddress(t, trusted, tc.header...))
		})
	}

	t.Run("connection from no trusted proxy", func(t *testing.T) {
		assert.Equal(t, peer, clientAddress(t, []string{second}, client))
	})
}

// The sign-in limiter holds one count for one client, whatever header the
// client sends to a proxy that appends.
func TestRateLimiter_CountsTheClientBehindAnAppendingProxy(t *testing.T) {
	limiter := NewRateLimiter(DefaultRateLimiterConfig())
	t.Cleanup(limiter.Stop)

	f := createFiberApp(&options.Opts{TrustedProxies: []string{"127.0.0.0/8"}})
	f.Get("/seen", func(c fiber.Ctx) error {
		recordFailure(limiter, c.IP())

		return c.SendStatus(fiber.StatusOK)
	})

	var requests []*http.Request

	for i := range DefaultRateLimiterConfig().MaxAttempts {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/seen", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("X-Forwarded-For", net.IPv4(198, 51, 100, byte(i)).String()+", 203.0.113.9")
		requests = append(requests, req)
	}

	overOneConnection(t, f, requests...)

	assert.True(t, limiter.IsBlocked("203.0.113.9"))
	assert.Len(t, limiter.attempts, 1)
}
