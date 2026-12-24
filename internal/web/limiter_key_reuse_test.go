package web

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

// askFrom sends one request for each address, as a trusted proxy does: over
// one connection and with the address in X-Forwarded-For. Fiber hands the
// address to the handler as a string over the buffer of the request, which the
// next request on the connection overwrites. It returns the status codes.
func askFrom(t *testing.T, handler fiber.Handler, addresses []string) []int {
	t.Helper()

	f := createFiberApp(&options.Opts{TrustedProxies: []string{"127.0.0.0/8"}})
	f.Get("/ask", handler)

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = f.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()

	t.Cleanup(func() { _ = f.Shutdown() })

	client := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1}, Timeout: 10 * time.Second}
	codes := make([]int, 0, len(addresses))

	for _, address := range addresses {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+"/ask", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("X-Forwarded-For", address)

		resp, err := client.Do(req)
		require.NoError(t, err)

		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		codes = append(codes, resp.StatusCode)
	}

	return codes
}

// Every client gets its own burst and no more, also when the memory of the key
// is reused, and the limiter forgets the keys afterwards.
func TestRequestLimiter_KeepsItsOwnCopyOfTheKey(t *testing.T) {
	const clients, burst, rounds = 10, 3, 6

	limiter, clock := limiterWithClock(burst, time.Second)

	var addresses []string

	for range rounds {
		for i := range clients {
			addresses = append(addresses, fmt.Sprintf("192.0.2.%d", 10+i))
		}
	}

	allowed := 0

	for _, code := range askFrom(t, func(c fiber.Ctx) error {
		if _, ok := limiter.Allow(c.IP()); !ok {
			return c.SendStatus(fiber.StatusTooManyRequests)
		}

		return c.SendStatus(fiber.StatusOK)
	}, addresses) {
		if code == http.StatusOK {
			allowed++
		}
	}

	assert.Equal(t, clients*burst, allowed)
	assert.Len(t, limiter.full, clients)

	clock.advance(time.Minute)
	limiter.Allow("another")
	assert.Len(t, limiter.full, 1, "the recovered keys are gone")
}
