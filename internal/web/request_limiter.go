package web

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
)

// requestLimiter limits how often a key may do something: burst times at once,
// then once per interval. The key is up to the caller, for example the DN of a
// user or the address of a client. Every limiter keeps its own counters, so one
// for a feature shares nothing with another, nor with the RateLimiter of the
// sign-in, which counts failures and blocks for a long time.
type requestLimiter struct {
	burst    int
	interval time.Duration
	now      func() time.Time

	mu sync.Mutex
	// full holds, for each key, the time at which its whole burst is available
	// again. A time in the past is the same as no entry.
	full  map[string]time.Time
	swept time.Time
}

func newRequestLimiter(burst int, interval time.Duration) *requestLimiter {
	return &requestLimiter{burst: burst, interval: interval, now: time.Now, full: map[string]time.Time{}}
}

// Allow counts one request of key. A refused request is not counted; retryAfter
// is then the time until the next one is allowed. A nil limiter allows
// everything.
func (l *requestLimiter) Allow(key string) (retryAfter time.Duration, allowed bool) {
	if l == nil {
		return 0, true
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	window := time.Duration(l.burst) * l.interval

	l.sweep(now, window)

	full := l.full[key]
	if full.Before(now) {
		full = now
	}

	full = full.Add(l.interval)
	if wait := full.Sub(now) - window; wait > 0 {
		return wait, false
	}

	// The map keeps its own copy: what Fiber returns, such as c.IP(), can lie in
	// the memory of the request, which the next request overwrites.
	l.full[strings.Clone(key)] = full

	return 0, true
}

// sweep drops, at most once per window, the keys that have their whole burst
// again, so the map holds no more than the keys of the last two windows.
func (l *requestLimiter) sweep(now time.Time, window time.Duration) {
	if now.Sub(l.swept) < window {
		return
	}

	l.swept = now

	for key, full := range l.full {
		if !full.After(now) {
			delete(l.full, key)
		}
	}
}

// sendTooManyRequests answers 429 with Retry-After, as a page or as text. what
// names the limited action in the plural, such as "searches".
func sendTooManyRequests(c fiber.Ctx, retryAfter time.Duration, what string) error {
	return sendError(c, fiber.StatusTooManyRequests, "Too many "+what, setRetryAfter(c, retryAfter, what))
}

// sendTooManyRequestsJSON is sendTooManyRequests for a JSON address.
func sendTooManyRequestsJSON(c fiber.Ctx, retryAfter time.Duration, what string) error {
	message := setRetryAfter(c, retryAfter, what)

	return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": message})
}

// setRetryAfter sets Retry-After in whole seconds, rounded up, and returns the
// message with the same time.
func setRetryAfter(c fiber.Ctx, retryAfter time.Duration, what string) string {
	seconds := max(int((retryAfter+time.Second-1)/time.Second), 1)

	unit := "seconds"
	if seconds == 1 {
		unit = "second"
	}

	c.Set(fiber.HeaderRetryAfter, strconv.Itoa(seconds))

	return fmt.Sprintf("Too many %s in a short time. Try again in %d %s.", what, seconds, unit)
}
