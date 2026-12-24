package web

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog/log"
)

// RateLimiter provides IP-based rate limiting for authentication endpoints.
// It tracks login attempts and blocks IPs that exceed the threshold. IPv6
// addresses count per /64.
type RateLimiter struct {
	mu           sync.RWMutex
	attempts     map[string]*rateLimitEntry
	maxAttempts  int           // Maximum attempts before blocking
	windowPeriod time.Duration // Time window for counting attempts
	blockPeriod  time.Duration // How long to block after exceeding limit
	cleanupEvery time.Duration // Cleanup interval for expired entries
	stopCleanup  chan struct{}
	stopOnce     sync.Once // Ensures Stop() is idempotent
}

// rateLimitEntry holds the attempts of one address.
type rateLimitEntry struct {
	// failures holds the failed attempts since firstSeen per user name. The
	// limit of attempts limits the number of names, too.
	failures  map[nameKey]int
	pending   int       // attempts whose password check still runs
	firstSeen time.Time // the first of the failures
	blockedAt time.Time
}

// failed is the number of failed attempts of all user names.
func (e *rateLimitEntry) failed() int {
	total := 0
	for _, failures := range e.failures {
		total += failures
	}

	return total
}

// nameKey stands for a user name in lower case. As a hash it has one size,
// however long the name is that a client sends.
type nameKey [sha256.Size]byte

func nameKeyOf(username string) nameKey {
	return sha256.Sum256([]byte(strings.ToLower(username)))
}

// ipv6ClientBits is the prefix that counts as one client: a network gives at
// least a /64 to a client, which chooses its addresses from it.
const ipv6ClientBits = 64

// limiterKey is what the attempts from ip count for: the address, or for IPv6
// its /64. An IPv4 address mapped in IPv6 is that IPv4 address. The key is a
// copy, since c.IP() can lie in the memory of the request, which the next
// request overwrites.
func limiterKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return strings.Clone(ip)
	}

	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}

	return netip.PrefixFrom(addr, ipv6ClientBits).Masked().String()
}

// signInAttempt is one attempt that Reserve admitted. It counts against the
// limit until the first call of Fail, Succeed or Release settles it.
type signInAttempt struct {
	limiter *RateLimiter
	key     string // of the entry in the limiter
	ip      string // for the log
	name    nameKey
	entry   *rateLimitEntry
	settled bool
}

// RateLimiterConfig holds rate limiter configuration.
type RateLimiterConfig struct {
	MaxAttempts  int           // Max failed attempts before blocking (default: 5)
	WindowPeriod time.Duration // Window to count attempts (default: 15 minutes)
	BlockPeriod  time.Duration // Block duration after exceeding limit (default: 15 minutes)
	CleanupEvery time.Duration // Cleanup interval (default: 5 minutes)
}

// DefaultRateLimiterConfig returns sensible defaults for authentication rate limiting.
func DefaultRateLimiterConfig() RateLimiterConfig {
	return RateLimiterConfig{
		MaxAttempts:  5,
		WindowPeriod: 15 * time.Minute,
		BlockPeriod:  15 * time.Minute,
		CleanupEvery: 5 * time.Minute,
	}
}

// NewRateLimiter creates a new rate limiter with the given configuration.
func NewRateLimiter(config RateLimiterConfig) *RateLimiter {
	if config.MaxAttempts <= 0 {
		config.MaxAttempts = 5
	}
	if config.WindowPeriod <= 0 {
		config.WindowPeriod = 15 * time.Minute
	}
	if config.BlockPeriod <= 0 {
		config.BlockPeriod = 15 * time.Minute
	}
	if config.CleanupEvery <= 0 {
		config.CleanupEvery = 5 * time.Minute
	}

	rl := &RateLimiter{
		attempts:     make(map[string]*rateLimitEntry),
		maxAttempts:  config.MaxAttempts,
		windowPeriod: config.WindowPeriod,
		blockPeriod:  config.BlockPeriod,
		cleanupEvery: config.CleanupEvery,
		stopCleanup:  make(chan struct{}),
	}

	// Start background cleanup
	go rl.startCleanup()

	return rl
}

// Reserve admits an attempt to sign in as username from ip, or returns nil when
// the address is blocked or has as many attempts, failed or still running, as
// the limit allows. The attempt counts from here on, so that attempts at the same moment
// cannot exceed the limit together. The caller settles it.
func (rl *RateLimiter) Reserve(ip, username string) *signInAttempt {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()

	key := limiterKey(ip)

	entry, exists := rl.attempts[key]
	if !exists {
		entry = &rateLimitEntry{failures: map[nameKey]int{}}
		rl.attempts[key] = entry
	}

	entry.expire(now, rl.windowPeriod, rl.blockPeriod)

	if !entry.blockedAt.IsZero() || entry.failed()+entry.pending >= rl.maxAttempts {
		return nil
	}

	entry.pending++

	return &signInAttempt{
		limiter: rl, key: key, ip: strings.Clone(ip), name: nameKeyOf(username), entry: entry,
	}
}

// idle reports whether the entry holds nothing.
func (e *rateLimitEntry) idle() bool {
	return len(e.failures) == 0 && e.pending == 0
}

// expire forgets the failures whose window or block is over.
func (e *rateLimitEntry) expire(now time.Time, window, block time.Duration) {
	over := len(e.failures) > 0 && now.Sub(e.firstSeen) > window
	if !e.blockedAt.IsZero() {
		over = now.Sub(e.blockedAt) > block
	}

	if over {
		clear(e.failures)
		e.firstSeen, e.blockedAt = time.Time{}, time.Time{}
	}
}

// Fail counts the attempt as a failed one and reports whether the address is
// blocked now.
func (t *signInAttempt) Fail() bool {
	return t.settle(func(rl *RateLimiter) {
		now := time.Now()
		t.entry.expire(now, rl.windowPeriod, rl.blockPeriod)

		if len(t.entry.failures) == 0 {
			t.entry.firstSeen = now
		}

		t.entry.failures[t.name]++

		if failed := t.entry.failed(); failed >= rl.maxAttempts && t.entry.blockedAt.IsZero() {
			t.entry.blockedAt = now
			log.Warn().
				Str("ip", t.ip).
				Str("blocked", t.key).
				Int("attempts", failed).
				Msg("IP blocked due to too many failed login attempts")
		}
	})
}

// Succeed takes the attempt back and forgets the failures of its own user name.
// Those of other names stay: a user who signs in proves nothing about the
// attempts on other accounts.
func (t *signInAttempt) Succeed() {
	t.settle(func(*RateLimiter) { delete(t.entry.failures, t.name) })
}

// Release takes back an attempt whose check said nothing about the account.
func (t *signInAttempt) Release() {
	t.settle(func(*RateLimiter) {
		// Taking the attempt back is all there is to do.
	})
}

// settle ends the attempt with record, once, and reports whether the address
// is blocked.
func (t *signInAttempt) settle(record func(*RateLimiter)) bool {
	rl := t.limiter

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if !t.settled {
		t.settled = true
		t.entry.pending--
		record(rl)

		if t.entry.idle() {
			delete(rl.attempts, t.key)
		}
	}

	return !t.entry.blockedAt.IsZero()
}

// IsBlocked checks if an IP is currently blocked.
// Note: Expired entries are not cleaned up here to avoid lock upgrades;
// cleanup happens periodically via startCleanup goroutine.
func (rl *RateLimiter) IsBlocked(ip string) bool {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	entry, exists := rl.attempts[limiterKey(ip)]
	if !exists {
		return false
	}

	if entry.blockedAt.IsZero() {
		return false
	}

	// Check if block has expired
	if time.Since(entry.blockedAt) > rl.blockPeriod {
		return false
	}

	return true
}

// startCleanup runs periodic cleanup of expired entries.
func (rl *RateLimiter) startCleanup() {
	ticker := time.NewTicker(rl.cleanupEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			rl.cleanup()
		case <-rl.stopCleanup:
			return
		}
	}
}

// cleanup removes expired entries from the rate limiter.
func (rl *RateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	for ip, entry := range rl.attempts {
		entry.expire(now, rl.windowPeriod, rl.blockPeriod)

		if entry.idle() {
			delete(rl.attempts, ip)
		}
	}
}

// Stop gracefully stops the rate limiter cleanup goroutine.
// Safe to call multiple times.
func (rl *RateLimiter) Stop() {
	rl.stopOnce.Do(func() {
		close(rl.stopCleanup)
	})
}

// Middleware creates a Fiber middleware for rate limiting.
func (rl *RateLimiter) Middleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		ip := c.IP()

		// Check if blocked before processing
		if rl.IsBlocked(ip) {
			log.Warn().
				Str("ip", ip).
				Str("path", c.Path()).
				Msg("Rate limited request blocked")

			return sendError(c, fiber.StatusTooManyRequests, "Too many attempts",
				"Too many failed login attempts. Please try again later.")
		}

		return c.Next()
	}
}

// GetRemainingAttempts returns the number of remaining attempts for an IP.
// Attempts that still run count as used.
func (rl *RateLimiter) GetRemainingAttempts(ip string) int {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	entry, exists := rl.attempts[limiterKey(ip)]
	if !exists {
		return rl.maxAttempts
	}

	if !entry.blockedAt.IsZero() {
		return 0
	}

	return max(rl.maxAttempts-entry.failed()-entry.pending, 0)
}
