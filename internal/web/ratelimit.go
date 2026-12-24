package web

import (
	"crypto/sha256"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog/log"
	"golang.org/x/text/unicode/norm"
)

// RateLimiter limits the attempts to sign in, twice: per user name at an
// address, and per address over all names. The first limit blocks only that
// name from that address, so that people behind one address who mistype their
// name do not lock out each other; the second blocks the address. IPv6
// addresses count per /64.
type RateLimiter struct {
	mu           sync.RWMutex
	attempts     map[string]*rateLimitEntry
	maxAttempts  int           // Maximum attempts per user name before blocking it
	maxAddress   int           // Maximum attempts per address before blocking it
	windowPeriod time.Duration // Time window for counting attempts
	blockPeriod  time.Duration // How long to block after exceeding limit
	cleanupEvery time.Duration // Cleanup interval for expired entries
	stopCleanup  chan struct{}
	stopOnce     sync.Once // Ensures Stop() is idempotent
}

// rateLimitEntry holds the attempts of one address per user name. The limit per
// address limits the number of names, too.
type rateLimitEntry struct {
	names     map[nameKey]*nameAttempts
	blockedAt time.Time
}

// nameAttempts holds the attempts with one user name from one address.
type nameAttempts struct {
	failures  int       // failed attempts since firstSeen
	pending   int       // attempts whose password check still runs
	firstSeen time.Time // the first of the failures
	blockedAt time.Time
}

// total is the number of failed and of running attempts of all user names.
func (e *rateLimitEntry) total() (failures, pending int) {
	for _, name := range e.names {
		failures += name.failures
		pending += name.pending
	}

	return failures, pending
}

// limitReason says which limit an attempt met.
type limitReason int

const (
	limitNone    limitReason = iota
	limitRunning             // only with the attempts that still run
	limitName                // the user name is blocked from the address
	limitAddress             // the address is blocked
)

// refusal words reason for the user.
func (rl *RateLimiter) refusal(reason limitReason) string {
	minutes := strconv.Itoa(max(int(rl.blockPeriod.Round(time.Minute)/time.Minute), 1)) + " minutes."

	switch reason {
	case limitName:
		return "Too many failed sign-ins with this user name from your address. " +
			"Check the user name, or try again in " + minutes
	case limitAddress:
		return "Too many failed sign-ins from your address. Please try again in " + minutes
	case limitRunning:
		return "Too many sign-ins from your address are running. Please try again in a moment."
	case limitNone:
	}

	return ""
}

// nameKey stands for a user name. As a hash it has one size, however long the
// name is that a client sends.
type nameKey [sha256.Size]byte

// nameKeyOf gives spellings of one name that a directory can take for the same
// one key: case, compatible Unicode forms, control and format characters, and the
// amount of white space make no difference. It is no full comparison of the
// directory; the limit per address bounds what is left.
func nameKeyOf(username string) nameKey {
	visible := strings.Map(func(r rune) rune {
		if !unicode.IsSpace(r) && unicode.In(r, unicode.Cc, unicode.Cf) {
			return -1
		}

		return r
	}, username)
	words := strings.Fields(strings.ToLower(norm.NFKC.String(visible)))

	return sha256.Sum256([]byte(strings.Join(words, " ")))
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
	entry   *rateLimitEntry
	name    *nameAttempts
	settled bool
}

// RateLimiterConfig holds rate limiter configuration.
type RateLimiterConfig struct {
	MaxAttempts        int           // Max failed attempts per user name at an address (default: 5)
	MaxAddressAttempts int           // Max failed attempts per address over all names (default: 20)
	WindowPeriod       time.Duration // Window to count attempts (default: 15 minutes)
	BlockPeriod        time.Duration // Block duration after exceeding limit (default: 15 minutes)
	CleanupEvery       time.Duration // Cleanup interval (default: 5 minutes)
}

// DefaultRateLimiterConfig returns sensible defaults for authentication rate limiting.
func DefaultRateLimiterConfig() RateLimiterConfig {
	return RateLimiterConfig{
		MaxAttempts:        5,
		MaxAddressAttempts: 20,
		WindowPeriod:       15 * time.Minute,
		BlockPeriod:        15 * time.Minute,
		CleanupEvery:       5 * time.Minute,
	}
}

// NewRateLimiter creates a new rate limiter with the given configuration.
func NewRateLimiter(config RateLimiterConfig) *RateLimiter {
	if config.MaxAttempts <= 0 {
		config.MaxAttempts = 5
	}
	if config.MaxAddressAttempts <= 0 {
		config.MaxAddressAttempts = 20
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
		maxAddress:   config.MaxAddressAttempts,
		windowPeriod: config.WindowPeriod,
		blockPeriod:  config.BlockPeriod,
		cleanupEvery: config.CleanupEvery,
		stopCleanup:  make(chan struct{}),
	}

	// Start background cleanup
	go rl.startCleanup()

	return rl
}

// Reserve admits an attempt to sign in as username from ip, or returns nil and
// the limit that is reached. Attempts count from here on, not only when they
// have failed, so that attempts at the same moment cannot exceed a limit
// together. The caller settles the attempt.
func (rl *RateLimiter) Reserve(ip, username string) (*signInAttempt, limitReason) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	key := limiterKey(ip)

	entry, exists := rl.attempts[key]
	if !exists {
		entry = &rateLimitEntry{names: map[nameKey]*nameAttempts{}}
		rl.attempts[key] = entry
	}

	entry.expire(time.Now(), rl.windowPeriod, rl.blockPeriod)

	if !entry.blockedAt.IsZero() {
		return nil, limitAddress
	}

	nameKey := nameKeyOf(username)

	name, exists := entry.names[nameKey]
	if !exists {
		name = &nameAttempts{}
	}

	if !name.blockedAt.IsZero() {
		return nil, limitName
	}

	failures, pending := entry.total()
	if name.failures+name.pending >= rl.maxAttempts || failures+pending >= rl.maxAddress {
		return nil, limitRunning
	}

	name.pending++
	entry.names[nameKey] = name

	return &signInAttempt{limiter: rl, key: key, ip: strings.Clone(ip), entry: entry, name: name}, limitNone
}

// expire forgets the failures whose window or block is over, and the names that
// have no attempt left.
func (e *rateLimitEntry) expire(now time.Time, window, block time.Duration) {
	unblock := !e.blockedAt.IsZero() && now.Sub(e.blockedAt) > block
	if unblock {
		e.blockedAt = time.Time{}
	}

	for key, name := range e.names {
		if unblock || name.over(now, window, block) {
			*name = nameAttempts{pending: name.pending}
		}

		if name.failures == 0 && name.pending == 0 {
			delete(e.names, key)
		}
	}
}

// idle reports whether the entry holds nothing: no attempt and no block.
func (e *rateLimitEntry) idle() bool {
	return len(e.names) == 0 && e.blockedAt.IsZero()
}

// over reports whether the window of the failures or the block has ended.
func (n *nameAttempts) over(now time.Time, window, block time.Duration) bool {
	if !n.blockedAt.IsZero() {
		return now.Sub(n.blockedAt) > block
	}

	return n.failures > 0 && now.Sub(n.firstSeen) > window
}

// Fail counts the attempt as a failed one and returns the limit that is
// reached with it.
func (t *signInAttempt) Fail() limitReason {
	return t.settle(func(rl *RateLimiter) {
		now := time.Now()
		if t.name.failures == 0 {
			t.name.firstSeen = now
		}

		t.name.failures++

		if t.name.failures >= rl.maxAttempts {
			t.name.blockedAt = now
			log.Warn().Str("ip", t.ip).Str("blocked", t.key).Int("attempts", t.name.failures).
				Msg("user name blocked from this address due to too many failed login attempts")
		}

		if failures, _ := t.entry.total(); failures >= rl.maxAddress {
			t.entry.blockedAt = now
			log.Warn().Str("ip", t.ip).Str("blocked", t.key).Int("attempts", failures).
				Msg("IP blocked due to too many failed login attempts")
		}
	})
}

// Succeed takes the attempt back and forgets the failures of its own user name.
// Those of other names stay: a user who signs in proves nothing about the
// attempts on other accounts.
func (t *signInAttempt) Succeed() {
	t.settle(func(*RateLimiter) { t.name.failures = 0 })
}

// Release takes back an attempt whose check said nothing about the account.
func (t *signInAttempt) Release() {
	t.settle(func(*RateLimiter) {
		// Taking the attempt back is all there is to do.
	})
}

// settle ends the attempt with record, once, and returns the limit that is
// reached.
func (t *signInAttempt) settle(record func(*RateLimiter)) limitReason {
	rl := t.limiter

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if !t.settled {
		t.settled = true

		t.entry.expire(time.Now(), rl.windowPeriod, rl.blockPeriod)
		record(rl)

		t.name.pending--
		t.entry.expire(time.Now(), rl.windowPeriod, rl.blockPeriod)

		if t.entry.idle() {
			delete(rl.attempts, t.key)
		}
	}

	switch {
	case !t.entry.blockedAt.IsZero():
		return limitAddress
	case !t.name.blockedAt.IsZero():
		return limitName
	default:
		return limitNone
	}
}

// IsBlocked checks if an IP is currently blocked for every user name.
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
				rl.refusal(limitAddress))
		}

		return c.Next()
	}
}

// GetRemainingAttempts returns how many attempts username has left from ip, by
// either limit. Attempts that still run count as used.
func (rl *RateLimiter) GetRemainingAttempts(ip, username string) int {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	entry, exists := rl.attempts[limiterKey(ip)]
	if !exists {
		return rl.maxAttempts
	}

	if !entry.blockedAt.IsZero() {
		return 0
	}

	failures, pending := entry.total()
	remaining := rl.maxAddress - failures - pending

	if name, exists := entry.names[nameKeyOf(username)]; exists {
		return max(min(remaining, rl.maxAttempts-name.failures-name.pending), 0)
	}

	return max(min(remaining, rl.maxAttempts), 0)
}
