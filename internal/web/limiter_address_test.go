package web

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// One client is one key: an IPv6 network gives a client a whole /64 to choose
// addresses from, and an IPv4 address can come in its IPv6 form.
func TestRateLimiter_CountsIPv6PerNetwork(t *testing.T) {
	for name, tc := range map[string]struct {
		first, second string
		same          bool
	}{
		"IPv6 in one /64":             {"2001:db8:1:2::1", "2001:db8:1:2:ffff::9", true},
		"IPv6 in another /64":         {"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		"IPv6 written in another way": {"2001:db8:1:2::1", "2001:0DB8:1:2:0:0:0:1", true},
		"IPv6 with a zone":            {"fe80::1%eth0", "fe80::2", true},
		"IPv4 mapped in IPv6":         {"203.0.113.9", "::ffff:203.0.113.9", true},
		"IPv4 neighbours":             {"203.0.113.9", "203.0.113.10", false},
		"IPv4 neighbours, mapped":     {"::ffff:203.0.113.9", "::ffff:203.0.113.10", false},
		"no address":                  {"", "unknown", false},
	} {
		t.Run(name, func(t *testing.T) {
			rl := NewRateLimiter(oneLimitConfig())
			t.Cleanup(rl.Stop)

			for range DefaultRateLimiterConfig().MaxAttempts {
				recordFailure(rl, tc.first)
			}

			assert.True(t, rl.IsBlocked(tc.first))
			assert.Equal(t, tc.same, rl.IsBlocked(tc.second))
			attempt, _ := rl.Reserve(tc.second, "bob")
			assert.Equal(t, tc.same, attempt == nil)
			assert.Equal(t, tc.same, rl.GetRemainingAttempts(tc.second, "bob") == 0)
		})
	}
}
