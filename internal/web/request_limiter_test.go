package web

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testClock is a limiter clock that only moves when the test says so.
type testClock struct{ at time.Time }

func (c *testClock) now() time.Time          { return c.at }
func (c *testClock) advance(d time.Duration) { c.at = c.at.Add(d) }

func limiterWithClock(burst int, interval time.Duration) (*requestLimiter, *testClock) {
	clock := &testClock{at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	limiter := newRequestLimiter(burst, interval)
	limiter.now = clock.now

	return limiter, clock
}

func TestRequestLimiter_BurstThenOnePerInterval(t *testing.T) {
	limiter, clock := limiterWithClock(3, 5*time.Second)

	for i := range 3 {
		_, ok := limiter.Allow("a")
		assert.True(t, ok, "request %d of the burst", i+1)
	}

	wait, ok := limiter.Allow("a")
	assert.False(t, ok)
	assert.Equal(t, 5*time.Second, wait)

	clock.advance(4 * time.Second)

	wait, ok = limiter.Allow("a")
	assert.False(t, ok, "a refused request does not extend the wait")
	assert.Equal(t, time.Second, wait)

	clock.advance(time.Second)

	_, ok = limiter.Allow("a")
	assert.True(t, ok)

	_, ok = limiter.Allow("a")
	assert.False(t, ok, "one per interval once the burst is used up")

	clock.advance(time.Hour)

	for i := range 3 {
		_, ok := limiter.Allow("a")
		assert.True(t, ok, "request %d of the recovered burst", i+1)
	}

	_, ok = limiter.Allow("a")
	assert.False(t, ok, "a long pause gives one burst, not more")
}

func TestRequestLimiter_KeysAndLimitersAreSeparate(t *testing.T) {
	first, _ := limiterWithClock(1, time.Second)
	second, _ := limiterWithClock(1, time.Second)

	_, ok := first.Allow("a")
	require.True(t, ok)

	_, ok = first.Allow("a")
	require.False(t, ok)

	_, ok = first.Allow("b")
	assert.True(t, ok, "another key has its own count")

	_, ok = second.Allow("a")
	assert.True(t, ok, "another limiter has its own counts")
}

func TestRequestLimiter_ForgetsRecoveredKeys(t *testing.T) {
	limiter, clock := limiterWithClock(2, time.Second)

	for i := range 1000 {
		limiter.Allow(fmt.Sprint(i))
	}

	require.Len(t, limiter.full, 1000)

	clock.advance(3 * time.Second)
	limiter.Allow("new")
	assert.Len(t, limiter.full, 1)
}

func TestRequestLimiter_NilAllowsEverything(t *testing.T) {
	var limiter *requestLimiter

	_, ok := limiter.Allow("a")
	assert.True(t, ok)
}

// The limit is per user, not per session: a second session of the same user
// shares it, and another user does not.
func TestDirectory_SearchLimitIsPerUser(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirBase] = matches(1)
	app, cookies := directoryApp(t, f)
	secondSession := createAuthSession(t, app, app.sessionStore)
	limiter, clock := limiterWithClock(2, 5*time.Second)
	app.searchLimiter = limiter

	status, _ := searchGet(t, app, cookies, dirBase, "ab")
	require.Equal(t, http.StatusOK, status)

	status, _ = searchGet(t, app, cookies, dirBase, "a")
	require.Equal(t, http.StatusBadRequest, status, "a text that is refused reads nothing and does not count")

	status, _ = searchGet(t, app, secondSession, dirBase, "ab")
	require.Equal(t, http.StatusOK, status)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"/directory/search?"+url.Values{"dn": {dirBase}, "q": {"ab"}}.Encode(), http.NoBody)
	req.Header.Set("Accept", "text/plain, */*;q=0.1")

	for _, cookie := range secondSession {
		req.AddCookie(cookie)
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, "5", resp.Header.Get("Retry-After"))
	assert.Equal(t, "Too many searches in a short time. Try again in 5 seconds.", string(body))
	assert.Len(t, f.asked(), 2, "a refused search does not reach the directory")

	_, ok := limiter.Allow(searchLimitKey("cn=someone.else," + dirOU))
	assert.True(t, ok, "another user has a limit of their own")

	status, _ = dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
	assert.Equal(t, http.StatusOK, status, "the limit covers the search only")

	clock.advance(5 * time.Second)

	status, _ = searchGet(t, app, cookies, dirBase, "ab")
	assert.Equal(t, http.StatusOK, status)
}

func TestSearchLimitKey_IgnoresTheSpellingOfTheDN(t *testing.T) {
	assert.Equal(t, searchLimitKey("cn=john.doe,ou=users,dc=test,dc=com"), searchLimitKey("CN=John.Doe,OU=Users,DC=test,DC=com"))
	assert.NotEqual(t, searchLimitKey("cn=john,dc=test"), searchLimitKey("cn=jane,dc=test"))

	assert.Equal(t, searchLimitKey("cn=john.doe,dc=test"), searchLimitKey("CN = John.Doe , DC=test"), "spaces around the parts")
	assert.Equal(t, searchLimitKey(`cn=doe\, john,dc=test`), searchLimitKey(`cn=Doe\2C John,dc=test`), "two escapes of one value")
	assert.Equal(t, searchLimitKey("cn=ägidius,dc=test"), searchLimitKey(`cn=\C3\84gidius,dc=test`), "an escaped capital letter")
	assert.NotEqual(t, searchLimitKey(`cn=a\,ou=b,dc=test`), searchLimitKey("cn=a,ou=b,dc=test"), "an escaped comma separates nothing")
	assert.Equal(t, "no dn", searchLimitKey("No DN"))
}

// The application starts with the limit on, and a used-up search limit does
// not count against the sign-in.
func TestNewApp_LimitsSearchesApartFromTheSignIn(t *testing.T) {
	app, _ := newAppForCoverage(t)

	const key = "192.0.2.1"

	for range directorySearchBurst {
		_, ok := app.searchLimiter.Allow(key)
		require.True(t, ok)
	}

	_, ok := app.searchLimiter.Allow(key)
	assert.False(t, ok)
	assert.False(t, app.rateLimiter.IsBlocked(key))
	assert.Equal(t, DefaultRateLimiterConfig().MaxAttempts, app.rateLimiter.GetRemainingAttempts(key, "alice"))
}
