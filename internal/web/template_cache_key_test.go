package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cacheKeyFor returns the template-cache key of a GET to target, made by a
// signed-in user dn with the given graph-view cookie.
func cacheKeyFor(t *testing.T, cache *TemplateCache, target, dn, viewCookie string) string {
	t.Helper()

	var key string
	app := fiber.New()
	app.Get("/users", func(c fiber.Ctx) error {
		c.Locals("userDN", dn)
		key = cache.generateCacheKey(c)

		return c.SendString("ok")
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, http.NoBody)
	if viewCookie != "" {
		// A raw header: AddCookie would quote a value that holds a comma.
		req.Header.Set("Cookie", graphViewCookie+"="+viewCookie)
	}
	resp, err := app.Test(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.NotEmpty(t, key)

	return key
}

// A user must not be able to choose a query string and a view cookie that
// give another user's cache key: the cached page holds what the other user's
// bind reads. This pair produced the same key when the parts were hashed
// without tags and lengths.
func TestGenerateCacheKey_UserCannotImitateAnotherUsersKey(t *testing.T) {
	cache := NewTemplateCache(DefaultTemplateCacheConfig())
	defer cache.Stop()

	victim := cacheKeyFor(t, cache,
		"/users?view=graph&"+url.QueryEscape("user:cn=eve,ou=people,dc=example,dc")+"="+url.QueryEscape("orgview:z"),
		"cn=bob,ou=people,dc=example,dc=org", "")
	attacker := cacheKeyFor(t, cache,
		"/users?view=graph",
		"cn=eve,ou=people,dc=example,dc=org", "zuser:cn=bob,ou=people,dc=example,dc=org")

	assert.NotEqual(t, victim, attacker)

	// A user name that ends where another user's view cookie starts.
	bob := cacheKeyFor(t, cache, "/users", "cn=bob", "table")
	eve := cacheKeyFor(t, cache, "/users", "cn=bobtable", "")
	assert.NotEqual(t, bob, eve, "user and cookie boundaries are part of the key")

	// A query key that ends where its value starts.
	assert.NotEqual(t,
		cacheKeyFor(t, cache, "/users?ab=c", "cn=a", ""),
		cacheKeyFor(t, cache, "/users?a=bc", "cn=a", ""),
		"query key and value boundaries are part of the key")
}

// The values of a repeated key keep their order: a handler reads the first
// one, so the two requests render different pages.
func TestGenerateCacheKey_RepeatedKeyKeepsValueOrder(t *testing.T) {
	cache := NewTemplateCache(DefaultTemplateCacheConfig())
	defer cache.Stop()

	assert.NotEqual(t,
		cacheKeyFor(t, cache, "/users?view=graph&view=table", "cn=a", ""),
		cacheKeyFor(t, cache, "/users?view=table&view=graph", "cn=a", ""))
}

func TestGenerateCacheKey_QueryOrderDoesNotMatter(t *testing.T) {
	cache := NewTemplateCache(DefaultTemplateCacheConfig())
	defer cache.Stop()

	a := cacheKeyFor(t, cache, "/users?a=1&b=2", "cn=a", "")
	b := cacheKeyFor(t, cache, "/users?b=2&a=1", "cn=a", "")

	assert.Equal(t, a, b)
}
