package web

import (
	"github.com/gofiber/fiber/v3"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

// attachCacheAsViewerDirectory is a test middleware for routes that the test
// harness registers without RequireAuth: it attaches the app's test cache as
// the request's directory snapshot.
func attachCacheAsViewerDirectory(a *App) fiber.Handler {
	return func(c fiber.Ctx) error {
		if a.ldapCache != nil {
			c.Locals(viewerDirectoryLocal, a.ldapCache)
		}

		return c.Next()
	}
}

// serveCacheAsViewerDirectory makes the app's test cache every viewer's
// directory snapshot, so handler tests that seed app.ldapCache render that
// data without a directory server. An app without a cache serves an empty
// snapshot. The production loader, which binds with the viewer's own
// credentials, is covered by the integration tests.
func serveCacheAsViewerDirectory(a *App) {
	a.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		if a.ldapCache == nil {
			return emptyDirectory(), nil
		}

		return a.ldapCache, nil
	}
}
