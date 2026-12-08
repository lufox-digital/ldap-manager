package web

import (
	"github.com/gofiber/fiber/v3"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

// attachCacheAsViewerDirectory is a test middleware for routes that the test
// harness registers without RequireAuth: it attaches a copy of the app's test
// cache as the request's directory snapshot.
func attachCacheAsViewerDirectory(a *App) fiber.Handler {
	return func(c fiber.Ctx) error {
		if a.ldapCache != nil {
			c.Locals(viewerDirectoryLocal, copyOfCache(a.ldapCache))
		}

		return c.Next()
	}
}

// serveCacheAsViewerDirectory makes a copy of the app's test cache every
// viewer's directory snapshot, so handler tests that seed app.ldapCache render
// that data without a directory server. The copy is a separate Manager, as in
// production, so a change must reach both the cache and the snapshot. The
// snapshot store is switched off, so every request copies the current cache.
// An app without a cache serves an empty snapshot. The production loader,
// which binds with the viewer's own credentials, is covered by the
// integration tests.
func serveCacheAsViewerDirectory(a *App) {
	a.viewerDirs = nil
	a.directoryLoader = func(string, string) (*ldap_cache.Manager, error) {
		if a.ldapCache == nil {
			return emptyDirectory(), nil
		}

		return copyOfCache(a.ldapCache), nil
	}
}

// copyOfCache returns a new Manager holding the entries of m.
func copyOfCache(m *ldap_cache.Manager) *ldap_cache.Manager {
	dir := ldap_cache.New(nil)
	cachetest.Seed(dir, m.FindUsers(true), m.FindGroups(), m.FindComputers(true))

	return dir
}
