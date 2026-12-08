package web

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

// viewerDirectoryTTL is how long a signed-in user's directory snapshot is
// reused before it is read again. It matches the refresh interval of the
// service account's background cache, so pages are no staler than before.
const viewerDirectoryTTL = 30 * time.Second

// viewerDirectoryLocal is the c.Locals key under which RequireAuth stores the
// signed-in user's directory snapshot for the rest of the request.
const viewerDirectoryLocal = "viewerDirectory"

// directoryLoader reads a directory snapshot with the given credentials.
type directoryLoader func(dn, password string) (*ldap_cache.Manager, error)

// errDirectoryRead marks a snapshot that failed after a successful bind, for
// example because the server's size limit stopped a search. The user's
// credentials are valid, so sending the user back to the login page would
// not help.
var errDirectoryRead = errors.New("reading the directory with the user's credentials failed")

// viewerDirectories keeps one directory snapshot per signed-in DN.
//
// Every interactive page reads from the snapshot of the user who requests it,
// never from the service account's cache. A snapshot holds only what the
// user's own bind may read, so a page cannot show an entry or attribute that
// the directory's access rules hide from that user. A snapshot is built
// all-or-nothing: a failed bind or search returns an error and nothing is
// stored; there is no fallback to the service account's data.
type viewerDirectories struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries map[string]*viewerDirectory
}

// viewerDirectory is the snapshot of one DN. Its mutex serialises loads, so
// concurrent requests of one user share a single directory read.
type viewerDirectory struct {
	mu      sync.Mutex
	dir     *ldap_cache.Manager
	expires time.Time
}

func newViewerDirectories(ttl time.Duration) *viewerDirectories {
	return &viewerDirectories{
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[string]*viewerDirectory),
	}
}

// get returns the snapshot of dn, loading it when it is missing or expired.
// A load error is returned as is and not cached.
//
// A nil store caches nothing and loads on every call.
func (s *viewerDirectories) get(dn string, load func() (*ldap_cache.Manager, error)) (*ldap_cache.Manager, error) {
	if s == nil {
		return load()
	}

	s.mu.Lock()
	s.sweepLocked()
	entry, ok := s.entries[dn]
	if !ok {
		entry = &viewerDirectory{}
		s.entries[dn] = entry
	}
	s.mu.Unlock()

	entry.mu.Lock()
	defer entry.mu.Unlock()

	if entry.dir != nil && s.now().Before(entry.expires) {
		return entry.dir, nil
	}

	dir, err := load()
	if err != nil {
		return nil, err
	}

	entry.dir = dir
	entry.expires = s.now().Add(s.ttl)

	return dir, nil
}

// invalidate drops the snapshot of dn.
func (s *viewerDirectories) invalidate(dn string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.entries, dn)
}

// invalidateOthers drops every snapshot except the one of keep. A user's
// change can alter what other users see; they read the directory again on
// their next request instead of seeing the change applied to their snapshot,
// which could add entries their own bind cannot read.
func (s *viewerDirectories) invalidateOthers(keep string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for dn := range s.entries {
		if dn != keep {
			delete(s.entries, dn)
		}
	}
}

// sweepLocked drops expired snapshots so signed-out users do not keep memory.
// The caller holds s.mu. An entry that another request is loading has no
// snapshot yet and an expiry in the past; removing it only means that load's
// result is not reused.
func (s *viewerDirectories) sweepLocked() {
	now := s.now()
	for dn, entry := range s.entries {
		if entry.mu.TryLock() {
			expired := !now.Before(entry.expires)
			entry.mu.Unlock()

			if expired {
				delete(s.entries, dn)
			}
		}
	}
}

// loadDirectoryWithCredentials binds with the given credentials and reads
// users, groups and computers into a new snapshot. Any failure fails the whole
// snapshot.
func (a *App) loadDirectoryWithCredentials(dn, password string) (*ldap_cache.Manager, error) {
	client, err := ldap.New(a.ldapConfig, dn, password, a.ldapOpts...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()

	dir := ldap_cache.New(client)
	if err := dir.RefreshUsers(); err != nil {
		return nil, fmt.Errorf("%w: users: %w", errDirectoryRead, err)
	}
	if err := dir.RefreshGroups(); err != nil {
		return nil, fmt.Errorf("%w: groups: %w", errDirectoryRead, err)
	}
	if err := dir.RefreshComputers(); err != nil {
		return nil, fmt.Errorf("%w: computers: %w", errDirectoryRead, err)
	}

	return dir, nil
}

// effectiveDirectoryLoader returns the injected loader in tests, otherwise the
// loader that binds with the user's credentials.
func (a *App) effectiveDirectoryLoader() directoryLoader {
	if a.directoryLoader != nil {
		return a.directoryLoader
	}

	return a.loadDirectoryWithCredentials
}

// attachViewerDirectory loads the snapshot of the signed-in user and stores it
// in c.Locals for the handlers. A failed bind returns 401, which sends the
// user to the login page; this includes a session without a password. A
// failed search after a successful bind returns 503.
func (a *App) attachViewerDirectory(c fiber.Ctx, dn, password string) error {
	load := a.effectiveDirectoryLoader()
	dir, err := a.viewerDirs.get(dn, func() (*ldap_cache.Manager, error) {
		return load(dn, password)
	})
	if errors.Is(err, errDirectoryRead) {
		return fiber.NewError(fiber.StatusServiceUnavailable, err.Error())
	}
	if err != nil {
		return fiber.NewError(fiber.StatusUnauthorized, "LDAP connection failed, please re-login")
	}

	c.Locals(viewerDirectoryLocal, dir)

	return nil
}

// reloadViewerDirectory reads the snapshot of the signed-in user again with
// the session's credentials and replaces the one in c.Locals.
func (a *App) reloadViewerDirectory(c fiber.Ctx, dn string) error {
	sess, err := a.sessionStore.Get(c)
	if err != nil {
		return err
	}
	password, _ := sess.Get("password").(string)
	sess.Release()

	return a.attachViewerDirectory(c, dn, password)
}

// viewerDirectoryFor returns the signed-in user's snapshot for this request.
// Without one (a route outside RequireAuth) it returns an empty directory, so
// a missing snapshot shows nothing rather than another identity's data.
func viewerDirectoryFor(c fiber.Ctx) *ldap_cache.Manager {
	if dir, ok := c.Locals(viewerDirectoryLocal).(*ldap_cache.Manager); ok && dir != nil {
		return dir
	}

	return emptyDirectory()
}

// emptyDirectory returns a snapshot without entries.
func emptyDirectory() *ldap_cache.Manager {
	return ldap_cache.New(nil)
}

// applyDirectoryChange records a successful change of the signed-in user in the
// service account's cache and in that user's snapshot, and drops the snapshots
// of all other users.
func (a *App) applyDirectoryChange(c fiber.Ctx, change func(*ldap_cache.Manager)) {
	if a.ldapCache != nil {
		change(a.ldapCache)
	}

	if dir, ok := c.Locals(viewerDirectoryLocal).(*ldap_cache.Manager); ok && dir != nil {
		change(dir)
	}

	a.viewerDirs.invalidateOthers(GetUserDN(c))
}
