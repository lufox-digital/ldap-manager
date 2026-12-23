package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

// viewerDirectoryTTL is how long a signed-in user's directory snapshot is
// reused before it is read again. It matches the refresh interval of the
// service account's background cache, so pages are no staler than before.
const viewerDirectoryTTL = 30 * time.Second

// viewerDirectoryFailureTTL is how long a failed directory read is
// remembered. Requests of the same user in this time get the same error at
// once instead of each running the failing read again.
const viewerDirectoryFailureTTL = 5 * time.Second

// viewerDirectoryLocal is the c.Locals key under which RequireAuth stores the
// signed-in user's directory snapshot for the rest of the request.
const viewerDirectoryLocal = "viewerDirectory"

// directoryLoader reads a directory snapshot with the given credentials.
type directoryLoader func(dn, password string) (*ldap_cache.Manager, error)

// errDirectoryUnavailable marks a snapshot that failed for a reason other
// than rejected credentials: the directory is unreachable, or a search failed
// after a successful bind, for example because of a server size limit.
// Sending the user back to the login page would not help.
var errDirectoryUnavailable = errors.New("reading the directory with the user's credentials failed")

// viewerDirectories keeps one directory snapshot per signed-in DN.
//
// Every interactive page reads from the snapshot of the user who requests it,
// never from the service account's cache. A snapshot holds only what the
// user's own bind may read, so a page cannot show an entry or attribute that
// the directory's access rules hide from that user. A snapshot is built
// all-or-nothing: a failed bind or search returns an error and no snapshot;
// there is no fallback to the service account's data.
//
// A snapshot is bound to the credentials that read it. A request with other
// credentials for the same DN, such as an old session after a password
// change, does not get it and reads the directory itself.
type viewerDirectories struct {
	mu         sync.Mutex
	ttl        time.Duration
	failureTTL time.Duration
	now        func() time.Time
	key        []byte // HMAC key for credential fingerprints, random per process
	entries    map[string]*viewerDirectory
}

// viewerDirectory is the state of one DN. Its mutex serialises loads, so
// concurrent requests of one user share a single directory read.
type viewerDirectory struct {
	mu          sync.Mutex
	pending     int // requests between lookup and load; guarded by viewerDirectories.mu
	fingerprint []byte
	dir         *ldap_cache.Manager
	err         error
	loadedAt    time.Time // when the load of dir or err started
	expires     time.Time

	// A reload that failed while dir stayed valid: when it started and its
	// error. Waiters for a change made before that start get the error
	// instead of running the failing load again.
	reloadFailedAt time.Time
	reloadErr      error
}

func newViewerDirectories(ttl time.Duration) *viewerDirectories {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(fmt.Sprintf("viewer directories: no random source: %v", err))
	}

	return &viewerDirectories{
		ttl:        ttl,
		failureTTL: viewerDirectoryFailureTTL,
		now:        time.Now,
		key:        key,
		entries:    make(map[string]*viewerDirectory),
	}
}

// fingerprintOf returns a keyed hash of the password, so a snapshot can be
// tied to the credentials that read it without keeping the password.
func (s *viewerDirectories) fingerprintOf(password string) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(password))

	return mac.Sum(nil)
}

// get returns the snapshot of dn read with password, loading it when it is
// missing, expired or was read with other credentials. A load error is kept
// for failureTTL and returned to requests with the same credentials.
//
// A nil store caches nothing and loads on every call.
func (s *viewerDirectories) get(
	dn, password string, load func() (*ldap_cache.Manager, error),
) (*ldap_cache.Manager, error) {
	return s.getLoadedSince(dn, password, time.Time{}, load)
}

// getLoadedSince is get, but it also loads again when the stored snapshot was
// loaded before since. A request that changed the directory passes the time
// after its change, so it sees the change. Loads of one DN run one at a time.
// A load that started at or after since serves every request waiting for it:
// its snapshot when it succeeds, its error when it fails.
func (s *viewerDirectories) getLoadedSince(
	dn, password string, since time.Time, load func() (*ldap_cache.Manager, error),
) (*ldap_cache.Manager, error) {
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
	entry.pending++
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		entry.pending--
		s.mu.Unlock()
	}()

	entry.mu.Lock()
	defer entry.mu.Unlock()

	fingerprint := s.fingerprintOf(password)
	valid := hmac.Equal(entry.fingerprint, fingerprint) && s.now().Before(entry.expires)
	if valid && !entry.loadedAt.Before(since) {
		return entry.dir, entry.err
	}
	if valid && entry.reloadErr != nil && !entry.reloadFailedAt.Before(since) {
		return nil, entry.reloadErr
	}

	started := s.now()
	dir, err := load()

	// A failed reload after a change keeps the snapshot that is still valid,
	// so the user's next requests use it instead of the stored failure.
	if err != nil && entry.dir != nil && valid {
		entry.reloadFailedAt = started
		entry.reloadErr = err

		return nil, err
	}

	entry.loadedAt = started
	entry.fingerprint = fingerprint
	entry.dir = dir
	entry.err = err
	if err != nil {
		entry.expires = s.now().Add(s.failureTTL)
	} else {
		entry.expires = s.now().Add(s.ttl)
	}

	return dir, err
}

// current returns the snapshot stored for dn, or nil. It waits for a load of
// dn that is running.
func (s *viewerDirectories) current(dn string) *ldap_cache.Manager {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	entry, ok := s.entries[dn]
	s.mu.Unlock()
	if !ok {
		return nil
	}

	entry.mu.Lock()
	defer entry.mu.Unlock()

	return entry.dir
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

// sweepLocked drops expired entries so signed-out users do not keep memory.
// The caller holds s.mu. An entry with a request between lookup and load is
// kept, so that request's load is shared with the requests behind it.
func (s *viewerDirectories) sweepLocked() {
	now := s.now()
	for dn, entry := range s.entries {
		if entry.pending > 0 || !entry.mu.TryLock() {
			continue
		}
		expired := !now.Before(entry.expires)
		entry.mu.Unlock()

		if expired {
			delete(s.entries, dn)
		}
	}
}

// loadDirectoryWithCredentials binds with the given credentials and reads
// users, groups and computers into a new snapshot. Any failure fails the whole
// snapshot. Rejected credentials are returned as they are; every other
// failure wraps errDirectoryUnavailable.
func (a *App) loadDirectoryWithCredentials(dn, password string) (*ldap_cache.Manager, error) {
	client, err := ldap.New(a.ldapConfig, dn, password, a.ldapOpts...)
	if err != nil {
		if isRejectedCredentials(err) {
			return nil, err
		}

		return nil, fmt.Errorf("%w: bind: %w", errDirectoryUnavailable, err)
	}
	defer func() { _ = client.Close() }()

	dir, err := ldap_cache.NewSnapshot(client)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDirectoryUnavailable, err)
	}

	return dir, nil
}

// isRejectedCredentials reports whether a bind failed because the directory
// rejected the credentials. simple-ldap-go wraps the go-ldap error of a
// failed bind, which its own IsAuthenticationError does not see through, so
// the go-ldap result code is checked as well.
func isRejectedCredentials(err error) bool {
	return ldap.IsAuthenticationError(err) ||
		goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials)
}

// connectWithin ends opening a connection after limit: the dial, the TLS
// handshake and the sign-in (bind).
func connectWithin(limit time.Duration) ldap.Option {
	return ldap.WithTimeout(limit, limit)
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
// in c.Locals for the handlers. A session without a password and rejected
// credentials return 401, which sends the user to the login page. An
// unreachable directory or a failed search returns 503.
func (a *App) attachViewerDirectory(c fiber.Ctx, dn, password string) error {
	return a.attachViewerDirectorySince(c, dn, password, time.Time{})
}

// attachViewerDirectorySince is attachViewerDirectory with a snapshot that was
// loaded at or after since.
func (a *App) attachViewerDirectorySince(c fiber.Ctx, dn, password string, since time.Time) error {
	if password == "" {
		return fiber.NewError(fiber.StatusUnauthorized, "session has no credentials, please re-login")
	}

	load := a.effectiveDirectoryLoader()
	dir, err := a.viewerDirs.getLoadedSince(dn, password, since, func() (*ldap_cache.Manager, error) {
		return load(dn, password)
	})
	if errors.Is(err, errDirectoryUnavailable) {
		return fiber.NewError(fiber.StatusServiceUnavailable, err.Error())
	}
	if err != nil {
		return fiber.NewError(fiber.StatusUnauthorized, "LDAP connection failed, please re-login")
	}

	c.Locals(viewerDirectoryLocal, dir)

	return nil
}

// reloadViewerDirectory replaces the snapshot in c.Locals with one that was
// loaded after this call, so it shows a change the request just made.
// Concurrent reloads of one user wait for each other instead of each reading
// the whole directory at the same time.
func (a *App) reloadViewerDirectory(c fiber.Ctx, dn string) error {
	since := time.Now()
	if a.viewerDirs != nil {
		since = a.viewerDirs.now()
	}

	sess, err := a.sessionStore.Get(c)
	if err != nil {
		return err
	}
	password, _ := sess.Get("password").(string)
	sess.Release()

	return a.attachViewerDirectorySince(c, dn, password, since)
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
// service account's cache and in that user's snapshots: the one this request
// uses, and the stored one, which a concurrent reload can have replaced.
//
// Other users' snapshots are left as they are: applying the change there
// could add data that their own bind may not read, and dropping them would
// make every signed-in user read the whole directory again after each change.
// Other users see the change when their snapshot expires, within
// viewerDirectoryTTL, as they see changes made outside the application.
func (a *App) applyDirectoryChange(c fiber.Ctx, change func(*ldap_cache.Manager)) {
	if a.ldapCache != nil {
		change(a.ldapCache)
	}

	local, _ := c.Locals(viewerDirectoryLocal).(*ldap_cache.Manager)
	if local != nil {
		change(local)
	}

	if stored := a.viewerDirs.current(GetUserDN(c)); stored != nil && stored != local {
		change(stored)
	}
}
