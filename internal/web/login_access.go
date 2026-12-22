package web

// Login restriction: which authenticated directory users may use the
// application (LDAP_ALLOWED_USERS, LDAP_ALLOWED_GROUPS).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"
)

const (
	// loginAccessTTL is how long the answer for a session is reused. A user
	// who loses the permission keeps an open session at most this long.
	loginAccessTTL = 30 * time.Second
	// loginAccessFailureTTL is how long a failed check is reused, so requests
	// that arrive together do not each repeat it.
	loginAccessFailureTTL = 5 * time.Second
	// loginAccessTimeout bounds one check as a whole. It is shorter than the
	// deadlines of the fragment routes, which start after the check.
	loginAccessTimeout = 5 * time.Second
)

// errLoginNotPermitted means that the directory answered and no configured
// user or group admits the account. Every other error of a check means that
// it could not be completed; both refuse the account.
var errLoginNotPermitted = errors.New("account is not among the allowed users or groups")

// errLoginCheckRunning refuses while the directory has not answered an earlier
// check of the session.
var errLoginCheckRunning = errors.New("login restriction: an earlier check is still waiting for the directory")

// loginDirectory is the part of an LDAP client that the check needs.
// *ldap.LDAP satisfies it.
type loginDirectory interface {
	entrySearcher
	FindUserBySAMAccountNameContext(ctx context.Context, username string) (*ldap.User, error)
}

// loginAccess holds the configured restriction and the recent answers per
// session. A nil *loginAccess restricts nothing.
type loginAccess struct {
	users    []string
	groupDNs []string

	// open replaces the client of App.openLoginDirectory, and timeout
	// loginAccessTimeout, in tests.
	open    func(dn, password string) (loginDirectory, func(), error)
	timeout time.Duration
	// retry replaces loginAccessTTL as the time an unanswered check blocks the
	// next one, in tests.
	retry time.Duration

	mu       sync.Mutex
	sessions map[string]*loginVerdict
}

// loginVerdict is the last answer for one session. Its mutex lets concurrent
// requests of the session share one check.
type loginVerdict struct {
	mu      sync.Mutex
	err     error
	expires time.Time
	// running counts the checks whose lookups still run, also those that gave
	// up waiting for them; started is the start of the last one.
	running atomic.Int32
	started time.Time
}

// waiting reports whether the lookups of a recent check still run. An older one
// counts no more: its connection can be dead while the directory answers new
// ones. The caller holds v.mu.
func (v *loginVerdict) waiting(retry time.Duration) bool {
	return v.running.Load() > 0 && time.Since(v.started) < retry
}

// retryAfter is how long an unanswered check blocks the next one.
func (l *loginAccess) retryAfter() time.Duration {
	if l.retry > 0 {
		return l.retry
	}

	return loginAccessTTL
}

// newLoginAccess returns nil, no restriction, only when both lists are empty.
func newLoginAccess(users, groupDNs []string) *loginAccess {
	if len(users) == 0 && len(groupDNs) == 0 {
		return nil
	}

	return &loginAccess{users: users, groupDNs: groupDNs, sessions: make(map[string]*loginVerdict)}
}

// checkLoginAccess reports whether the account dn, which signed in as
// username, may use the application. nil means yes; any error means no.
//
// The lookups run in a goroutine that the caller stops waiting for at the
// deadline: a bind takes no context, so a directory that accepts the connection
// and never answers would hold the caller. The goroutine closes its client when
// it ends, and then takes itself off running, which may be nil.
func (a *App) checkLoginAccess(dn, username, password string, running *atomic.Int32) error {
	if a.loginAccess == nil {
		return nil
	}

	open := a.loginAccess.open
	if open == nil {
		open = a.openLoginDirectory
	}

	timeout := a.loginAccess.timeout
	if timeout <= 0 {
		timeout = loginAccessTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Fiber reuses request buffers, and the goroutine can outlive the request.
	dn, username, password = strings.Clone(dn), strings.Clone(username), strings.Clone(password)
	done := make(chan error, 1)

	if running != nil {
		running.Add(1)
	}

	go func() {
		if running != nil {
			defer running.Add(-1)
		}

		client, closeClient, err := open(dn, password)
		if err != nil {
			done <- fmt.Errorf("login restriction: connect: %w", err)

			return
		}
		defer closeClient()

		done <- a.loginAccess.admits(ctx, client, a.ldapConfig.BaseDN, dn, username)
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("login restriction: the directory did not answer: %w", ctx.Err())
	}
}

// openLoginDirectory returns the client that the check reads with: the service
// account, or the user's own bind when none is configured. The answer decides
// only about the user's own access and is never shown as directory data.
func (a *App) openLoginDirectory(dn, password string) (loginDirectory, func(), error) {
	// Not the shared client: with an empty pool, as after a restart of the
	// directory, that one waits for LDAP_POOL_ACQUIRE_TIMEOUT before it dials.
	if a.ldapReadonly != nil {
		dn, password = a.serviceDN, a.servicePassword // pragma: allowlist secret
	}

	opts := append([]ldap.Option{}, a.ldapOpts...)

	client, err := ldap.New(a.ldapConfig, dn, password, append(opts, ldap.WithTimeout(loginAccessTimeout, 0))...)
	if err != nil {
		return nil, nil, err
	}

	return client, func() { _ = client.Close() }, nil
}

// admits reports whether a configured user or group names the account. One
// positive answer is enough; a lookup that failed never counts as one, and its
// error is returned when nothing else admits the account.
func (l *loginAccess) admits(ctx context.Context, client loginDirectory, baseDN, dn, username string) error {
	var failed []error

	if l.listsUser(username) {
		owns, err := ownsUsername(ctx, client, baseDN, dn, username)
		if owns {
			return nil
		}

		failed = append(failed, err)
	}

	for _, groupDN := range l.groupDNs {
		// The group's own member list decides, never the user's memberOf,
		// which some directories let users write.
		member, err := listedByFilter(ctx, client, groupDN, dn)
		if err != nil {
			failed = append(failed, fmt.Errorf("group %q: %w", groupDN, err))

			continue
		}

		if member {
			return nil
		}
	}

	if err := errors.Join(failed...); err != nil {
		return fmt.Errorf("login restriction: %w", err)
	}

	return errLoginNotPermitted
}

// listsUser compares with ASCII case folding only, so a name that matches just
// under Unicode folding does not count.
func (l *loginAccess) listsUser(username string) bool {
	for _, allowed := range l.users {
		if equalFoldASCII(allowed, username) {
			return true
		}
	}

	return false
}

// ownsUsername reports whether username belongs to the entry dn. A direct bind
// signs in cn=<username> or uid=<username> right below the base DN, which can
// be another entry than the user with that name; the name then belongs to the
// user, and to the bound entry only when client finds no such user. A client
// that may not read the user's entry cannot find it either.
func ownsUsername(ctx context.Context, client loginDirectory, baseDN, dn, username string) (bool, error) {
	user, err := client.FindUserBySAMAccountNameContext(ctx, username)
	if err == nil {
		return sameDN(user.DN(), dn), nil
	}

	if !errors.Is(err, ldap.ErrUserNotFound) {
		return false, fmt.Errorf("user %q: %w", username, err)
	}

	for _, candidate := range directBindDNs(username, baseDN) {
		if sameDN(candidate, dn) {
			return true, nil
		}
	}

	return false, nil
}

// directBindDNs are the entries a direct bind of username tries.
func directBindDNs(username, baseDN string) []string {
	return []string{
		fmt.Sprintf("cn=%s,%s", goldap.EscapeDN(username), baseDN),
		fmt.Sprintf("uid=%s,%s", goldap.EscapeDN(username), baseDN),
	}
}

// checkSessionAccess is checkLoginAccess for a request of an existing session,
// with the answer reused for loginAccessTTL. A session that was created before
// a restart with another restriction is held to the current one.
//
// An account that is not permitted, or whose own bind the directory rejects,
// gives 401, which ends the session. A check that could not be completed gives
// 503 and keeps the session; that includes a rejected service account.
func (a *App) checkSessionAccess(sessionID, dn, username, password string) error {
	if a.loginAccess == nil {
		return nil
	}

	err := a.loginAccess.recall(sessionID, func(running *atomic.Int32) error {
		return a.checkLoginAccess(dn, username, password, running)
	})

	ownBindRejected := a.ldapReadonly == nil && isRejectedCredentials(err)

	switch {
	case err == nil:
		return nil
	case errors.Is(err, errLoginNotPermitted), ownBindRejected:
		log.Warn().Err(err).Str("username", username).Str("dn", dn).Msg("session ended: access not permitted")

		return fiber.NewError(fiber.StatusUnauthorized, "access not permitted, please re-login")
	default:
		return fiber.NewError(fiber.StatusServiceUnavailable, err.Error())
	}
}

// recall returns the stored answer of the session, or runs check and stores
// its answer. While the lookups of an earlier check still run, it refuses
// without starting more for loginAccessTTL, so a silent directory gets at most
// one connection per session in that time.
func (l *loginAccess) recall(sessionID string, check func(running *atomic.Int32) error) error {
	l.mu.Lock()
	l.sweepLocked()

	verdict, ok := l.sessions[sessionID]
	if !ok {
		verdict = &loginVerdict{}
		l.sessions[sessionID] = verdict
	}
	l.mu.Unlock()

	verdict.mu.Lock()
	defer verdict.mu.Unlock()

	if time.Now().Before(verdict.expires) {
		return verdict.err
	}

	if verdict.waiting(l.retryAfter()) {
		return errLoginCheckRunning
	}

	verdict.started = time.Now()
	verdict.err = check(&verdict.running)

	ttl := loginAccessTTL
	if verdict.err != nil {
		ttl = loginAccessFailureTTL
	}

	verdict.expires = time.Now().Add(ttl)

	return verdict.err
}

// sweepLocked drops expired answers. The caller holds l.mu. A verdict that a
// check holds, or whose lookups still run, is kept.
func (l *loginAccess) sweepLocked() {
	now := time.Now()

	for id, verdict := range l.sessions {
		if !verdict.mu.TryLock() {
			continue
		}

		expired := !verdict.expires.IsZero() && !now.Before(verdict.expires) && !verdict.waiting(l.retryAfter())
		verdict.mu.Unlock()

		if expired {
			delete(l.sessions, id)
		}
	}
}
