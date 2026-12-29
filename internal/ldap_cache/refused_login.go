package ldap_cache

import (
	"errors"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/retry"
)

// refusedPause is the time from a refused login to the next one that the
// refresh sends. A directory that locks an account after a number of refusals
// counts them within a time, such as 30 minutes.
const refusedPause = 30 * time.Minute

// tryPause is the time from a refused login to the next one that a request of a
// user sends.
const tryPause = time.Minute

var errRefreshPaused = errors.New("refresh paused: the directory refused the login of the service account")

// read runs find with retries. It does not try again after a refused login,
// and it runs nothing while the refresh is paused.
func read[T any](m *Manager, find func() ([]T, error)) ([]T, error) {
	if m.refreshPaused() {
		return nil, errRefreshPaused
	}

	ctx, cancel := m.refreshContext()
	defer cancel()

	refusedAt := m.refusedAt.Load()
	if refusedAt != 0 && m.loginTest != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := m.loginTest(); err != nil {
			return nil, err
		}
	}

	config := m.retryConfig
	config.Permanent = isRefusedLogin

	entries, err := retry.DoWithResultConfig(ctx, config, find)

	if err != nil {
		m.LoginFailed(err)

		return nil, err
	}

	// Without a login test, the first read after the pause is the test. A
	// refusal that another request has found since then stays.
	m.refusedAt.CompareAndSwap(refusedAt, 0)

	return entries, nil
}

// SetLoginTest sets how a refresh tests the login after the pause, before it
// reads. test logs in with a new connection and calls LoginWorked or
// LoginFailed: a read can use a connection from before the refusal, and then
// says nothing about the login. Call it before Run.
func (m *Manager) SetLoginTest(test func() error) {
	m.loginTest = test
}

// TryLogin reports whether a request of a user may log in as the service
// account. After a refused login that is one request per minute: another login
// would be refused as well, and the directory can lock the account. That
// request reports what came of its login with LoginWorked or LoginFailed. A
// login without an answer counts too: the directory can have received it.
func (m *Manager) TryLogin() bool {
	refusedAt := m.refusedAt.Load()
	if refusedAt == 0 {
		return true
	}

	triedAt, now := m.triedAt.Load(), time.Now().UnixNano()
	if now-max(refusedAt, triedAt) < int64(tryPause) {
		return false
	}

	return m.triedAt.CompareAndSwap(triedAt, now)
}

// LoginFailed takes the error of a login as the service account, or of a
// request that needs one. A refused login pauses the refresh.
func (m *Manager) LoginFailed(err error) {
	if !isRefusedLogin(err) {
		return
	}

	m.refusedAt.Store(time.Now().UnixNano())
	log.Error().Err(err).Dur("next_try", refusedPause).
		Msg("The directory refused the login of the service account; the cache refresh is paused")
}

// refreshPaused reports whether a refresh would send a login that the
// directory has refused a short time ago.
func (m *Manager) refreshPaused() bool {
	refusedAt := m.refusedAt.Load()

	return refusedAt != 0 && time.Since(time.Unix(0, refusedAt)) < refusedPause
}

// LoginWorked ends the pause after a refused login. The caller has seen the
// directory accept a new login of the service account.
func (m *Manager) LoginWorked() {
	m.refusedAt.Store(0)
}

// LoginRefused reports whether the directory refused the last login as the
// service account, and when the last complete refresh ended. That time is zero when
// there was none.
func (m *Manager) LoginRefused() (lastRefresh time.Time, refused bool) {
	if m.refusedAt.Load() == 0 {
		return time.Time{}, false
	}

	m.metrics.mu.RLock()
	defer m.metrics.mu.RUnlock()

	return m.metrics.LastRefresh, true
}

// isRefusedLogin reports whether the directory refused the login because of
// the account or its password. Any other answer to a login, such as "busy",
// says nothing about them.
func isRefusedLogin(err error) bool {
	return errors.Is(err, ldap.ErrClientBindRejected) && goldap.IsErrorAnyOf(err,
		goldap.LDAPResultInvalidCredentials, goldap.LDAPResultInappropriateAuthentication,
		goldap.LDAPResultUnwillingToPerform, goldap.LDAPResultConstraintViolation)
}
