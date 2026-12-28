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

var errRefreshPaused = errors.New("refresh paused: the directory refused the login of the service account")

// read runs find with retries. It does not try again after a refused login,
// and it runs nothing while the refresh is paused.
func read[T any](m *Manager, find func() ([]T, error)) ([]T, error) {
	if m.refreshPaused() {
		return nil, errRefreshPaused
	}

	ctx, cancel := m.refreshContext()
	defer cancel()

	config := m.retryConfig
	config.Permanent = isRefusedLogin

	entries, err := retry.DoWithResultConfig(ctx, config, find)

	switch {
	case err == nil:
		m.refusedAt.Store(0)
	case isRefusedLogin(err):
		m.refusedAt.Store(time.Now().UnixNano())
		log.Error().Err(err).Dur("next_try", refusedPause).
			Msg("The directory refused the login of the service account; the cache refresh is paused")
	}

	return entries, err
}

// refreshPaused reports whether a refresh would send a login that the
// directory has refused a short time ago.
func (m *Manager) refreshPaused() bool {
	refusedAt := m.refusedAt.Load()

	return refusedAt != 0 && time.Since(time.Unix(0, refusedAt)) < refusedPause
}

// LoginWorked ends the pause after a refused login. The caller has seen the
// directory answer the service account.
func (m *Manager) LoginWorked() {
	m.refusedAt.Store(0)
}

// LoginRefused reports whether the directory refused the last login of the
// refresh, and when the last complete refresh ended. That time is zero when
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
