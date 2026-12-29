package ldap_cache

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/retry"
)

// refusingClient fails every search with err and counts the searches, each of
// which stands for a login.
type refusingClient struct {
	LDAPClient
	err                      error
	usersWork                bool
	users, groups, computers int
}

func (c *refusingClient) FindUsers() ([]ldap.User, error) {
	c.users++
	if c.usersWork {
		return nil, nil
	}

	return nil, c.err
}

func (c *refusingClient) FindGroups() ([]ldap.Group, error) { c.groups++; return nil, c.err }

func (c *refusingClient) FindComputers() ([]ldap.Computer, error) { c.computers++; return nil, c.err }

func (c *refusingClient) searches() [3]int { return [3]int{c.users, c.groups, c.computers} }

func bindError(code uint16) error {
	return fmt.Errorf("find users: %w: %w", ldap.ErrClientBindRejected, goldap.NewError(code, errors.New("no")))
}

func refusedManager(client LDAPClient) *Manager {
	m := New(client)
	m.retryConfig.InitialDelay, m.retryConfig.MaxDelay = time.Millisecond, time.Millisecond

	return m
}

// A directory can lock the account after a few refused logins.
func TestRefresh_SendsOneRefusedLogin(t *testing.T) {
	for _, code := range []uint16{
		goldap.LDAPResultInvalidCredentials, goldap.LDAPResultInappropriateAuthentication,
		goldap.LDAPResultUnwillingToPerform, goldap.LDAPResultConstraintViolation,
	} {
		t.Run(goldap.LDAPResultCodeMap[code], func(t *testing.T) {
			client := &refusingClient{err: bindError(code)}
			m := refusedManager(client)

			for range 5 {
				m.Refresh()
			}
			require.ErrorIs(t, m.RefreshUsers(), errRefreshPaused, "a refresh after an edit")

			assert.Equal(t, [3]int{1, 0, 0}, client.searches())
			assert.False(t, m.IsHealthy())
			assert.EqualValues(t, 1, m.GetHealthCheck().RefreshErrors, "a pause is no further error")
		})
	}
}

func TestWarmupCache_SendsOneRefusedLogin(t *testing.T) {
	client := &refusingClient{err: bindError(goldap.LDAPResultInvalidCredentials)}
	m := refusedManager(client)
	m.WarmupCache()

	assert.Equal(t, [3]int{1, 0, 0}, client.searches())
	assert.False(t, m.IsWarmedUp())
	assert.EqualValues(t, 1, m.GetHealthCheck().RefreshErrors)

	client.err = nil
	m.LoginWorked()
	m.WarmupCache()

	assert.Equal(t, [3]int{2, 1, 1}, client.searches())
	assert.True(t, m.IsWarmedUp())
}

func TestRefresh_StopsAtTheListWhoseLoginIsRefused(t *testing.T) {
	client := &refusingClient{err: bindError(goldap.LDAPResultInvalidCredentials), usersWork: true}
	m := refusedManager(client)
	m.Refresh()

	assert.Equal(t, [3]int{1, 1, 0}, client.searches())
	assert.EqualValues(t, 1, m.GetHealthCheck().RefreshErrors)
}

// Other errors say nothing about the credentials.
func TestRefresh_TriesAgainAfterOtherErrors(t *testing.T) {
	for name, err := range map[string]error{
		"busy":        bindError(goldap.LDAPResultBusy),
		"unavailable": bindError(goldap.LDAPResultUnavailable),
		"network":     goldap.NewError(goldap.ErrorNetwork, errors.New("connection refused")),
		"search":      goldap.NewError(goldap.LDAPResultUnwillingToPerform, errors.New("no")),
	} {
		t.Run(name, func(t *testing.T) {
			client := &refusingClient{err: err}
			m := refusedManager(client)
			m.Refresh()
			m.Refresh()

			tries := 2 * retry.LDAPConfig().MaxAttempts
			assert.Equal(t, [3]int{tries, tries, tries}, client.searches())
		})
	}
}

func TestRefresh_GoesOnAfterARefusedLogin(t *testing.T) {
	for name, goOn := range map[string]func(*Manager){
		"when another login worked": (*Manager).LoginWorked,
		"after the pause":           func(m *Manager) { m.refusedAt.Store(time.Now().Add(-refusedPause).UnixNano()) },
	} {
		t.Run(name, func(t *testing.T) {
			client := &refusingClient{err: bindError(goldap.LDAPResultInvalidCredentials)}
			m := refusedManager(client)
			m.Refresh()
			client.err = nil
			m.Refresh()
			require.Equal(t, [3]int{1, 0, 0}, client.searches(), "during the pause")

			goOn(m)
			m.Refresh()
			m.Refresh()

			assert.Equal(t, [3]int{3, 2, 2}, client.searches())
			_, refused := m.LoginRefused()
			assert.False(t, refused)
		})
	}
}

// An edit in the browser refreshes the users outside the refresh loop.
func TestIsHealthy_AfterARefusalOutsideTheLoop(t *testing.T) {
	client := &refusingClient{}
	m := refusedManager(client)
	m.Refresh()
	require.True(t, m.IsHealthy())

	client.err = bindError(goldap.LDAPResultInvalidCredentials)
	require.Error(t, m.RefreshUsers())
	m.Refresh()
	assert.False(t, m.IsHealthy())

	m.LoginWorked()
	assert.True(t, m.IsHealthy())
}

// The answer to the first request can take seconds.
func TestTryLogin_AdmitsOneOfManyRequests(t *testing.T) {
	m := refusedManager(&refusingClient{err: bindError(goldap.LDAPResultInvalidCredentials)})
	require.True(t, m.TryLogin(), "nothing is refused")
	m.Refresh()
	require.False(t, m.TryLogin(), "just refused")

	for range 2 {
		m.AgeRefusedLoginForTesting(time.Minute)

		var (
			wg       sync.WaitGroup
			admitted atomic.Int32
		)
		for range 20 {
			wg.Go(func() {
				if m.TryLogin() {
					admitted.Add(1)
				}
			})
		}
		wg.Wait()
		assert.EqualValues(t, 1, admitted.Load())
	}
}

// A request can find the refusal after a refresh that was complete.
func TestGetHealthCheck_IsDegradedWhileTheLoginIsRefused(t *testing.T) {
	m := refusedManager(&refusingClient{})
	m.Refresh()
	require.Equal(t, "healthy", m.GetHealthCheck().HealthStatus)

	m.LoginFailed(bindError(goldap.LDAPResultInvalidCredentials))
	assert.Equal(t, "degraded", m.GetHealthCheck().HealthStatus)

	m.LoginWorked()
	assert.Equal(t, "healthy", m.GetHealthCheck().HealthStatus)

	m.metrics.RecordRefreshStart()
	m.metrics.RecordRefreshError()
	m.LoginFailed(bindError(goldap.LDAPResultInvalidCredentials))
	assert.Equal(t, "unhealthy", m.GetHealthCheck().HealthStatus)
}

// refusedMeanwhile reads the users over an old connection while another request
// finds the login refused.
type refusedMeanwhile struct {
	refusingClient
	m *Manager
}

func (c *refusedMeanwhile) FindUsers() ([]ldap.User, error) {
	c.m.LoginFailed(bindError(goldap.LDAPResultInvalidCredentials))

	return nil, nil
}

func TestRefresh_KeepsARefusalThatIsNewerThanTheRead(t *testing.T) {
	client := &refusedMeanwhile{}
	client.m = refusedManager(client)
	require.NoError(t, client.m.RefreshUsers())

	_, refused := client.m.LoginRefused()
	assert.True(t, refused)
}

// The directory can have received and counted the login all the same.
func TestTryLogin_AfterATestWithoutAnAnswer(t *testing.T) {
	m := refusedManager(&refusingClient{})
	m.LoginFailed(bindError(goldap.LDAPResultInvalidCredentials))
	m.AgeRefusedLoginForTesting(time.Minute)

	require.True(t, m.TryLogin())
	m.LoginFailed(goldap.NewError(goldap.ErrorNetwork, errors.New("i/o timeout")))
	assert.False(t, m.TryLogin())
	m.AgeRefusedLoginForTesting(time.Minute)
	assert.True(t, m.TryLogin())
}
