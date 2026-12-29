package ldap_cache

import (
	"errors"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errDirectoryDown = goldap.NewError(goldap.ErrorNetwork, errors.New("connection refused"))

func TestIsHealthy_FollowsTheLastRefresh(t *testing.T) {
	client := &refusingClient{}
	m := refusedManager(client)
	m.WarmupCache()
	m.Refresh()
	require.True(t, m.IsHealthy())

	client.err = errDirectoryDown
	m.Refresh()
	assert.False(t, m.IsHealthy())

	client.usersWork = true
	m.Refresh()
	assert.False(t, m.IsHealthy(), "groups and computers were not read")

	client.err = nil
	m.Refresh()
	assert.True(t, m.IsHealthy())

	stats := m.GetHealthCheck()
	assert.Equal(t, "healthy", stats.HealthStatus)
	assert.EqualValues(t, 5, stats.RefreshErrors, "the counter still shows the errors")
	assert.InDelta(t, 125, stats.ErrorRate, 0.1)
}

// The warm-up runs once. When the directory is down at that time, a later
// refresh fills the cache.
func TestRefresh_CompletesAFailedWarmup(t *testing.T) {
	client := &refusingClient{err: errDirectoryDown}
	m := refusedManager(client)
	m.WarmupCache()
	require.False(t, m.IsWarmedUp())

	client.usersWork = true
	m.Refresh()
	assert.False(t, m.IsWarmedUp(), "groups and computers were not read")

	client.err = nil
	m.Refresh()
	assert.True(t, m.IsWarmedUp())
	assert.True(t, m.IsHealthy())
}
