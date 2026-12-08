package ldap_cache

import (
	"errors"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSnapshot_ReadsEachKindOnce(t *testing.T) {
	client := &mockLDAPClient{
		users:     []ldap.User{{Object: ldap.NewObject("alice", "cn=alice,dc=x"), Enabled: true}},
		groups:    []ldap.Group{{Object: ldap.NewObject("staff", "cn=staff,dc=x")}},
		computers: []ldap.Computer{{Object: ldap.NewObject("pc1", "cn=pc1,dc=x"), Enabled: true}},
	}

	m, err := NewSnapshot(client)
	require.NoError(t, err)

	assert.Len(t, m.FindUsers(true), 1)
	assert.Len(t, m.FindGroups(), 1)
	assert.Len(t, m.FindComputers(true), 1)
	assert.Equal(t, 1, client.callCounts.findUsers)
	assert.Equal(t, 1, client.callCounts.findGroups)
	assert.Equal(t, 1, client.callCounts.findComputers)
}

// A failed search fails the whole snapshot after one attempt: the snapshot
// serves a request, which must not wait through a retry backoff.
func TestNewSnapshot_FailsWithoutRetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client *mockLDAPClient
	}{
		{"users", &mockLDAPClient{findUsersError: errors.New("size limit exceeded")}},
		{"groups", &mockLDAPClient{findGroupsError: errors.New("size limit exceeded")}},
		{"computers", &mockLDAPClient{findComputersError: errors.New("size limit exceeded")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewSnapshot(tc.client)
			require.Error(t, err)
			assert.Nil(t, m)
			assert.LessOrEqual(t, tc.client.callCounts.findUsers, 1)
			assert.LessOrEqual(t, tc.client.callCounts.findGroups, 1)
			assert.LessOrEqual(t, tc.client.callCounts.findComputers, 1)
		})
	}
}
