package web

import (
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

// A user removed from the admin group is no administrator at once, also when
// the directory writes the DNs of the records with other capitals than the DNs
// of the entries, which the forms send.
func TestIsAdmin_EndsWithTheRemoval(t *testing.T) {
	const (
		admins = "cn=admins,ou=groups,dc=x"
		alice  = "cn=alice,ou=people,dc=x"
	)

	cache := ldap_cache.New(nil)
	cachetest.Seed(cache,
		[]ldap.User{cachetest.NewUserWithDN(alice, "alice", "alice", true, []string{"CN=Admins,OU=Groups,DC=x"})},
		[]ldap.Group{cachetest.NewGroupWithDN(admins, "admins", []string{"CN=Alice,OU=People,DC=x"})},
		nil)

	app := &App{ldapCache: cache, adminGroupDN: admins}
	assert.True(t, app.isAdmin(alice))

	cache.OnRemoveUserFromGroup(alice, admins)
	assert.False(t, app.isAdmin(alice))
}
