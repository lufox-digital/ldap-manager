package ldap_cache

import (
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
)

// Adding a membership that the cache already holds, for example to a snapshot
// that predates a removal by another user, keeps one entry on each side.
func TestOnAddUserToGroup_KeepsOneEntryPerMembership(t *testing.T) {
	m := New(nil)
	m.Users.setAll([]ldap.User{{Object: ldap.NewObject("u", "cn=u,dc=x"), Groups: []string{"cn=g,dc=x"}}})
	m.Groups.setAll([]ldap.Group{{Object: ldap.NewObject("g", "cn=g,dc=x"), Members: []string{"cn=u,dc=x"}}})

	m.OnAddUserToGroup("cn=u,dc=x", "cn=g,dc=x")

	u, _ := m.FindUserByDN("cn=u,dc=x")
	g, _ := m.FindGroupByDN("cn=g,dc=x")
	assert.Equal(t, []string{"cn=g,dc=x"}, u.Groups)
	assert.Equal(t, []string{"cn=u,dc=x"}, g.Members)
}
