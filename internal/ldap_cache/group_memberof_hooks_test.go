package ldap_cache

import (
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
)

// On a directory that fills memberOf (Active Directory, OpenLDAP with the
// memberof overlay) a nested group names its parents in MemberOf, so the
// parent list must follow a removal and an addition made through the app.
func TestGroupMembershipHooks_UpdateTheChildGroupsMemberOf(t *testing.T) {
	const parentDN, childDN = "cn=parent,dc=x", "cn=child,dc=x"

	m := New(nil)
	m.Groups.setAll([]ldap.Group{
		{Object: ldap.NewObject("parent", parentDN), Members: []string{childDN}},
		{Object: ldap.NewObject("child", childDN), MemberOf: []string{parentDN}},
	})

	m.OnRemoveUserFromGroup(childDN, parentDN)

	child, _ := m.FindGroupByDN(childDN)
	assert.Empty(t, child.MemberOf, "memberOf after the removal")
	assert.Empty(t, ParentGroupDNs(child, m.Groups.Get()), "parents after the removal")

	m.OnAddUserToGroup(childDN, parentDN)
	m.OnAddUserToGroup(childDN, parentDN)

	child, _ = m.FindGroupByDN(childDN)
	assert.Equal(t, []string{parentDN}, child.MemberOf, "memberOf after adding twice")
}
