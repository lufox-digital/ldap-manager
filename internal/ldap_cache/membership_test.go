package ldap_cache

import (
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	msStaff  = "cn=staff,ou=groups,dc=x"
	msParent = "cn=parent,ou=groups,dc=x"
	msListed = "cn=listed,ou=people,dc=x" // only the member list of staff records it
	msClaims = "cn=claims,ou=people,dc=x" // only its own memberOf records it
	msBoth   = "cn=both,ou=people,dc=x"
	msPC     = "cn=pc1,ou=computers,dc=x"
	msHidden = "cn=hidden,ou=groups,dc=x" // named by a memberOf, not readable
	msGone   = "cn=gone,ou=people,dc=x"   // named by a member list, not readable
)

func newChildGroup(dn, cn string, members, memberOf []string) ldap.Group {
	return ldap.Group{Object: ldap.NewObject(cn, dn), Members: members, MemberOf: memberOf}
}

func membershipSnapshot(t *testing.T) *Manager {
	t.Helper()

	m, err := NewSnapshot(&mockLDAPClient{
		users: []ldap.User{
			newUserWithDN(msListed, "listed", "listed", true, nil),
			newUserWithDN(msClaims, "claims", "claims", true, []string{msStaff, msHidden}),
			newUserWithDN(msBoth, "both", "both", true, []string{msStaff}),
			// Active Directory returns a computer for the user search as well.
			newUserWithDN(msPC, "pc1", "pc1$", true, []string{msStaff}),
		},
		groups: []ldap.Group{
			newChildGroup(msStaff, "staff", []string{msListed, msBoth, msGone}, []string{msParent}),
			newChildGroup(msParent, "parent", nil, nil),
		},
		computers: []ldap.Computer{newComputerWithDN(msPC, "pc1", "pc1$", true, []string{msStaff})},
	})
	require.NoError(t, err)

	return m
}

func snapshotGroup(t *testing.T, m *Manager, dn string) *ldap.Group {
	t.Helper()

	g, err := m.FindGroupByDN(dn)
	require.NoError(t, err)

	return g
}

func snapshotUserGroups(t *testing.T, m *Manager, dn string) []string {
	t.Helper()

	u, err := m.FindUserByDN(dn)
	require.NoError(t, err)

	return u.Groups
}

// Whichever side records a membership, a snapshot shows it on both sides, once.
func TestNewSnapshot_RecordsAMembershipOnBothSides(t *testing.T) {
	m := membershipSnapshot(t)

	assert.Equal(t, []string{msListed, msBoth, msGone, msClaims, msPC}, snapshotGroup(t, m, msStaff).Members)
	assert.Equal(t, []string{msStaff}, snapshotGroup(t, m, msParent).Members, "a nested group's memberOf counts too")

	assert.Equal(t, []string{msStaff}, snapshotUserGroups(t, m, msListed))
	assert.Equal(t, []string{msStaff}, snapshotUserGroups(t, m, msBoth))
	assert.Equal(t, []string{msStaff, msHidden}, snapshotUserGroups(t, m, msClaims), "a group that cannot be read stays in memberOf")

	pc, err := m.FindComputerByDN(msPC)
	require.NoError(t, err)
	assert.Equal(t, []string{msStaff}, pc.Groups)
}

// Active Directory returns a computer for the user search as well. Both records
// of it have the same memberships, whichever of them the directory filled.
func TestNewSnapshot_BothRecordsOfAComputerAgree(t *testing.T) {
	for name, tc := range map[string]struct{ asUser, asComputer []string }{
		"the computer record names the groups": {nil, []string{msStaff, msHidden}},
		"the user record names the groups":     {[]string{msStaff, msHidden}, nil},
		"each names one of them":               {[]string{msHidden}, []string{msStaff}},
		"they spell the groups differently": {
			[]string{msStaff, msHidden}, []string{strings.ToUpper(msStaff), strings.ToUpper(msHidden)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := NewSnapshot(&mockLDAPClient{
				users:     []ldap.User{newUserWithDN(msPC, "pc1", "pc1$", true, tc.asUser)},
				groups:    []ldap.Group{newChildGroup(msStaff, "staff", nil, nil)},
				computers: []ldap.Computer{newComputerWithDN(msPC, "pc1", "pc1$", true, tc.asComputer)},
			})
			require.NoError(t, err)

			pc, err := m.FindComputerByDN(msPC)
			require.NoError(t, err)

			assert.ElementsMatch(t, []string{msStaff, msHidden}, pc.Groups)
			assert.Equal(t, pc.Groups, snapshotUserGroups(t, m, msPC))
			assert.Equal(t, []string{msPC}, snapshotGroup(t, m, msStaff).Members, "once")
			assert.True(t, m.OnlyInMemberOf(msPC, msStaff))
		})
	}
}

// A directory may write a DN in a list with other capitals than the entry's
// own. It is the same entry: it is counted once and found by its DN.
func TestNewSnapshot_ComparesDNsWithoutCase(t *testing.T) {
	m, err := NewSnapshot(&mockLDAPClient{
		users: []ldap.User{
			newUserWithDN(msListed, "listed", "listed", true, nil),
			newUserWithDN(msBoth, "both", "both", true, []string{"CN=Staff,OU=Groups,DC=x"}),
		},
		groups: []ldap.Group{newChildGroup(msStaff, "staff", []string{"CN=Listed,OU=People,DC=x", "CN=Both,OU=People,DC=x", msBoth}, nil)},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{msListed, msBoth}, snapshotGroup(t, m, msStaff).Members)
	assert.Equal(t, []string{msStaff}, snapshotUserGroups(t, m, msListed))
	assert.Equal(t, []string{msStaff}, snapshotUserGroups(t, m, msBoth))
}

// The service account's cache, which the admin check, the sign-in restriction
// and the unlock group read, holds what the directory returned and nothing else.
func TestRefresh_KeepsTheRecordsOfTheDirectory(t *testing.T) {
	m := New(&mockLDAPClient{
		users:  []ldap.User{newUserWithDN(msListed, "listed", "listed", true, nil), newUserWithDN(msClaims, "claims", "claims", true, []string{msStaff})},
		groups: []ldap.Group{newChildGroup(msStaff, "staff", []string{msListed}, nil)},
	})
	m.Refresh()

	assert.Equal(t, []string{msListed}, snapshotGroup(t, m, msStaff).Members)
	assert.Empty(t, snapshotUserGroups(t, m, msListed))
}

// A membership change reaches both sides, for a computer as for a user.
func TestMembershipHooks_KeepBothSidesInStep(t *testing.T) {
	for _, member := range []string{msListed, msClaims, msPC} {
		t.Run(member, func(t *testing.T) {
			m := membershipSnapshot(t)

			groupsOf := func() []string {
				if c, err := m.FindComputerByDN(member); err == nil {
					return c.Groups
				}

				return snapshotUserGroups(t, m, member)
			}

			m.OnRemoveUserFromGroup(member, msStaff)
			assert.NotContains(t, snapshotGroup(t, m, msStaff).Members, member)
			assert.NotContains(t, groupsOf(), msStaff)

			m.OnAddUserToGroup(member, msParent)
			m.OnAddUserToGroup(member, msParent)
			assert.Equal(t, []string{msStaff, member}, snapshotGroup(t, m, msParent).Members)
			assert.Contains(t, groupsOf(), msParent)
			assert.Len(t, m.PopulateGroupsForUser(&ldap.User{Object: ldap.NewObject("", member)}).Groups, 1)
		})
	}
}

// A deleted group is a member of nothing and has no members any more.
func TestOnDeleteGroup_LeavesTheOtherGroups(t *testing.T) {
	m := membershipSnapshot(t)
	m.OnDeleteGroup(msStaff)
	assert.Empty(t, snapshotGroup(t, m, msParent).Members, "the parent does not count it")

	m = membershipSnapshot(t)
	m.OnDeleteGroup(msParent)
	assert.Empty(t, snapshotGroup(t, m, msStaff).MemberOf, "the child does not name it")
}

// A snapshot knows which memberships only the memberOf of the member records: a
// removal cannot work for them, and an addition writes them to the list.
func TestOnlyInMemberOf(t *testing.T) {
	m := membershipSnapshot(t)

	assert.True(t, m.OnlyInMemberOf(msClaims, msStaff))
	assert.True(t, m.OnlyInMemberOf(msPC, msStaff), "the computer, also when the user search returns it too")
	assert.True(t, m.OnlyInMemberOf(msStaff, msParent), "a nested group")
	assert.False(t, m.OnlyInMemberOf(msListed, msStaff), "only the list names it")
	assert.False(t, m.OnlyInMemberOf(msBoth, msStaff))
	assert.False(t, m.OnlyInMemberOf(msListed, msParent), "no member")

	m.OnAddUserToGroup(msClaims, msStaff)
	assert.False(t, m.OnlyInMemberOf(msClaims, msStaff), "the addition put it on the list")
	assert.Equal(t, 1, countOf(snapshotGroup(t, m, msStaff).Members, msClaims))
}

func countOf(list []string, dn string) int {
	count := 0

	for _, v := range list {
		if v == dn {
			count++
		}
	}

	return count
}

// The cache of the service account keeps the spelling of the directory, and a
// form names an entry by its own DN: a change finds the record all the same.
func TestMembershipHooks_CompareDNsWithoutCase(t *testing.T) {
	const listSpelling, ownSpelling = "CN=Listed,OU=People,DC=x", "CN=Staff,OU=Groups,DC=x"

	m := New(&mockLDAPClient{
		users:     []ldap.User{newUserWithDN(msListed, "listed", "listed", true, []string{ownSpelling})},
		groups:    []ldap.Group{newChildGroup(msStaff, "staff", []string{listSpelling, "CN=PC1,OU=Computers,DC=x"}, nil)},
		computers: []ldap.Computer{newComputerWithDN(msPC, "pc1", "pc1$", true, []string{ownSpelling})},
	})
	m.Refresh()

	m.OnAddUserToGroup(msListed, msStaff)
	assert.Len(t, snapshotGroup(t, m, msStaff).Members, 2, "it is there already")
	assert.Len(t, snapshotUserGroups(t, m, msListed), 1, "it is there already")

	m.OnRemoveUserFromGroup(msListed, msStaff)
	assert.Equal(t, []string{"CN=PC1,OU=Computers,DC=x"}, snapshotGroup(t, m, msStaff).Members)
	assert.Empty(t, snapshotUserGroups(t, m, msListed))

	m.OnDeleteComputer(msPC)
	assert.Empty(t, snapshotGroup(t, m, msStaff).Members)
}
