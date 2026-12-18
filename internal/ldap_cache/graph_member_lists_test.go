package ldap_cache

import (
	"slices"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
)

// Fixture DNs shaped like the development directory (dev/seed.ldif): OpenLDAP
// without the memberof overlay, so entries carry no memberOf values and only
// the groups' member lists record the memberships.
const (
	mlJdoeDN       = "uid=jdoe,ou=People,dc=example,dc=local"
	mlAdminDN      = "uid=admin,ou=People,dc=example,dc=local"
	mlWs01DN       = "cn=ws01,ou=Computers,dc=example,dc=local"
	mlDevelopersDN = "cn=developers,ou=Groups,dc=example,dc=local"
	mlAdminsDN     = "cn=admins,ou=Groups,dc=example,dc=local"
	mlPeopleOU     = "ou=People,dc=example,dc=local"
	mlComputersOU  = "ou=Computers,dc=example,dc=local"
)

// memberListFixture seeds a cache in which only the groups' member lists name
// the memberships. withMemberOf additionally fills the entries' memberOf
// values, as Active Directory does, so both sources record every membership.
func memberListFixture(t *testing.T, withMemberOf bool) *Manager {
	t.Helper()

	memberOf := func(dns ...string) []string {
		if !withMemberOf {
			return nil
		}

		return dns
	}

	m := New(&mockLDAPClient{})
	m.Users.setAll([]ldap.User{
		newUserWithDN(mlJdoeDN, "John Doe", "jdoe", true, memberOf(mlDevelopersDN)),
		newUserWithDN(mlAdminDN, "LDAP Admin", "admin", true, memberOf(mlDevelopersDN, mlAdminsDN)),
	})
	m.Groups.setAll([]ldap.Group{
		newGroupWithDN(mlDevelopersDN, "developers", []string{mlAdminDN, mlJdoeDN, mlWs01DN}),
		newGroupWithDN(mlAdminsDN, "admins", []string{mlAdminDN}),
	})
	m.Computers.setAll([]ldap.Computer{
		newComputerWithDN(mlWs01DN, "ws01", "ws01$", true, memberOf(mlDevelopersDN)),
	})

	return m
}

func hasMemberOfEdge(data *GraphData, source, target string) bool {
	return hasEdge(data, Edge{Source: source, Target: target, Kind: EdgeMemberOf})
}

func nodeRing(data *GraphData, dn string) (int, bool) {
	for _, n := range data.Nodes {
		if n.DN == dn {
			return n.Ring, true
		}
	}

	return 0, false
}

func assertNoDuplicateEdges(t *testing.T, data *GraphData) {
	t.Helper()

	seen := map[Edge]bool{}
	for _, e := range data.Edges {
		if seen[e] {
			t.Errorf("duplicate edge %+v", e)
		}

		seen[e] = true
	}
}

func TestBuildGraph_UserFocus_GroupsFromMemberLists(t *testing.T) {
	m := memberListFixture(t, false)

	data, err := m.BuildGraph(mlJdoeDN, 1)
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}

	if ring, ok := nodeRing(data, mlDevelopersDN); !ok || ring != 1 {
		t.Errorf("developers: ring %d, present %v; want ring 1", ring, ok)
	}

	if !hasMemberOfEdge(data, mlJdoeDN, mlDevelopersDN) {
		t.Errorf("missing memberOf edge jdoe → developers; edges: %+v", data.Edges)
	}

	if _, ok := nodeRing(data, mlAdminsDN); ok {
		t.Errorf("admins does not name jdoe and must not appear")
	}
}

func TestBuildGraph_ComputerFocus_GroupsFromMemberLists(t *testing.T) {
	m := memberListFixture(t, false)

	data, err := m.BuildGraph(mlWs01DN, 1)
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}

	if ring, ok := nodeRing(data, mlDevelopersDN); !ok || ring != 1 {
		t.Errorf("developers: ring %d, present %v; want ring 1", ring, ok)
	}

	if !hasMemberOfEdge(data, mlWs01DN, mlDevelopersDN) {
		t.Errorf("missing memberOf edge ws01 → developers; edges: %+v", data.Edges)
	}
}

// The ring expansion reaches users and computers from an OU focus and adds
// their groups one ring further out.
func TestBuildGraph_RingExpansion_GroupsFromMemberLists(t *testing.T) {
	tests := []struct {
		name, focus, member string
		groups              []string
	}{
		{"user", mlPeopleOU, mlAdminDN, []string{mlDevelopersDN, mlAdminsDN}},
		{"computer", mlComputersOU, mlWs01DN, []string{mlDevelopersDN}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := memberListFixture(t, false)

			data, err := m.BuildGraph(tc.focus, 2)
			if err != nil {
				t.Fatalf("BuildGraph: %v", err)
			}

			for _, groupDN := range tc.groups {
				if ring, ok := nodeRing(data, groupDN); !ok || ring != 2 {
					t.Errorf("%s: ring %d, present %v; want ring 2", groupDN, ring, ok)
				}

				if !hasMemberOfEdge(data, tc.member, groupDN) {
					t.Errorf("missing memberOf edge %s → %s; edges: %+v", tc.member, groupDN, data.Edges)
				}
			}
		})
	}
}

func TestBuildListGraph_GroupsFromMemberLists(t *testing.T) {
	m := memberListFixture(t, false)

	jdoe, _ := m.Users.FindByDN(mlJdoeDN)
	ws01, _ := m.Computers.FindByDN(mlWs01DN)

	data := m.BuildListGraph([]ldap.User{*jdoe}, []ldap.Computer{*ws01})

	if ring, ok := nodeRing(data, mlDevelopersDN); !ok || ring != 1 {
		t.Errorf("developers: ring %d, present %v; want ring 1", ring, ok)
	}

	for _, member := range []string{mlJdoeDN, mlWs01DN} {
		if !hasMemberOfEdge(data, member, mlDevelopersDN) {
			t.Errorf("missing memberOf edge %s → developers; edges: %+v", member, data.Edges)
		}
	}
}

// Where memberOf and the member lists both record a membership, as on Active
// Directory, the graph draws it once.
func TestBuildGraph_BothSources_NoDuplicateEdges(t *testing.T) {
	for _, focus := range []string{mlJdoeDN, mlAdminDN, mlWs01DN, mlDevelopersDN, mlPeopleOU, mlComputersOU} {
		t.Run(focus, func(t *testing.T) {
			m := memberListFixture(t, true)

			data, err := m.BuildGraph(focus, 3)
			if err != nil {
				t.Fatalf("BuildGraph: %v", err)
			}

			assertNoDuplicateEdges(t, data)
		})
	}

	t.Run("list", func(t *testing.T) {
		m := memberListFixture(t, true)

		data := m.BuildListGraph(m.Users.Get(), m.Computers.Get())

		assertNoDuplicateEdges(t, data)

		if got := len(data.Edges); got != 4 {
			t.Errorf("edge count: got %d, want 4 (jdoe, admin ×2, ws01): %+v", got, data.Edges)
		}
	})
}

// Active Directory returns the member list of a group above its MaxValRange
// limit only in ranged parts, which leave Members empty; memberOf still
// names the group, so the graph keeps it.
func TestBuildGraph_MemberOfOnlyGroupKept(t *testing.T) {
	const bigDN = "cn=everyone,ou=Groups,dc=example,dc=local"

	m := New(&mockLDAPClient{})
	m.Users.setAll([]ldap.User{newUserWithDN(mlJdoeDN, "John Doe", "jdoe", true, []string{bigDN})})
	m.Groups.setAll([]ldap.Group{newGroupWithDN(bigDN, "everyone", nil)})
	m.Computers.setAll([]ldap.Computer{newComputerWithDN(mlWs01DN, "ws01", "ws01$", true, []string{bigDN})})

	for _, focus := range []string{mlJdoeDN, mlWs01DN} {
		data, err := m.BuildGraph(focus, 1)
		if err != nil {
			t.Fatalf("BuildGraph(%s): %v", focus, err)
		}

		if !hasMemberOfEdge(data, focus, bigDN) {
			t.Errorf("%s: missing memberOf edge to %s; edges: %+v", focus, bigDN, data.Edges)
		}
	}
}

func TestMemberGroupDNs(t *testing.T) {
	groups := []ldap.Group{
		newGroupWithDN(mlDevelopersDN, "developers", []string{mlJdoeDN}),
		newGroupWithDN(mlAdminsDN, "admins", []string{mlAdminDN}),
		newGroupWithDN("cn=ops,ou=Groups,dc=example,dc=local", "ops", []string{mlJdoeDN}),
	}

	got := MemberGroupDNs(mlJdoeDN, []string{"cn=everyone,ou=Groups,dc=example,dc=local", mlDevelopersDN}, groups)
	want := []string{
		"cn=everyone,ou=Groups,dc=example,dc=local",
		mlDevelopersDN,
		"cn=ops,ou=Groups,dc=example,dc=local",
	}

	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %v, want %v (memberOf first, then member lists, each once)", got, want)

			break
		}
	}

	if got := MemberGroupDNs(mlWs01DN, nil, groups); len(got) != 0 {
		t.Errorf("entry named nowhere: got %v, want none", got)
	}
}

// TestMemberGroupLookup pins that the indexed lookup answers exactly what
// MemberGroupDNs answers, in the same order, for every kind of entry.
func TestMemberGroupLookup(t *testing.T) {
	groups := []ldap.Group{
		newGroupWithDN(mlDevelopersDN, "developers", []string{mlJdoeDN}),
		newGroupWithDN(mlAdminsDN, "admins", []string{mlAdminDN, mlJdoeDN}),
		newGroupWithDN("cn=ops,ou=Groups,dc=example,dc=local", "ops", []string{mlJdoeDN}),
	}
	lookup := NewMemberGroupLookup(groups)

	for _, tc := range []struct {
		dn       string
		memberOf []string
	}{
		{dn: mlJdoeDN, memberOf: []string{"cn=everyone,ou=Groups,dc=example,dc=local", mlDevelopersDN}},
		{dn: mlAdminDN},
		{dn: mlWs01DN},
		{dn: mlWs01DN, memberOf: []string{mlAdminsDN}},
	} {
		want := MemberGroupDNs(tc.dn, tc.memberOf, groups)
		got := lookup.GroupDNs(tc.dn, tc.memberOf)

		if !slices.Equal(got, want) {
			t.Errorf("%s: lookup gave %v, MemberGroupDNs gave %v", tc.dn, got, want)
		}
	}
}
