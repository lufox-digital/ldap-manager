package web

import (
	"fmt"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

func benchUserDN(i int) string  { return fmt.Sprintf("cn=user%d,ou=people,dc=example,dc=com", i) }
func benchGroupDN(i int) string { return fmt.Sprintf("cn=group%d,ou=groups,dc=example,dc=com", i) }

// benchDirectory has a group for every ten users and ten memberships for each user. The
// member list records the memberships of even users, memberOf those of odd
// ones. The groups form chains of 25, each nested in the next.
func benchDirectory(users int) *testLDAPClient {
	client := &testLDAPClient{}
	groups := users / 10
	members := make([][]string, groups)

	for i := range users {
		var memberOf []string

		for k := range 10 {
			group := (i + k*37) % groups
			if i%2 == 0 {
				members[group] = append(members[group], benchUserDN(i))
			} else {
				memberOf = append(memberOf, benchGroupDN(group))
			}
		}

		client.users = append(client.users, cachetest.NewUserWithDN(benchUserDN(i), fmt.Sprintf("user%d", i), fmt.Sprintf("u%d", i), true, memberOf))
	}

	for i := range groups {
		group := cachetest.NewGroupWithDN(benchGroupDN(i), fmt.Sprintf("group%d", i), members[i])
		if i%25 != 24 && i+1 < groups {
			group.MemberOf = []string{benchGroupDN(i + 1)}
		}

		client.groups = append(client.groups, group)
	}

	return client
}

// copyDirectory returns a client with slices of its own. NewSnapshot completes
// the memberships in the slices that it reads, so each snapshot needs a copy
// that still records them on one side only.
func copyDirectory(client *testLDAPClient) *testLDAPClient {
	return &testLDAPClient{users: append([]ldap.User(nil), client.users...), groups: append([]ldap.Group(nil), client.groups...)}
}

// BenchmarkMembership measures the snapshot and the views that read memberships
// at three sizes. Time that grows with the square of the size quadruples from one
// size to the next.
func BenchmarkMembership(b *testing.B) {
	app := &App{}

	for _, size := range []int{2500, 5000, 10000} {
		client := benchDirectory(size)

		dir, err := ldap_cache.NewSnapshot(copyDirectory(client))
		if err != nil {
			b.Fatal(err)
		}

		user, group := benchUserDN(1), benchGroupDN(0)
		allUsers, allGroups := dir.FindUsers(true), dir.FindGroups()

		for name, run := range map[string]func(){
			"snapshot": func() {
				_, _ = ldap_cache.NewSnapshot(copyDirectory(client))
			},
			"user page":     func() { app.buildUserDrawerVM(dir, user, "") },
			"group page":    func() { app.buildGroupDrawerVM(dir, group, "") },
			"users filter":  func() { filterUsersByMemberOf(allUsers, group, dir) },
			"groups filter": func() { filterGroupsByMember(allGroups, user) },
			"groups sort":   func() { sortGroupsTable(append([]ldap.Group(nil), allGroups...), "members", "desc") },
			"group graph":   func() { _, _ = dir.BuildGraph(group, 3) },
			"list graph":    func() { dir.BuildListGraph(groupsListGraphMembers(dir, allGroups[:len(allGroups)/10])) },
			"export":        func() { benchExportMemberOf(dir, allUsers) },
			"remove hook":   func() { dir.OnRemoveUserFromGroup("cn=nobody", group) },
		} {
			b.Run(fmt.Sprintf("%s/users=%d", name, size), func(b *testing.B) {
				for b.Loop() {
					run()
				}
			})
		}
	}
}

func benchExportMemberOf(dir *ldap_cache.Manager, users []ldap.User) {
	memberOf := visibleGroupsOf(dir)
	for i := range users {
		memberOf(users[i].DN(), users[i].Groups)
	}
}
