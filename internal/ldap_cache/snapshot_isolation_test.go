package ldap_cache

import (
	"fmt"
	"sync"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
)

// A reader that took an entry from the cache keeps what it read: the
// membership hooks build new slices instead of shifting the shared
// backing arrays. Otherwise a handler rendering a member list races with
// a removal in another request.
func TestMembershipHooks_LeaveEarlierSnapshotsUnchanged(t *testing.T) {
	const (
		userA, userB, userC = "cn=a,dc=x", "cn=b,dc=x", "cn=c,dc=x"
		groupDN, otherGroup = "cn=g,dc=x", "cn=h,dc=x"
		computerDN          = "cn=pc,dc=x"
	)

	seed := func() *Manager {
		m := New(nil)
		m.Users.setAll([]ldap.User{{Object: ldap.NewObject("a", userA), Groups: []string{groupDN, otherGroup}}})
		m.Groups.setAll([]ldap.Group{
			{Object: ldap.NewObject("g", groupDN), Members: []string{userA, userB, userC, computerDN}},
			{Object: ldap.NewObject("h", otherGroup), MemberOf: []string{groupDN, "cn=k,dc=x"}},
		})
		m.Computers.setAll([]ldap.Computer{{Object: ldap.NewObject("pc", computerDN), Groups: []string{groupDN, otherGroup}}})

		return m
	}

	hooks := map[string]func(m *Manager){
		"OnRemoveUserFromGroup":               func(m *Manager) { m.OnRemoveUserFromGroup(userA, groupDN) },
		"OnDeleteUser":                        func(m *Manager) { m.OnDeleteUser(userA) },
		"OnDeleteGroup":                       func(m *Manager) { m.OnDeleteGroup(groupDN) },
		"OnDeleteComputer":                    func(m *Manager) { m.OnDeleteComputer(computerDN) },
		"OnRemoveUserFromGroup, nested group": func(m *Manager) { m.OnRemoveUserFromGroup(otherGroup, groupDN) },
	}

	for name, hook := range hooks {
		t.Run(name, func(t *testing.T) {
			m := seed()
			group, _ := m.Groups.FindByDN(groupDN)
			user, _ := m.Users.FindByDN(userA)
			computer, _ := m.Computers.FindByDN(computerDN)
			nested, _ := m.Groups.FindByDN(otherGroup)

			hook(m)

			assert.Equal(t, []string{userA, userB, userC, computerDN}, group.Members, "group members read before the hook")
			assert.Equal(t, []string{groupDN, otherGroup}, user.Groups, "user groups read before the hook")
			assert.Equal(t, []string{groupDN, otherGroup}, computer.Groups, "computer groups read before the hook")
			assert.Equal(t, []string{groupDN, "cn=k,dc=x"}, nested.MemberOf, "nested group memberOf read before the hook")
		})
	}
}

// Readers range over member lists they took from the cache while removal
// hooks run. Under go test -race an in-place removal reports the race.
func TestMembershipHooks_ConcurrentReaders(t *testing.T) {
	const groupDN = "cn=g,dc=x"

	members := make([]string, 0, 50)
	for i := range 50 {
		members = append(members, fmt.Sprintf("cn=u%d,dc=x", i))
	}

	m := New(nil)
	m.Groups.setAll([]ldap.Group{{Object: ldap.NewObject("g", groupDN), Members: members}})

	var wg sync.WaitGroup

	wg.Go(func() {
		for range 50 {
			g, _ := m.Groups.FindByDN(groupDN)
			for _, member := range g.Members {
				_ = len(member)
			}
		}
	})

	wg.Go(func() {
		for i := range 40 {
			m.OnRemoveUserFromGroup(fmt.Sprintf("cn=u%d,dc=x", i), groupDN)
		}
	})

	wg.Wait()

	g, _ := m.Groups.FindByDN(groupDN)
	assert.Len(t, g.Members, 10)
}
