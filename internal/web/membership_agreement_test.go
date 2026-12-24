package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

const (
	agStaff = "cn=staff,ou=groups,dc=x"
	agTeam  = "cn=team,ou=groups,dc=x"  // nested in staff; only its memberOf says so
	agSmall = "cn=small,ou=groups,dc=x" // one member on its list
	agAlice = "cn=alice,ou=people,dc=x" // only the list of staff names her
	agBob   = "cn=bob,ou=people,dc=x"   // only his memberOf names staff
	agPC    = "cn=pc1,ou=pcs,dc=x"      // only its memberOf names staff
)

// agreementApp serves a directory in which each membership of staff is recorded
// on one side only.
func agreementApp(t *testing.T) (*App, []*http.Cookie) {
	t.Helper()

	staff := cachetest.NewGroupWithDN(agStaff, "staff", []string{agAlice})
	team := cachetest.NewGroupWithDN(agTeam, "team", nil)
	team.MemberOf = []string{agStaff}

	snapshot, err := ldap_cache.NewSnapshot(&testLDAPClient{
		users: []ldap.User{
			cachetest.NewUserWithDN(agAlice, "alice", "alice", true, nil),
			cachetest.NewUserWithDN(agBob, "bob", "bob", true, []string{agStaff}),
		},
		groups:    []ldap.Group{cachetest.NewGroupWithDN(agSmall, "small", []string{agAlice, agBob}), staff, team},
		computers: []ldap.Computer{cachetest.NewComputerWithDN(agPC, "pc1", "pc1$", true, []string{agStaff})},
	})
	require.NoError(t, err)

	app, store := setupFullTestApp(t)
	app.ldapCache = snapshot
	app.viewerDirs = nil
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) { return snapshot, nil }

	return app, createAuthSession(t, app, store)
}

func agreementGet(t *testing.T, app *App, cookies []*http.Cookie, target string) string {
	t.Helper()

	status, body := getBody(t, app, target, cookies, nil)
	require.Equal(t, http.StatusOK, status, target)

	return body
}

// graphsAgree checks that the graph of the group and the graphs of its members
// draw the same memberships.
func graphsAgree(t *testing.T, dir *ldap_cache.Manager) {
	t.Helper()

	fromGroup, err := dir.BuildGraph(agStaff, 1)
	require.NoError(t, err)

	for _, member := range []string{agAlice, agBob, agPC, agTeam} {
		edge := ldap_cache.Edge{Source: member, Target: agStaff, Kind: ldap_cache.EdgeMemberOf}
		assert.Contains(t, fromGroup.Edges, edge, "from the group")

		fromMember, err := dir.BuildGraph(member, 1)
		require.NoError(t, err)
		assert.Contains(t, fromMember.Edges, edge, "from the member")
	}

	for _, node := range fromGroup.Nodes {
		if node.DN == agStaff {
			require.NotNil(t, node.MemberCount)
			assert.Equal(t, 4, *node.MemberCount)
		}
	}

	users, computers := groupsListGraphMembers(dir, dir.FindGroups())
	assert.Len(t, users, 2)
	assert.Len(t, computers, 1)
}

// Every page, filter, count and graph gives the same answer about a membership,
// whichever of the two records holds it.
func TestMembership_EveryViewAgrees(t *testing.T) {
	app, cookies := agreementApp(t)
	get := func(target string) string { return agreementGet(t, app, cookies, target) }

	t.Run("group page", func(t *testing.T) {
		body := get("/groups/" + url.PathEscape(agStaff))
		has(t, body, "4 members: 2 users, 1 computer, 1 group")
		has(t, body, "Users · 2")
		has(t, body, "Child groups · 1")
		has(t, body, `title="`+agBob+`"`)
	})

	t.Run("pages of the members", func(t *testing.T) {
		for _, page := range []string{"/users/" + url.PathEscape(agAlice), "/users/" + url.PathEscape(agBob), "/computers/" + url.PathEscape(agPC), "/groups/" + url.PathEscape(agTeam)} {
			has(t, get(page), `title="`+agStaff+`"`, page)
		}
	})

	t.Run("filters", func(t *testing.T) {
		users := get("/users?memberOf=" + url.QueryEscape(agStaff))
		has(t, users, "View alice")
		has(t, users, "View bob")

		for _, member := range []string{agAlice, agBob, agPC, agTeam} {
			has(t, get("/groups?member="+url.QueryEscape(member)), "View staff", member)
		}
	})

	t.Run("counts and sort", func(t *testing.T) {
		has(t, get("/groups"), `title="4 members"`)

		table := get("/groups?view=table&sort=members&dir=desc")
		assert.Less(t, strings.Index(table, agStaff), strings.Index(table, agSmall), "four members sort before two")

		var rows []struct {
			DN          string   `json:"dn"`
			MemberCount int      `json:"memberCount"`
			MemberOf    []string `json:"memberOf"`
		}

		require.NoError(t, json.Unmarshal([]byte(get("/export/groups.json")), &rows))
		require.Len(t, rows, 3)

		for _, row := range rows {
			switch row.DN {
			case agStaff:
				assert.Equal(t, 4, row.MemberCount)
			case agTeam:
				assert.Equal(t, []string{agStaff}, row.MemberOf)
			}
		}
	})

	t.Run("graph from both ends", func(t *testing.T) { graphsAgree(t, app.ldapCache) })

	t.Run("choices of the forms", func(t *testing.T) {
		dir := app.ldapCache
		staff, ok := app.buildGroupDrawerVM(dir, agStaff, "")
		require.True(t, ok)
		require.Len(t, staff.UnassignedUsers, 1, "the member that the list does not name can be added to it")
		assert.Equal(t, agBob, staff.UnassignedUsers[0].DN())
		assert.Equal(t, []string{agTeam}, groupDNs(staff.ChildGroups))
		assert.Contains(t, groupDNs(staff.AddableChildren), agTeam, "the same for a child group")
		assert.NotContains(t, groupDNs(staff.AddableParents), agTeam, "that would close a cycle")

		team, ok := app.buildGroupDrawerVM(dir, agTeam, "")
		require.True(t, ok)
		assert.NotContains(t, groupDNs(team.AddableChildren), agStaff, "that would close a cycle")
		assert.Contains(t, groupDNs(team.AddableParents), agStaff)

		alice, ok := app.buildUserDrawerVM(dir, agAlice, "")
		require.True(t, ok)
		assert.NotContains(t, groupDNs(alice.UnassignedGroups), agStaff)

		bob, ok := app.buildUserDrawerVM(dir, agBob, "")
		require.True(t, ok)
		assert.Contains(t, groupDNs(bob.UnassignedGroups), agStaff)
	})

	// The directory refuses to remove a value that the member list does not
	// hold, so the pages offer no button for it and say why.
	t.Run("memberships that only memberOf records", func(t *testing.T) {
		const mark, note = "not on the member list</span>", "Not on the member list: "

		group := get("/groups/" + url.PathEscape(agStaff))
		has(t, group, `name="removeuser" value="`+agAlice+`"`)
		lacks(t, group, `name="removeuser" value="`+agBob+`"`)
		lacks(t, group, `name="removechild" value="`+agTeam+`"`)
		assert.Equal(t, 2, strings.Count(group, mark), "bob and team")
		assert.Equal(t, 2, strings.Count(group, note), "one note for each list")

		bob := get("/users/" + url.PathEscape(agBob))
		has(t, bob, `name="removegroup" value="`+agSmall+`"`)
		lacks(t, bob, `name="removegroup" value="`+agStaff+`"`)
		assert.Equal(t, 1, strings.Count(bob, mark))

		alice := get("/users/" + url.PathEscape(agAlice))
		has(t, alice, `name="removegroup" value="`+agStaff+`"`)
		lacks(t, alice, note)

		team := get("/groups/" + url.PathEscape(agTeam))
		lacks(t, team, `name="removeparent" value="`+agStaff+`"`)
		assert.Equal(t, 1, strings.Count(team, mark))

		computer := get("/computers/" + url.PathEscape(agPC))
		has(t, computer, mark)

		// Each page says what holds there: who the member is, and what its own
		// forms can do. The computer page has none.
		has(t, group, "recorded only on the user&#39;s own entry (memberOf), not on the member list of this group")
		has(t, group, "recorded only on the child group&#39;s own entry (memberOf), not on the member list of this group")
		has(t, team, "recorded only on this group&#39;s own entry (memberOf), not on the member list of the parent group")
		has(t, bob, "recorded only on this user&#39;s own entry (memberOf), not on the member list of the group")
		has(t, computer, "recorded only on this computer&#39;s own entry (memberOf), not on the member list of the group")

		for _, page := range []string{group, team, bob} {
			has(t, page, "It cannot be removed here.")
			has(t, page, "add it with the form above")
			has(t, page, "can come back after adding and removing it")
		}

		lacks(t, computer, "removed here")
		lacks(t, computer, "form above")
		has(t, computer, "stays until it is corrected in the directory")

		// Every mark describes the link beside it.
		for _, page := range []string{group, team, bob, computer} {
			described := regexp.MustCompile(`aria-describedby="(unlisted-[a-z]+-\d+)"`).FindAllStringSubmatch(page, -1)
			assert.Len(t, described, strings.Count(page, mark))

			for _, match := range described {
				assert.Equal(t, 1, strings.Count(page, ` id="`+match[1]+`"`), match[1])
			}
		}
	})
}

// In a group with more users than the page lists, the marked ones come first,
// and the explanation stands below the list. The user page previews groups the
// same way.
func TestMembership_MarkedOnesComeFirst(t *testing.T) {
	const last = "cn=zoe,ou=people,dc=x"

	users := []ldap.User{cachetest.NewUserWithDN(last, "zoe", "zoe", true, []string{agStaff})}
	groups := make([]ldap.Group, 0, 31)
	listed := make([]string, 0, 30)

	for i := range 30 {
		dn := fmt.Sprintf("cn=u%02d,ou=people,dc=x", i)
		users = append(users, cachetest.NewUserWithDN(dn, fmt.Sprintf("u%02d", i), "u", true, nil))
		listed = append(listed, dn)
		groups = append(groups, cachetest.NewGroupWithDN(fmt.Sprintf("cn=g%02d,ou=groups,dc=x", i), fmt.Sprintf("g%02d", i), []string{last}))
	}

	groups = append(groups, cachetest.NewGroupWithDN(agStaff, "staff", listed))

	snapshot, err := ldap_cache.NewSnapshot(&testLDAPClient{users: users, groups: groups})
	require.NoError(t, err)

	app, store := setupFullTestApp(t)
	app.viewerDirs = nil
	app.directoryLoader = func(string, string) (*ldap_cache.Manager, error) { return snapshot, nil }
	cookies := createAuthSession(t, app, store)

	group := agreementGet(t, app, cookies, "/groups/"+url.PathEscape(agStaff))
	has(t, group, "Users · 31")
	has(t, group, `href="/users/`+url.PathEscape(last)+`"`, "listed before the cut")
	has(t, group, "Not on the member list: ")

	vm, ok := app.buildUserDrawerVM(snapshot, last, "")
	require.True(t, ok)
	assert.Equal(t, agStaff, vm.User.Groups[0].DN())
	assert.Equal(t, "cn=g00,ou=groups,dc=x", vm.User.Groups[1].DN(), "the others stay in order")
}
