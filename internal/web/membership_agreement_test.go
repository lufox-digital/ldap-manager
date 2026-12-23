package web

import (
	"encoding/json"
	"net/http"
	"net/url"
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
	serveCacheAsViewerDirectory(app)

	return app, createAuthSession(t, app, store)
}

func agreementGet(t *testing.T, app *App, cookies []*http.Cookie, target string) string {
	t.Helper()

	status, body := getBody(t, app, target, cookies, nil)
	require.Equal(t, http.StatusOK, status, target)

	return body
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

	t.Run("graph from both ends", func(t *testing.T) {
		dir := copyOfCache(app.ldapCache)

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
	})

	t.Run("choices of the forms", func(t *testing.T) {
		dir := copyOfCache(app.ldapCache)
		staff, ok := app.buildGroupDrawerVM(dir, agStaff, "")
		require.True(t, ok)
		assert.Empty(t, staff.UnassignedUsers)
		assert.Equal(t, []string{agTeam}, groupDNs(staff.ChildGroups))
		assert.NotContains(t, groupDNs(staff.AddableChildren), agTeam, "it is a child already")
		assert.NotContains(t, groupDNs(staff.AddableParents), agTeam, "that would close a cycle")

		team, ok := app.buildGroupDrawerVM(dir, agTeam, "")
		require.True(t, ok)
		assert.NotContains(t, groupDNs(team.AddableChildren), agStaff, "that would close a cycle")
	})
}
