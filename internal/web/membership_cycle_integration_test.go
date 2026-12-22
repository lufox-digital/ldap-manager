package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Crafted requests against a real directory. The hierarchy is
//
//	cyc-top ── member ──> cyc-mid ── member ──> cyc-leaf
//
// and cyc-free stands alone. Every route that writes a membership must refuse
// one that closes a cycle and still accept one that does not.
func TestIntegration_MembershipCyclesAreRejected(t *testing.T) {
	env := skipIfNoLDAP(t)
	seedLDAPData(t, env)

	l, err := goldap.DialURL(env.config.Server)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	require.NoError(t, l.Bind(env.adminDN, env.adminPass))

	dn := func(cn string) string { return "cn=" + cn + ",ou=groups," + env.baseDN }
	user := "cn=testuser1,ou=users," + env.baseDN
	top, mid, leaf, free := dn("cyc-top"), dn("cyc-mid"), dn("cyc-leaf"), dn("cyc-free")

	// groupOfNames needs a member, so every group also lists the user
	// cn=admin-user, which no assertion reads.
	filler := "cn=admin-user,ou=users," + env.baseDN
	reset := func(t *testing.T) {
		t.Helper()

		for group, member := range map[string]string{top: mid, mid: leaf, leaf: "", free: ""} {
			_ = l.Del(goldap.NewDelRequest(group, nil))

			members := []string{filler}
			if member != "" {
				members = append(members, member)
			}

			cn, _, _ := strings.Cut(strings.TrimPrefix(group, "cn="), ",")
			add := goldap.NewAddRequest(group, nil)
			add.Attribute("objectClass", []string{"groupOfNames", "top"})
			add.Attribute("cn", []string{cn})
			add.Attribute("member", members)
			require.NoError(t, l.Add(add))
		}
	}
	t.Cleanup(func() {
		for _, group := range []string{top, mid, leaf, free} {
			_ = l.Del(goldap.NewDelRequest(group, nil))
		}
	})

	lists := func(t *testing.T, group, member string) bool {
		t.Helper()

		res, err := l.Search(goldap.NewSearchRequest(group, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
			0, 0, false, "(member="+goldap.EscapeFilter(member)+")", []string{"1.1"}, nil))
		require.NoError(t, err)

		return len(res.Entries) == 1
	}

	groupPath := func(group string) string { return "/groups/" + url.PathEscape(group) }

	tests := []struct {
		name          string
		path          string
		form          url.Values
		group, member string // the membership the request asks for
		written       bool
	}{
		{"add-child: ancestor", groupPath(leaf), url.Values{"addchild": {top}}, leaf, top, false},
		{"add-child: direct parent", groupPath(mid), url.Values{"addchild": {top}}, mid, top, false},
		{"add-child: itself", groupPath(leaf), url.Values{"addchild": {leaf}}, leaf, leaf, false},
		{"add-child: itself, other spelling", groupPath(leaf), url.Values{"addchild": {strings.ToUpper(leaf)}}, leaf, leaf, false},
		{"add-child: ancestor, attribute type as OID", groupPath(leaf), url.Values{"addchild": {strings.Replace(top, "cn=", "2.5.4.3=", 1)}}, leaf, top, false},
		{"add-parent: descendant", groupPath(top), url.Values{"addparent": {leaf}}, leaf, top, false},
		{"add-parent: itself", groupPath(top), url.Values{"addparent": {top}}, top, top, false},
		{"add-user with a group DN", groupPath(leaf), url.Values{"adduser": {top}}, leaf, top, false},
		{"user route with a group DN", "/users/" + url.PathEscape(top), url.Values{"addgroup": {leaf}}, leaf, top, false},
		{"bulk add-to-group with a group DN", "/users/bulk?action=add-to-group", url.Values{"group_dn": {leaf}, "target_dn": {top}}, leaf, top, false},
		{"bulk add-members with a group DN", "/groups/bulk?action=add-members", url.Values{"user_dn": {top}, "target_dn": {leaf}}, leaf, top, false},

		{"add-child: unrelated group", groupPath(leaf), url.Values{"addchild": {free}}, leaf, free, true},
		{"add-child: second path down is no cycle", groupPath(top), url.Values{"addchild": {leaf}}, top, leaf, true},
		{"add-parent: unrelated group", groupPath(top), url.Values{"addparent": {free}}, free, top, true},
		{"add-user", groupPath(leaf), url.Values{"adduser": {user}}, leaf, user, true},
		{"user route", "/users/" + url.PathEscape(user), url.Values{"addgroup": {leaf}}, leaf, user, true},
		{"bulk add-to-group", "/users/bulk?action=add-to-group", url.Values{"group_dn": {leaf}, "target_dn": {user, free}}, leaf, user, true},
		{"bulk add-members", "/groups/bulk?action=add-members", url.Values{"user_dn": {user}, "target_dn": {leaf, top}}, leaf, user, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reset(t)

			app, store := setupLDAPTestApp(t, env)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tt.path, strings.NewReader(tt.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range createLDAPAuthSession(t, env, store) {
				req.AddCookie(c)
			}

			resp, err := app.fiber.Test(req)
			require.NoError(t, err)
			_ = resp.Body.Close()
			require.Equal(t, http.StatusSeeOther, resp.StatusCode)

			assert.Equal(t, tt.written, lists(t, tt.group, tt.member))
		})
	}

	t.Run("a bulk add adds the rest and says why one entry was refused", func(t *testing.T) {
		reset(t)

		app, store := setupLDAPTestApp(t, env)
		cookies := createLDAPAuthSession(t, env, store)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/users/bulk?action=add-to-group",
			strings.NewReader(url.Values{"group_dn": {leaf}, "target_dn": {user, top}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range cookies {
			req.AddCookie(c)
		}

		resp, err := app.fiber.Test(req)
		require.NoError(t, err)
		_ = resp.Body.Close()

		assert.True(t, lists(t, leaf, user))
		assert.False(t, lists(t, leaf, top))
		assert.Contains(t, readBody(t, makeLDAPAuthRequest(t, app, "/users", cookies)), "member of itself")
	})

	t.Run("the check reads the directory, not the snapshot", func(t *testing.T) {
		reset(t)

		app, store := setupLDAPTestApp(t, env)
		cookies := createLDAPAuthSession(t, env, store)
		resp := makeLDAPAuthRequest(t, app, "/groups", cookies) // loads the snapshot
		_ = resp.Body.Close()

		// Someone else nests cyc-leaf's hierarchy below cyc-free meanwhile.
		nest := goldap.NewModifyRequest(free, nil)
		nest.Add("member", []string{top})
		require.NoError(t, l.Modify(nest))

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, groupPath(leaf),
			strings.NewReader(url.Values{"addchild": {free}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		for _, c := range cookies {
			req.AddCookie(c)
		}

		resp, err := app.fiber.Test(req)
		require.NoError(t, err)
		body := readBody(t, resp)

		assert.False(t, lists(t, leaf, free))
		assert.Contains(t, body, "member of itself", "the drawer says why")
	})
}
