package web

import (
	"net/http"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedLoginEdgeCases adds a group whose member is the directory's root account,
// which has no entry, and a user who renamed the own entry to "zz-listed", a
// name that no user has. Some directories let users do that to themselves; the
// administrator does it here, because OpenLDAP does not.
func seedLoginEdgeCases(t *testing.T, env *ldapIntegrationEnv, rootGroup string) {
	t.Helper()

	l, err := goldap.DialURL(env.config.Server)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	require.NoError(t, l.Bind(env.adminDN, env.adminPass))

	group := goldap.NewAddRequest(rootGroup, nil)
	group.Attribute("objectClass", []string{"groupOfNames", "top"})
	group.Attribute("cn", []string{"login-root"})
	group.Attribute("member", []string{env.adminDN})
	require.NoError(t, l.Add(group))

	user := goldap.NewAddRequest("cn=zz-original,"+env.baseDN, nil)
	user.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
	user.Attribute("cn", []string{"zz-original"})
	user.Attribute("sn", []string{"Original"})
	user.Attribute("uid", []string{"zz-original"})
	user.Attribute("userPassword", []string{"renamedpass"}) // pragma: allowlist secret
	require.NoError(t, l.Add(user))
	require.NoError(t, l.ModifyDN(goldap.NewModifyDNRequest("cn=zz-original,"+env.baseDN, "cn=zz-listed", true, "")))

	t.Cleanup(func() {
		_ = l.Del(goldap.NewDelRequest(rootGroup, nil))
		_ = l.Del(goldap.NewDelRequest("cn=zz-listed,"+env.baseDN, nil))
	})
}

// The login form against a real directory: every way authenticateUser accepts
// credentials is held to the restriction.
func TestIntegration_LoginRestriction(t *testing.T) {
	env := skipIfNoLDAP(t)
	seedLDAPData(t, env)

	developers := "cn=developers,ou=groups," + env.baseDN
	admins := "cn=admins,ou=groups," + env.baseDN

	rootGroup := "cn=login-root,ou=groups," + env.baseDN
	seedLoginEdgeCases(t, env, rootGroup)

	const (
		notPermitted = "Your account is not permitted to use LDAP Manager."
		notChecked   = "could not be checked"
	)

	tests := []struct {
		name               string
		users, groups      []string
		username, password string
		noServiceAccount   bool
		refusal            string // empty: signed in
	}{
		{name: "no restriction", username: "testuser2", password: "password2"},
		{name: "listed user", users: []string{"testuser2"}, username: "testuser2", password: "password2"},
		{name: "user not listed", users: []string{"testuser1"}, username: "testuser2", password: "password2", refusal: notPermitted},
		{name: "group member", groups: []string{developers}, username: "testuser2", password: "password2"},
		{name: "not a group member", groups: []string{admins}, username: "testuser2", password: "password2", refusal: notPermitted},
		{name: "second group", groups: []string{admins, developers}, username: "testuser2", password: "password2"},
		{name: "missing group", groups: []string{"cn=gone,ou=groups," + env.baseDN}, username: "testuser2", password: "password2", refusal: notChecked},
		{name: "wrong password of a listed user", users: []string{"testuser2"}, username: "testuser2", password: "wrong", refusal: "Invalid username or password."},
		{name: "direct bind, not listed", users: []string{"testuser2"}, username: "admin", password: env.adminPass, refusal: notPermitted},
		{name: "direct bind, not in the group", groups: []string{developers}, username: "admin", password: env.adminPass, refusal: notPermitted},
		{name: "direct bind, listed, no user entry", users: []string{"admin"}, username: "admin", password: env.adminPass, refusal: notPermitted},
		{name: "direct bind, group member", groups: []string{rootGroup}, username: "admin", password: env.adminPass},
		{name: "renamed entry with a listed name", users: []string{"zz-listed"}, username: "zz-listed", password: "renamedpass", refusal: notPermitted},
		{name: "renamed entry, no service account", users: []string{"zz-listed"}, username: "zz-listed", password: "renamedpass", noServiceAccount: true, refusal: notPermitted},
		{name: "no service account, not listed", users: []string{"testuser2"}, username: "admin", password: env.adminPass, noServiceAccount: true, refusal: notPermitted},
		{name: "no service account, listed, no user entry", users: []string{"admin"}, username: "admin", password: env.adminPass, noServiceAccount: true, refusal: notPermitted},
		{name: "no service account, group member", groups: []string{rootGroup}, username: "admin", password: env.adminPass, noServiceAccount: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, _ := setupLDAPTestApp(t, env)
			app.loginAccess = newLoginAccess(tt.users, tt.groups)

			if tt.noServiceAccount {
				app.ldapReadonly, app.ldapCache = nil, nil
			}

			body, cookies, status := postLogin(t, app, tt.username, tt.password)

			if tt.refusal != "" {
				want := http.StatusOK
				if tt.refusal == notChecked {
					want = http.StatusServiceUnavailable
				}

				assert.Equal(t, want, status)
				assert.Contains(t, body, tt.refusal)

				_, location := getWith(t, app, "/users", cookies)
				assert.Equal(t, "/login", location, "a refused login leaves no usable session")

				return
			}

			require.Equal(t, http.StatusSeeOther, status, body)

			status, _ = getWith(t, app, "/users", cookies)
			assert.Equal(t, http.StatusOK, status)
		})
	}
}

// A user removed from the group in the directory loses the open session.
func TestIntegration_LoginRestriction_RemovedFromGroup(t *testing.T) {
	env := skipIfNoLDAP(t)
	seedLDAPData(t, env)

	l, err := goldap.DialURL(env.config.Server)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	require.NoError(t, l.Bind(env.adminDN, env.adminPass))

	groupDN := "cn=login-restriction,ou=groups," + env.baseDN
	member := "cn=testuser1,ou=users," + env.baseDN
	add := goldap.NewAddRequest(groupDN, nil)
	add.Attribute("objectClass", []string{"groupOfNames", "top"})
	add.Attribute("cn", []string{"login-restriction"})
	add.Attribute("member", []string{member, env.adminDN})
	require.NoError(t, l.Add(add))
	t.Cleanup(func() { _ = l.Del(goldap.NewDelRequest(groupDN, nil)) })

	app, _ := setupLDAPTestApp(t, env)
	app.loginAccess = newLoginAccess(nil, []string{groupDN})

	_, cookies, status := postLogin(t, app, "testuser1", "password1")
	require.Equal(t, http.StatusSeeOther, status)

	status, _ = getWith(t, app, "/users", cookies)
	require.Equal(t, http.StatusOK, status)

	remove := goldap.NewModifyRequest(groupDN, nil)
	remove.Delete("member", []string{member})
	require.NoError(t, l.Modify(remove))
	expireVerdicts(app)

	_, location := getWith(t, app, "/users", cookies)
	assert.Equal(t, "/login", location)
}
