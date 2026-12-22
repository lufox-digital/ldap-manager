//go:build integration

package web

// The unlock against a real OpenLDAP with the ppolicy overlay, through the
// handler and the library, with the signed-in user's own bind.
//
// Directory rules of this test, added on top of startPpolicyDirectory (which
// is started afresh, so no other test sees them):
//   - cn=helpdesk may write the lock stamp pwdAccountLockedTime,
//   - the service reader may write it too, so that a retry with the service
//     account would remove a lock the signed-in user was refused,
//   - cn=viewer, the user of the other tests, may only read it.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	helpdeskCN   = "helpdesk"
	helpdeskPass = "pw-helpdesk"
	adminsDN     = "cn=admins,ou=groups," + secBaseDN
	// hiddenAdminsDN is an admin group whose entry the helpdesk may see but
	// whose member list it may not read.
	hiddenAdminsDN = "cn=hiddenadmins,ou=groups," + secBaseDN
)

func lockStamp(t *testing.T, env *ldapIntegrationEnv, dn string) string {
	t.Helper()

	l := dialScope(t, env)
	require.NoError(t, l.Bind(secAdminDN, secAdminPass))

	res, err := l.Search(goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, 5, false,
		"(objectClass=*)", []string{"pwdAccountLockedTime", "pwdFailureTime"}, nil))
	require.NoError(t, err)
	require.Len(t, res.Entries, 1)

	return res.Entries[0].GetAttributeValue("pwdAccountLockedTime") + "|" +
		strings.Join(res.Entries[0].GetAttributeValues("pwdFailureTime"), ",")
}

func addUnlockUser(t *testing.T, l *goldap.Conn, cn string) {
	t.Helper()

	add := goldap.NewAddRequest(secUser(cn), nil)
	add.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
	add.Attribute("cn", []string{cn})
	add.Attribute("sn", []string{cn})
	add.Attribute("uid", []string{cn})
	add.Attribute("userPassword", []string{"pw-" + cn})
	require.NoError(t, l.Add(add))
	setOp(t, l, secUser(cn), "pwdPolicySubentry", secPolicyDNIT)
}

func TestUnlock_PpolicyIntegration(t *testing.T) {
	env := startPpolicyDirectory(t)

	cfg := dialScope(t, env)
	require.NoError(t, cfg.Bind("cn=admin,cn=config", "config123"))

	acl := goldap.NewModifyRequest("olcDatabase={1}mdb,cn=config", nil)
	acl.Add("olcAccess", []string{
		"{0}to attrs=pwdAccountLockedTime,pwdFailureTime by dn.exact=\"" + secUser(helpdeskCN) + "\" write" +
			" by dn.exact=\"" + secReaderDN + "\" write by * break",
		// The privileged-target check reads the admin group's member list with the
		// signed-in user's own bind. A user who may not read the list is refused,
		// unless an administrator, so the viewer and the helpdesk may read it here.
		"{1}to dn.exact=\"" + adminsDN + "\" attrs=member by dn.exact=\"" + secUser(helpdeskCN) + "\" read" +
			" by dn.exact=\"" + secViewerDN + "\" read by * break",
		"{2}to dn.exact=\"" + hiddenAdminsDN + "\" attrs=member by dn.exact=\"" + secAdminDN + "\" write by * none",
	})
	require.NoError(t, cfg.Modify(acl), "let the helpdesk write the lock stamp")

	root := dialScope(t, env)
	require.NoError(t, root.Bind(secAdminDN, secAdminPass))

	group := goldap.NewAddRequest("ou=groups,"+secBaseDN, nil)
	group.Attribute("objectClass", []string{"organizationalUnit", "top"})
	group.Attribute("ou", []string{"groups"})
	require.NoError(t, root.Add(group))

	for _, cn := range []string{helpdeskCN, "lockedplain", "lockedrefused", "lockedperm", "lockedadmin"} {
		addUnlockUser(t, root, cn)
	}

	admins := goldap.NewAddRequest(adminsDN, nil)
	admins.Attribute("objectClass", []string{"groupOfNames", "top"})
	admins.Attribute("cn", []string{"admins"})
	admins.Attribute("member", []string{secUser("lockedadmin")})
	require.NoError(t, root.Add(admins))

	hidden := goldap.NewAddRequest(hiddenAdminsDN, nil)
	hidden.Attribute("objectClass", []string{"groupOfNames", "top"})
	hidden.Attribute("cn", []string{"hiddenadmins"})
	hidden.Attribute("member", []string{secUser("lockedadmin")})
	require.NoError(t, root.Add(hidden))

	stamp := time.Now().UTC().Add(-time.Minute).Format("20060102150405Z")
	for _, cn := range []string{"lockedplain", "lockedrefused", "lockedadmin"} {
		setOp(t, root, secUser(cn), "pwdAccountLockedTime", stamp)
	}

	setOp(t, root, secUser("lockedperm"), "pwdAccountLockedTime", permanentLock)

	// Preconditions: what each bind may do, on direct binds.
	own := dialScope(t, env)
	require.NoError(t, own.Bind(secViewerDN, secViewerPass))
	probe := goldap.NewModifyRequest(secUser("lockedrefused"), nil)
	probe.Delete("pwdAccountLockedTime", []string{stamp})
	require.Error(t, own.Modify(probe), "the viewer may not write the lock stamp")
	require.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedrefused")), stamp), "the lock is still there")

	app, store := setupLDAPTestApp(t, env)
	app.adminGroupDN = adminsDN

	helpdesk := scopeSessionWith(t, store, secUser(helpdeskCN), helpdeskPass)
	viewer := scopeSessionWith(t, store, secViewerDN, secViewerPass)

	fragment := func(cookies []*http.Cookie, cn string) string {
		t.Helper()

		_, body := scopeBody(t, app, "/account-security/"+url.PathEscape(secUser(cn)), cookies)

		return body
	}

	unlock := func(cookies []*http.Cookie, cn string) (int, string) {
		t.Helper()

		return postForm(t, app, "/users/unlock", cookies, unlockForm(secUser(cn)), htmxHeader)
	}

	t.Run("the section offers the unlock for a lock stamp", func(t *testing.T) {
		body := fragment(helpdesk, "lockedplain")
		has(t, body, "data-unlock-form")
		has(t, body, "Failed sign-in attempts: None recorded.")
	})

	t.Run("the helpdesk unlocks, the state is read afterwards", func(t *testing.T) {
		status, body := unlock(helpdesk, "lockedplain")

		require.Equal(t, http.StatusOK, status)
		has(t, body, "Unlock sent.")
		has(t, body, "The state read afterwards is shown below.")
		lacks(t, body, "could not be read")
		assert.Contains(t, securityText(t, body), "Locked No lock recorded")
		lacks(t, body, "data-unlock-form")
		assert.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedplain")), "|"), "the stamp is gone: %s",
			lockStamp(t, env, secUser("lockedplain")))
	})

	// The unlock removes the stamp; the temporary lockout after failed sign-ins
	// stays until it ends, and the result says so instead of a refusal.
	t.Run("a temporary lockout beside the stamp outlasts the unlock", func(t *testing.T) {
		tmpEnd := time.Now().UTC().Add(30 * time.Minute)
		seedLockCase(t, env, "lockedboth", map[string]string{"pwdLockout": "TRUE", "pwdLockoutDuration": "3600"},
			map[string]string{"pwdAccountLockedTime": stamp, "pwdAccountTmpLockoutEnd": tmpEnd.Format("20060102150405Z")})

		has(t, fragment(helpdesk, "lockedboth"), "data-unlock-form")

		status, body := unlock(helpdesk, "lockedboth")

		require.Equal(t, http.StatusOK, status)
		has(t, body, "Unlock sent.")
		has(t, body, "The temporary lock after failed sign-ins lasts until "+formatSecurityTime(tmpEnd)+" and ends by itself.")
		lacks(t, body, "Not unlocked.")
		assert.Contains(t, securityText(t, body), "Locked Yes Locked after failed sign-ins until "+formatSecurityTime(tmpEnd))
		assert.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedboth")), "|"), "the stamp is gone: %s",
			lockStamp(t, env, secUser("lockedboth")))
	})

	// An RDN value that ends in an escaped comma (RFC 4514, section 2.4) is a
	// valid name: the section shows the lock, and the unlock removes it.
	t.Run("an account whose name ends in an escaped comma is shown and unlocked", func(t *testing.T) {
		escapedDN := "cn=Doe\\,,ou=users," + secBaseDN

		add := goldap.NewAddRequest(escapedDN, nil)
		add.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
		add.Attribute("cn", []string{"Doe,"})
		add.Attribute("sn", []string{"Doe"})
		require.NoError(t, root.Add(add))
		setOp(t, root, escapedDN, "pwdPolicySubentry", secPolicyDNIT)
		setOp(t, root, escapedDN, "pwdAccountLockedTime", stamp)

		_, body := scopeBody(t, app, "/account-security/"+url.PathEscape(escapedDN), helpdesk)
		assert.Contains(t, securityText(t, body), "Locked Yes Locked since")
		has(t, body, "data-unlock-form")

		status, body := postForm(t, app, "/users/unlock", helpdesk, unlockForm(escapedDN), htmxHeader)
		require.Equal(t, http.StatusOK, status)
		has(t, body, "Unlock sent.")
		assert.Contains(t, securityText(t, body), "Locked No lock recorded")
		assert.True(t, strings.HasPrefix(lockStamp(t, env, escapedDN), "|"), "the stamp is gone: %s", lockStamp(t, env, escapedDN))
	})

	t.Run("the directory's refusal is shown and the service account does not take over", func(t *testing.T) {
		status, body := unlock(viewer, "lockedrefused")

		require.Equal(t, http.StatusOK, status)
		has(t, body, "Not unlocked.")
		has(t, body, "The directory refused the unlock for your account")
		assert.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedrefused")), stamp),
			"the lock is still there, although the service reader may write the stamp")
		has(t, body, "data-unlock-form")
	})

	t.Run("an administrative lock is shown as such and not removed", func(t *testing.T) {
		body := fragment(helpdesk, "lockedperm")
		has(t, body, "data-unlock-administrative")
		lacks(t, body, "data-unlock-form")

		status, body := unlock(helpdesk, "lockedperm")
		require.Equal(t, http.StatusOK, status)
		has(t, body, "An administrator set this lock on purpose")
		assert.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedperm")), permanentLock))
	})

	t.Run("a member of the admin group is not unlocked by a user who is no admin", func(t *testing.T) {
		status, body := unlock(helpdesk, "lockedadmin")

		require.Equal(t, http.StatusOK, status)
		has(t, body, "This account is privileged")
		assert.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedadmin")), stamp), "the lock is still there")
	})

	// The group entry is visible to the helpdesk, its member list is not: a search
	// for the member would answer "no entry" and read as "not a member".
	t.Run("an admin group whose member list is hidden is not read as not listing the account", func(t *testing.T) {
		app.adminGroupDN = hiddenAdminsDN
		t.Cleanup(func() { app.adminGroupDN = adminsDN })

		status, body := unlock(helpdesk, "lockedadmin")

		require.Equal(t, http.StatusOK, status)
		has(t, body, "Not unlocked.")
		has(t, body, "cannot read whether this account is privileged")
		assert.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedadmin")), stamp), "the lock is still there")
	})

	t.Run("an admin unlocks the privileged account", func(t *testing.T) {
		app.adminCheck = func(dn string) bool { return strings.EqualFold(dn, secUser(helpdeskCN)) }
		t.Cleanup(func() { app.adminCheck = nil })

		status, body := unlock(helpdesk, "lockedadmin")

		require.Equal(t, http.StatusOK, status)
		has(t, body, "Unlock sent.")
		assert.True(t, strings.HasPrefix(lockStamp(t, env, secUser("lockedadmin")), "|"))
	})
}
