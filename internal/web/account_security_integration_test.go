//go:build integration

package web

// The account security section against a real OpenLDAP with the ppolicy
// overlay. The attributes it reads are operational and set by the server, so
// only a real directory shows what a user's own bind may read of them.
//
// Directory rules of this test (olcAccess, set after the bootstrap):
//   - cn=svc-reader may read every entry and attribute,
//   - the viewer reads the default public attributes and, on every entry,
//     the ppolicy operational attributes,
//   - except on cn=shy, whose lock and failure attributes only the service
//     reader reads, on the policy cn=secret, which only it reads, and on the
//     policy cn=hiddenlockout, whose pwdLockout only it reads.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/netresearch/ldap-manager/internal/integration"
)

const (
	secBaseDN     = "dc=sec,dc=test"
	secAdminDN    = "cn=admin," + secBaseDN
	secAdminPass  = "adminpass"
	secReaderDN   = "cn=svc-reader," + secBaseDN
	secReaderPass = "readerpass"
	secViewerDN   = "cn=viewer,ou=users," + secBaseDN
	secViewerPass = "pw-viewer"
	secPolicyDNIT = "cn=lockout,ou=policies," + secBaseDN
	secSecretDN   = "cn=secret,ou=policies," + secBaseDN
	secNoDurDN    = "cn=nodur,ou=policies," + secBaseDN
	secZeroDurDN  = "cn=zerodur,ou=policies," + secBaseDN
	secMustDN     = "cn=mustchange,ou=policies," + secBaseDN
	secIdleDN     = "cn=idle,ou=policies," + secBaseDN
	secHiddenDN   = "cn=hiddenlockout,ou=policies," + secBaseDN
	permanentLock = "000001010000Z"
)

func secUser(cn string) string { return "cn=" + cn + ",ou=users," + secBaseDN }

// startPpolicyDirectory starts OpenLDAP with the ppolicy overlay and the
// access rules above, and seeds the users of the cases.
func startPpolicyDirectory(t *testing.T) *ldapIntegrationEnv {
	t.Helper()

	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        integration.OpenLDAPImage,
			ExposedPorts: []string{"389/tcp"},
			Env: map[string]string{
				"OPENLDAP_URLS":                                    "ldap://:389 ldapi:///",
				"OPENLDAP_BOOTSTRAP_ORGANIZATION":                  "Security Test",
				"OPENLDAP_BOOTSTRAP_SUFFIX":                        secBaseDN,
				"OPENLDAP_BOOTSTRAP_DATA_ROOT_PASSWORD_HASHED":     secAdminPass,
				"OPENLDAP_BOOTSTRAP_CONFIG_ROOT_PASSWORD_HASHED":   "config123",
				"OPENLDAP_BOOTSTRAP_DATA_READONLY":                 "true",
				"OPENLDAP_BOOTSTRAP_DATA_READONLY_DN":              secReaderDN,
				"OPENLDAP_BOOTSTRAP_DATA_READONLY_PASSWORD_HASHED": secReaderPass,
			},
			WaitingFor: wait.ForLog("slapd starting").WithStartupTimeout(60 * time.Second),
		},
		Started: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })

	host, err := c.Host(ctx)
	require.NoError(t, err)

	if host == "localhost" {
		host = "127.0.0.1"
	}

	mapped, err := c.MappedPort(ctx, "389")
	require.NoError(t, err)
	port, err := strconv.Atoi(mapped.Port())
	require.NoError(t, err)

	env := newLDAPIntegrationEnv(host, port)
	env.baseDN = secBaseDN
	env.config.BaseDN = secBaseDN
	env.adminDN = secAdminDN
	env.adminPass = secAdminPass

	configurePpolicy(t, env)
	seedPpolicyDirectory(t, env)

	// The app's service account is the reader, not the root DN.
	env.adminDN = secReaderDN
	env.adminPass = secReaderPass

	return env
}

// configurePpolicy loads the overlay and installs the access rules.
func configurePpolicy(t *testing.T, env *ldapIntegrationEnv) {
	t.Helper()

	cfg := dialScope(t, env)
	require.NoError(t, cfg.Bind("cn=admin,cn=config", "config123"))

	mod := goldap.NewModifyRequest("cn=module{0},cn=config", nil)
	mod.Add("olcModuleLoad", []string{"ppolicy.so"})
	require.NoError(t, cfg.Modify(mod), "load the ppolicy module")

	overlay := goldap.NewAddRequest("olcOverlay=ppolicy,olcDatabase={1}mdb,cn=config", nil)
	overlay.Attribute("objectClass", []string{"olcOverlayConfig", "olcPPolicyConfig"})
	overlay.Attribute("olcOverlay", []string{"ppolicy"})
	overlay.Attribute("olcPPolicyDefault", []string{secPolicyDNIT})
	overlay.Attribute("olcPPolicyHashCleartext", []string{"TRUE"})
	require.NoError(t, cfg.Add(overlay), "enable the ppolicy overlay")

	const opAttrs = "pwdAccountLockedTime,pwdAccountTmpLockoutEnd,pwdFailureTime,pwdChangedTime,pwdReset,pwdPolicySubentry," +
		"pwdStartTime,pwdEndTime,pwdLastSuccess"

	acl := goldap.NewModifyRequest("olcDatabase={1}mdb,cn=config", nil)
	acl.Add("olcAccess", []string{
		"{0}to dn.exact=\"" + secUser("shy") + "\" attrs=pwdAccountLockedTime,pwdFailureTime" +
			" by dn.exact=\"" + secReaderDN + "\" read by * none",
		"{1}to dn.exact=\"" + secSecretDN + "\" by dn.exact=\"" + secReaderDN + "\" read by * none",
		"{2}to dn.exact=\"" + secHiddenDN + "\" attrs=pwdLockout by dn.exact=\"" + secReaderDN + "\" read by * none",
		"{3}to dn.exact=\"" + secUser("idlehidden") + "\" attrs=pwdLastSuccess,pwdChangedTime" +
			" by dn.exact=\"" + secReaderDN + "\" read by * none",
		"{4}to dn.subtree=\"ou=policies," + secBaseDN + "\" by * read",
		"{5}to attrs=" + opAttrs + " by dn.exact=\"" + secReaderDN + "\" read by users read by * none",
	})
	require.NoError(t, cfg.Modify(acl), "install the access rules")
}

func seedPpolicyDirectory(t *testing.T, env *ldapIntegrationEnv) {
	t.Helper()

	l := dialScope(t, env)
	require.NoError(t, l.Bind(secAdminDN, secAdminPass))

	for _, ou := range []string{"users", "policies"} {
		add := goldap.NewAddRequest(fmt.Sprintf("ou=%s,%s", ou, secBaseDN), nil)
		add.Attribute("objectClass", []string{"organizationalUnit", "top"})
		add.Attribute("ou", []string{ou})
		require.NoError(t, l.Add(add))
	}

	for _, p := range []struct{ dn, cn, lockout, duration string }{
		{secPolicyDNIT, "lockout", "TRUE", "3600"},
		{secSecretDN, "secret", "TRUE", "3600"},
		{secNoDurDN, "nodur", "TRUE", ""},
		{secZeroDurDN, "zerodur", "TRUE", "0"},
		{secHiddenDN, "hiddenlockout", "TRUE", "3600"},
		{secMustDN, "mustchange", "TRUE", "3600"},
		{secIdleDN, "idle", "TRUE", "3600"},
	} {
		add := goldap.NewAddRequest(p.dn, nil)
		add.Attribute("objectClass", []string{"top", "device", "pwdPolicy"})
		add.Attribute("cn", []string{p.cn})
		add.Attribute("pwdAttribute", []string{"2.5.4.35"})
		add.Attribute("pwdLockout", []string{p.lockout})

		if p.duration != "" {
			add.Attribute("pwdLockoutDuration", []string{p.duration})
		}

		// The policies state pwdMustChange except "nodur", which leaves it out.
		switch p.dn {
		case secMustDN:
			add.Attribute("pwdMustChange", []string{"TRUE"})
		case secPolicyDNIT:
			add.Attribute("pwdMustChange", []string{"FALSE"})
		case secIdleDN:
			add.Attribute("pwdMaxIdle", []string{"86400"})
		}

		add.Attribute("pwdMaxFailure", []string{"5"})
		add.Attribute("pwdMaxAge", []string{"7776000"})
		require.NoError(t, l.Add(add))
	}

	for _, cn := range []string{
		"viewer", "locked", "expired", "permanent", "unlocked", "shy", "secretpolicy", "implicit",
		"future", "futurezero", "nodur", "zerodur", "hiddenflag", "notyet", "ended", "resetyes", "resetoff", "resetabsent",
		"idlehidden", "idlenever",
	} {
		add := goldap.NewAddRequest(secUser(cn), nil)
		add.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
		add.Attribute("cn", []string{cn})
		add.Attribute("sn", []string{cn})
		add.Attribute("uid", []string{cn})

		// An entry without a password gets no pwdChangedTime.
		if cn != "idlenever" {
			add.Attribute("userPassword", []string{"pw-" + cn})
		}

		require.NoError(t, l.Add(add))
	}

	// The users that name a policy; "implicit" relies on the overlay default.
	for _, cn := range []string{"locked", "expired", "permanent", "unlocked", "shy"} {
		setOp(t, l, secUser(cn), "pwdPolicySubentry", secPolicyDNIT)
	}

	setOp(t, l, secUser("secretpolicy"), "pwdPolicySubentry", secSecretDN)
	setOp(t, l, secUser("future"), "pwdPolicySubentry", secPolicyDNIT)
	setOp(t, l, secUser("futurezero"), "pwdPolicySubentry", secZeroDurDN)
	setOp(t, l, secUser("nodur"), "pwdPolicySubentry", secNoDurDN)
	setOp(t, l, secUser("zerodur"), "pwdPolicySubentry", secZeroDurDN)
	setOp(t, l, secUser("hiddenflag"), "pwdPolicySubentry", secHiddenDN)
	setOp(t, l, secUser("notyet"), "pwdPolicySubentry", secPolicyDNIT)
	setOp(t, l, secUser("ended"), "pwdPolicySubentry", secPolicyDNIT)
	setOp(t, l, secUser("idlehidden"), "pwdPolicySubentry", secIdleDN)
	setOp(t, l, secUser("idlenever"), "pwdPolicySubentry", secIdleDN)
	setOp(t, l, secUser("resetyes"), "pwdPolicySubentry", secMustDN)
	setOp(t, l, secUser("resetoff"), "pwdPolicySubentry", secPolicyDNIT)
	setOp(t, l, secUser("resetabsent"), "pwdPolicySubentry", secNoDurDN)
	// pwdReset TRUE: an administrator set the password.
	for _, cn := range []string{"resetyes", "resetoff", "resetabsent"} {
		setOp(t, l, secUser(cn), "pwdReset", "TRUE")
	}

	// A password change by the user records pwdChangedTime.
	for _, cn := range []string{"unlocked", "locked"} {
		own := dialScope(t, env)
		require.NoError(t, own.Bind(secUser(cn), "pw-"+cn))
		_, err := own.PasswordModify(goldap.NewPasswordModifyRequest(secUser(cn), "pw-"+cn, "new-"+cn))
		require.NoError(t, err, "password modify by %s", cn)
	}

	now := time.Now().UTC()
	stamp := func(at time.Time) string { return at.Format("20060102150405Z") }

	setOp(t, l, secUser("locked"), "pwdAccountLockedTime", stamp(now.Add(-10*time.Minute)))
	setOp(t, l, secUser("expired"), "pwdAccountLockedTime", stamp(now.Add(-3*time.Hour)))
	setOp(t, l, secUser("permanent"), "pwdAccountLockedTime", permanentLock)
	setOp(t, l, secUser("shy"), "pwdAccountLockedTime", stamp(now.Add(-time.Minute)))
	setOp(t, l, secUser("secretpolicy"), "pwdAccountLockedTime", stamp(now.Add(-time.Minute)))
	setOp(t, l, secUser("implicit"), "pwdAccountLockedTime", stamp(now.Add(-time.Minute)))
	setOp(t, l, secUser("future"), "pwdAccountLockedTime", stamp(now.Add(2*time.Hour)))
	setOp(t, l, secUser("futurezero"), "pwdAccountLockedTime", stamp(now.Add(2*time.Hour)))
	setOp(t, l, secUser("nodur"), "pwdAccountLockedTime", stamp(now.Add(-24*time.Hour)))
	setOp(t, l, secUser("zerodur"), "pwdAccountLockedTime", stamp(now.Add(-24*time.Hour)))
	setOp(t, l, secUser("hiddenflag"), "pwdAccountLockedTime", stamp(now.Add(-time.Minute)))
	setOp(t, l, secUser("notyet"), "pwdStartTime", stamp(now.Add(24*time.Hour)))
	setOp(t, l, secUser("ended"), "pwdEndTime", stamp(now.Add(-time.Hour)))
}

// setOp writes an operational attribute as the root DN.
func setOp(t *testing.T, l *goldap.Conn, dn, attr, value string) {
	t.Helper()

	mod := goldap.NewModifyRequest(dn, []goldap.Control{goldap.NewControlManageDsaIT(false)})
	mod.Replace(attr, []string{value})
	require.NoError(t, l.Modify(mod), "set %s on %s", attr, dn)
}

var tagPattern = regexp.MustCompile("<[^>]*>")

// securityText returns the text of the section as one line.
func securityText(t *testing.T, body string) string {
	t.Helper()

	start := strings.Index(body, "data-account-security")
	require.GreaterOrEqual(t, start, 0, "the page has the section")

	end := strings.Index(body[start:], "</section>")
	require.Greater(t, end, 0)

	text := tagPattern.ReplaceAllString(body[start:start+end], " ")

	return strings.Join(strings.Fields(strings.NewReplacer("&#34;", "\"", "&#39;", "'").Replace(text)), " ")
}

func TestAccountSecurity_PpolicyIntegration(t *testing.T) {
	env := startPpolicyDirectory(t)

	// Preconditions: the rules hold on direct binds.
	attrs := []string{"pwdAccountLockedTime", "pwdPolicySubentry"}
	read := func(bindDN, pass, dn string) *goldap.Entry {
		l := dialScope(t, env)
		require.NoError(t, l.Bind(bindDN, pass))
		res, err := l.Search(goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, 5, false,
			"(objectClass=*)", attrs, nil))
		require.NoError(t, err)
		require.Len(t, res.Entries, 1)

		return res.Entries[0]
	}

	require.NotEmpty(t, read(secViewerDN, secViewerPass, secUser("locked")).GetAttributeValue("pwdAccountLockedTime"),
		"the viewer reads the lock stamp of an ordinary entry")
	require.NotEmpty(t, read(secReaderDN, secReaderPass, secUser("shy")).GetAttributeValue("pwdAccountLockedTime"),
		"the service reader reads the stamp of cn=shy")
	require.Empty(t, read(secViewerDN, secViewerPass, secUser("shy")).GetAttributeValue("pwdAccountLockedTime"),
		"the viewer's own bind does not")

	app, store := setupLDAPTestApp(t, env)
	cookies := scopeSessionWith(t, store, secViewerDN, secViewerPass)

	section := func(cn string) string {
		t.Helper()

		status, body := scopeBody(t, app, "/account-security/"+url.PathEscape(secUser(cn)), cookies)
		require.Equal(t, http.StatusOK, status)

		return securityText(t, body)
	}

	t.Run("locked inside its duration", func(t *testing.T) {
		text := section("locked")
		assert.Contains(t, text, "Locked Yes Locked since")
		assert.Contains(t, text, "It ends by itself at")
		// pwdFailureTime is written by the server only, and wrong binds did not
		// produce one in this container; the counting is a unit test.
		assert.Contains(t, text, "Failed sign-in attempts None recorded")
		assert.Contains(t, text, "Last password change 20")
	})

	t.Run("expired lock", func(t *testing.T) {
		text := section("expired")
		assert.Contains(t, text, "Locked No The lock from")
		assert.NotContains(t, text, "Locked Yes")
	})

	t.Run("permanent administrative lock", func(t *testing.T) {
		assert.Contains(t, section("permanent"), "Locked Yes Locked until an administrator removes the lock.")
	})

	t.Run("unlocked", func(t *testing.T) {
		text := section("unlocked")
		assert.Contains(t, text, "Locked No lock recorded")
		assert.Contains(t, text, "Failed sign-in attempts None recorded")
		assert.Regexp(t, "Password expires 20\\d\\d-\\d\\d-\\d\\d \\d\\d:\\d\\d UTC", text,
			"the maximum age of the readable policy gives a deadline")
	})

	// What the service reader could read, the viewer's own bind cannot: the
	// section must not show the service account's view. The library cannot
	// prove the hidden stamp absent, so the lock reads Unknown.
	t.Run("hidden attribute is not read with the service account", func(t *testing.T) {
		text := section("shy")
		assert.NotContains(t, text, "Locked Yes")
		assert.Contains(t, text, "Locked Unknown")
		assert.Contains(t, text, "is not readable with your account")
	})

	t.Run("idle limit: hidden times are unknown, absent ones are not", func(t *testing.T) {
		text := section("idlehidden")
		assert.Contains(t, text, "Locked Unknown")
		assert.Contains(t, text, "pwdLastSuccess of the entry is not readable with your account")

		assert.Contains(t, section("idlenever"), "Locked No lock recorded")
	})

	t.Run("unreadable policy reads unknown", func(t *testing.T) {
		text := section("secretpolicy")
		assert.Contains(t, text, "Locked Unknown")
		assert.Contains(t, text, "Password expires Unknown The password policy or its maximum age (pwdMaxAge) is not readable")
		assert.Contains(t, text, "The password policy could not be read with your account.")
		assert.NotContains(t, text, "Locked Yes")
	})

	// Observed with slapd 2.6: pwdPolicySubentry is returned only when it is
	// stored in the entry, so a user that relies on the overlay default has
	// no policy this page can name.
	t.Run("overlay default without a stored policy reference reads unknown", func(t *testing.T) {
		text := section("implicit")
		assert.Contains(t, text, "Locked Unknown")
		assert.NotContains(t, text, "Locked Yes")
	})

	// slapd 2.6.15 account_locked(): a stamp in the future is "not yet in effect"
	// and returns before pwdLockoutDuration is looked at, with duration or without.
	t.Run("future stamp is not a lock yet", func(t *testing.T) {
		for _, cn := range []string{"future", "futurezero"} {
			text := section(cn)
			assert.Contains(t, text, "Locked No", cn)
			assert.Contains(t, text, "A lock starts at", cn)
			assert.NotContains(t, text, "Locked Yes", cn)
		}
	})

	// An absent pwdLockoutDuration means the same as 0 (slapo-ppolicy(5)): the
	// lock lasts until an administrator removes it.
	t.Run("absent or zero duration locks until an administrator acts", func(t *testing.T) {
		for _, cn := range []string{"nodur", "zerodur"} {
			assert.Contains(t, section(cn), "Locked Yes", cn)
		}
	})

	// slapd reads an absent pwdLockout as FALSE, so a hidden one must not read
	// as "the policy does not enforce lockout".
	t.Run("hidden pwdLockout reads unknown", func(t *testing.T) {
		text := section("hiddenflag")
		assert.Contains(t, text, "Locked Unknown")
		assert.Contains(t, text, "pwdLockout of the password policy is not readable")
		assert.NotContains(t, text, "does not enforce lockout")
	})

	// slapd 2.6.15 account_locked() checks the validity window before anything
	// else: pwdStartTime ahead and pwdEndTime passed lock the account.
	t.Run("start time ahead and end time passed lock the account", func(t *testing.T) {
		assert.Contains(t, section("notyet"), "Locked Yes The account is not valid before")
		assert.Contains(t, section("ended"), "Locked Yes The account was valid until")
	})

	// slapd 2.6.15 (ppolicy.c, bind and usability control): a change is required
	// when the policy has pwdMustChange TRUE and the entry has pwdReset TRUE.
	t.Run("password change required needs the policy and the flag", func(t *testing.T) {
		assert.Contains(t, section("resetyes"), "Password change required Yes")
		assert.Contains(t, section("resetoff"), "Password change required No")
		assert.Contains(t, section("resetoff"), "does not require a change")
		text := section("resetabsent")
		assert.Contains(t, text, "Password change required Unknown")
		assert.Contains(t, text, "pwdMustChange of the password policy is not readable")
	})

	t.Run("header badge follows the live lock state", func(t *testing.T) {
		for cn, want := range map[string]bool{"locked": true, "permanent": true, "expired": false, "unlocked": false, "ended": true} {
			_, body := scopeBody(t, app, "/account-security/"+url.PathEscape(secUser(cn)), cookies)
			assert.Equal(t, want, strings.Contains(body, ">locked</span>"), cn)
		}
	})
}

// seedLockCase adds, as the root DN, a policy and a user that names it, and
// sets the user's lock attributes. pwdAccountTmpLockoutEnd is written with the
// Relax control, which slapd requires for that attribute.
func seedLockCase(t *testing.T, env *ldapIntegrationEnv, cn string, policy, lock map[string]string) {
	t.Helper()

	l := dialScope(t, env)
	require.NoError(t, l.Bind(secAdminDN, secAdminPass))

	policyDN := "cn=" + cn + ",ou=policies," + secBaseDN
	add := goldap.NewAddRequest(policyDN, nil)
	add.Attribute("objectClass", []string{"top", "device", "pwdPolicy"})
	add.Attribute("cn", []string{cn})
	add.Attribute("pwdAttribute", []string{"2.5.4.35"})

	for name, value := range policy {
		add.Attribute(name, []string{value})
	}

	require.NoError(t, l.Add(add), "add policy %s", cn)

	user := goldap.NewAddRequest(secUser(cn), nil)
	user.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
	user.Attribute("cn", []string{cn})
	user.Attribute("sn", []string{cn})
	user.Attribute("userPassword", []string{"pw-" + cn})
	require.NoError(t, l.Add(user), "add user %s", cn)

	setOp(t, l, secUser(cn), "pwdPolicySubentry", policyDN)

	relax := goldap.NewControlString("1.3.6.1.4.1.4203.666.5.12", true, "")
	for name, value := range lock {
		mod := goldap.NewModifyRequest(secUser(cn), []goldap.Control{relax})
		mod.Replace(name, []string{value})
		require.NoError(t, l.Modify(mod), "set %s on %s", name, cn)
	}
}

// A lock stamp and a temporary lockout after failed sign-ins can be in effect
// together. The section shows both: the stamp, which an unlock removes, and
// the temporary lockout, which stays until it ends.
func TestAccountSecurity_PpolicyIntegrationTemporaryLockBesideTheStamp(t *testing.T) {
	env := startPpolicyDirectory(t)

	now := time.Now().UTC()
	stamp := func(at time.Time) string { return at.Format("20060102150405Z") }

	seedLockCase(t, env, "bothlocks", map[string]string{"pwdLockout": "TRUE", "pwdLockoutDuration": "3600"}, map[string]string{
		"pwdAccountLockedTime":    stamp(now.Add(-10 * time.Minute)),
		"pwdAccountTmpLockoutEnd": stamp(now.Add(30 * time.Minute)),
	})

	app, store := setupLDAPTestApp(t, env)
	cookies := scopeSessionWith(t, store, secViewerDN, secViewerPass)

	status, body := scopeBody(t, app, "/account-security/"+url.PathEscape(secUser("bothlocks")), cookies)
	require.Equal(t, http.StatusOK, status)

	text := securityText(t, body)
	assert.Contains(t, text, "Locked Yes Locked since "+now.Add(-10*time.Minute).Format("2006-01-02 15:04")+" UTC.")
	assert.Contains(t, text, "A temporary lock after failed sign-ins also applies until "+
		now.Add(30*time.Minute).Format("2006-01-02 15:04")+" UTC")
}

// A policy without pwdLockout does not lock (slapd reads it as FALSE), so a
// recorded lock stamp is no lock: the row says not locked and why, not Unknown.
func TestAccountSecurity_PpolicyIntegrationLockoutNotEnforced(t *testing.T) {
	env := startPpolicyDirectory(t)

	at := time.Now().UTC().Add(-time.Minute)
	stamp := at.Format("20060102150405Z")
	want := "Locked No A lock is recorded at " + at.Format("2006-01-02 15:04") +
		" UTC, but the password policy does not enforce lockout."

	seedLockCase(t, env, "lockoutabsent", map[string]string{"pwdLockoutDuration": "3600"},
		map[string]string{"pwdAccountLockedTime": stamp})
	seedLockCase(t, env, "lockoutfalse", map[string]string{"pwdLockout": "FALSE", "pwdLockoutDuration": "3600"},
		map[string]string{"pwdAccountLockedTime": stamp})

	app, store := setupLDAPTestApp(t, env)
	cookies := scopeSessionWith(t, store, secViewerDN, secViewerPass)

	for _, cn := range []string{"lockoutabsent", "lockoutfalse"} {
		t.Run(cn, func(t *testing.T) {
			status, body := scopeBody(t, app, "/account-security/"+url.PathEscape(secUser(cn)), cookies)
			require.Equal(t, http.StatusOK, status)

			text := securityText(t, body)
			assert.Contains(t, text, want)
			assert.NotContains(t, text, "Locked Unknown")
		})
	}
}
