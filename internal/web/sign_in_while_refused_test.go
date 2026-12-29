package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

// newMinute lets the next sign-in try the service account.
func newMinute(app *App) { app.ldapCache.AgeRefusedLoginForTesting(time.Minute) }

func TestSignIn_TriesARefusedServiceAccountOncePerMinute(t *testing.T) {
	app, dir, _ := refusedLoginApp(t)
	refuseService(t, app, dir)

	status, first := signIn(t, app, "alice", "right")
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Contains(t, first, signInNoAnswer)
	require.Equal(t, 1, serviceLogins(dir))

	for _, name := range []string{"alice", "nobody", "x,y"} {
		status, page := signIn(t, app, name, "right")
		assert.Equal(t, http.StatusServiceUnavailable, status)
		assert.Contains(t, page, signInNoAnswer, "the same answer as for the attempt that tried")
	}
	app.ldapCache.Refresh()
	assert.Zero(t, serviceLogins(dir), "within a minute")
	assert.Zero(t, counted(app), "nobody has done anything wrong")

	newMinute(app)
	for range 2 {
		signIn(t, app, "alice", "right")
	}
	assert.Equal(t, 1, serviceLogins(dir), "a minute later")
}

func TestSignIn_EndsThePauseWhenTheLoginWorks(t *testing.T) {
	app, dir, _ := refusedLoginApp(t)
	refuseService(t, app, dir)
	app.ldapCache.Refresh()
	dir.answerWith(signInServiceDN, goldap.LDAPResultSuccess)
	newMinute(app)

	for range 2 {
		status, _ := signIn(t, app, "alice", "right")
		require.Equal(t, http.StatusSeeOther, status)
	}
	_, refused := app.ldapCache.LoginRefused()
	assert.False(t, refused)
}

// Only the login of the service account counts as refused. A visitor who types
// a wrong password, or whose own account is locked, stops nobody else.
func TestSignIn_WrongPasswordsOfAUserPauseNothing(t *testing.T) {
	const bobDN = "uid=bob,ou=users,dc=test,dc=local"

	app, dir, _ := refusedLoginApp(t)
	search := func(req wireSearch) []wireEntry {
		if strings.Contains(req.filter, "=bob)") {
			return []wireEntry{{dn: bobDN, attrs: [][2]string{{"objectClass", "inetOrgPerson"}, {"uid", "bob"}, {"cn", "bob"}}}}
		}

		return dir.search(req)
	}
	app.ldapConfig.Server = newWireDirectoryWithBind(t, dir.bind, search).url()
	pool := ldap.DefaultPoolConfig()
	pool.MinConnections = 2

	client, err := ldap.New(app.ldapConfig, signInServiceDN, "right", ldap.WithConnectionPool(pool))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	app.ldapReadonly, app.ldapCache = client, ldap_cache.New(client)

	for _, code := range []uint16{
		goldap.LDAPResultInvalidCredentials, goldap.LDAPResultInvalidCredentials,
		goldap.LDAPResultConstraintViolation, goldap.LDAPResultUnwillingToPerform,
	} {
		dir.answerWith(bobDN, code)
		dir.bound()

		status, _ := signIn(t, app, "bob", "wrong")
		require.NotEqual(t, http.StatusSeeOther, status)
		require.Contains(t, dir.bound(), bobDN, "the directory has refused the user")

		_, refused := app.ldapCache.LoginRefused()
		require.False(t, refused, "code %d", code)
	}

	for range 2 {
		assert.True(t, app.ldapCache.TryLogin(), "no limit for the service account")
	}

	status, _ := signIn(t, app, "alice", "right")
	assert.Equal(t, http.StatusSeeOther, status)
}

// A connection of the pool can be from before the refusal. A search over it
// works, but the next login is refused all the same.
func TestSignIn_AnOldConnectionDoesNotEndThePause(t *testing.T) {
	app, dir, _ := refusedLoginApp(t)
	app.ldapCache.Refresh()
	require.Positive(t, app.ldapReadonly.GetPoolStats().TotalConnections)
	dir.answerWith(signInServiceDN, goldap.LDAPResultInvalidCredentials)
	require.Error(t, app.testServiceAccount(time.Second))
	newMinute(app)
	serviceLogins(dir)
	require.Positive(t, app.ldapReadonly.GetPoolStats().TotalConnections)

	for range 3 {
		status, _ := signIn(t, app, "alice", "right")
		assert.Equal(t, http.StatusServiceUnavailable, status)
	}
	assert.Equal(t, 1, serviceLogins(dir))

	app.ldapCache.AgeRefusedLoginForTesting(time.Hour)
	app.ldapCache.Refresh()
	app.ldapCache.Refresh()
	assert.Equal(t, 1, serviceLogins(dir), "the refresh after its pause")
	require.Positive(t, app.ldapReadonly.GetPoolStats().TotalConnections)
	_, refused := app.ldapCache.LoginRefused()
	assert.True(t, refused)

	dir.answerWith(signInServiceDN, goldap.LDAPResultSuccess)
	app.ldapCache.AgeRefusedLoginForTesting(time.Hour)
	app.ldapCache.Refresh()
	_, refused = app.ldapCache.LoginRefused()
	assert.False(t, refused)
}

// Listen starts the refresh. Its first read after the pause must not trust an
// old connection.
func TestListen_LetsTheRefreshTestTheLogin(t *testing.T) {
	app, dir, _ := refusedLoginApp(t)
	app.ldapCache.SetLoginTest(nil)
	app.ldapCache.Refresh()
	dir.answerWith(signInServiceDN, goldap.LDAPResultInvalidCredentials)
	require.Error(t, app.testServiceAccount(time.Second))
	app.ldapCache.AgeRefusedLoginForTesting(time.Hour)
	serviceLogins(dir)
	reads := app.ldapReadonly.GetPoolStats().PoolHits

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	listening := make(chan struct{})
	app.fiber.Hooks().OnListen(func(fiber.ListenData) error {
		close(listening)

		return nil
	})

	ended := make(chan error, 1)
	go func() { ended <- app.Listen(ctx, "127.0.0.1:0") }()

	require.Eventually(t, func() bool { return serviceLogins(dir) == 1 }, 5*time.Second, 10*time.Millisecond)
	<-listening // before that, Shutdown has nothing to end
	_, refused := app.ldapCache.LoginRefused()
	assert.True(t, refused)
	require.NoError(t, app.fiber.Shutdown())
	require.NoError(t, <-ended)
	require.Positive(t, app.ldapReadonly.GetPoolStats().TotalConnections)
	assert.Equal(t, reads, app.ldapReadonly.GetPoolStats().PoolHits, "no read over the old connection")
}

func TestRefresh_TestsTheLoginOnlyAfterARefusal(t *testing.T) {
	app, dir, _ := refusedLoginApp(t)
	app.ldapCache.Refresh()
	serviceLogins(dir)
	app.ldapCache.Refresh()
	assert.Zero(t, serviceLogins(dir), "the connection of the pool is enough")

	refuseService(t, app, dir)
	app.ldapCache.Refresh()
	app.ldapCache.AgeRefusedLoginForTesting(time.Hour)
	serviceLogins(dir)
	app.ldapCache.Refresh()
	assert.Equal(t, 1, serviceLogins(dir), "no read after the refused test")
}

func TestSignIn_TheTestOfTheAccountHasTheTimeOfTheSignIn(t *testing.T) {
	app, dir, _ := refusedLoginApp(t)
	refuseService(t, app, dir)
	app.ldapCache.Refresh()
	serviceLogins(dir)
	newMinute(app)

	within := func(limit time.Duration) (time.Duration, error) {
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()

		start := time.Now()
		err := app.checkServiceAccount(ctx)

		return time.Since(start), err
	}

	_, err := within(time.Nanosecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Zero(t, serviceLogins(dir), "the time was over before the test")

	app.ldapConfig.Server = silentDirectory(t)

	took, err := within(200 * time.Millisecond)
	require.Error(t, err)
	assert.Less(t, took, 3*time.Second)
}

// With a login restriction, each open session is checked again and again with a
// new connection of the service account.
func TestSessionCheck_TriesARefusedServiceAccountOncePerMinute(t *testing.T) {
	app, dir, _ := refusedLoginApp(t)
	app.loginAccess = newLoginAccess([]string{"alice"}, nil)
	check := func(session int) error {
		return app.checkSessionAccess(strconv.Itoa(session), signInAliceDN, "alice", "right")
	}
	require.NoError(t, check(0))
	refuseService(t, app, dir)

	for session := 1; session <= 4; session++ {
		require.Error(t, check(session))
	}
	assert.Equal(t, 1, serviceLogins(dir))
	_, refused := app.ldapCache.LoginRefused()
	assert.True(t, refused)

	dir.answerWith(signInServiceDN, goldap.LDAPResultSuccess)
	newMinute(app)
	require.NoError(t, check(5))
	assert.Equal(t, 2, serviceLogins(dir), "New and the lookup; the test of the account needs no login of its own")
	require.NoError(t, check(6))
	_, refused = app.ldapCache.LoginRefused()
	assert.False(t, refused)
}
