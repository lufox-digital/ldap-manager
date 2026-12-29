package web

import (
	"net/http"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A load balancer sends requests again after a complete refresh.
func TestReadiness_RecoversAfterARefusedLogin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before func(*App) // the refusal comes after this
		failed func(*App)
	}{
		{"during a refresh", func(a *App) { a.ldapCache.WarmupCache() }, func(a *App) { a.ldapCache.Refresh() }},
		{"during the warm-up", func(*App) {}, func(a *App) { a.ldapCache.WarmupCache() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, dir, _ := refusedLoginApp(t)
			ready := func() int {
				status, _ := getBody(t, app, "/health/ready", nil, nil)

				return status
			}

			tc.before(app)
			refuseService(t, app, dir)
			tc.failed(app)
			require.Equal(t, http.StatusServiceUnavailable, ready())

			dir.answerWith(signInServiceDN, goldap.LDAPResultSuccess)
			newMinute(app)
			_, _, err := app.authenticateUser(t.Context(), "alice", "right")
			require.NoError(t, err)
			app.ldapCache.Refresh()
			assert.Equal(t, http.StatusOK, ready())
		})
	}
}
