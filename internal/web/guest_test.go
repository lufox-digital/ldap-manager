package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

var guestRoutes = map[string]bool{"/guest": true, "/guest/entry/:id": true, "/api/guest.json": true}

// assertGuestRoutesOnly sends a request without a session to every route of
// app: only the guest routes and the public ones may answer it.
func assertGuestRoutesOnly(t *testing.T, app *App) {
	t.Helper()

	public := map[string]bool{"/login": true, "/logout": true, "/health": true, "/health/ready": true, "/health/live": true}
	checked := 0

	for _, route := range app.fiber.GetRoutes(true) {
		if public[route.Path] || guestRoutes[route.Path] || strings.HasPrefix(route.Path, "/static") || route.Method == http.MethodHead {
			continue
		}

		checked++

		path := strings.ReplaceAll(strings.ReplaceAll(route.Path, "*", "x"), ":id", "x")
		resp, err := app.fiber.Test(httptest.NewRequestWithContext(t.Context(), route.Method, path, http.NoBody))
		require.NoError(t, err)
		_ = resp.Body.Close()

		assert.Equal(t, http.StatusSeeOther, resp.StatusCode, route.Method+" "+path)
		assert.Equal(t, "/login", resp.Header.Get("Location"), route.Method+" "+path)
	}

	assert.Greater(t, checked, 20)

	for path := range guestRoutes {
		resp, err := app.fiber.Test(httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, http.NoBody))
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, "/login", resp.Header.Get("Location"), "POST "+path)
	}
}

func guestApp(t *testing.T, scope options.AnonymousBrowsing) *App {
	t.Helper()

	app, err := NewApp(&options.Opts{
		LDAP:            ldap.Config{Server: unreachableLDAPServer, BaseDN: accessBaseDN},
		PinnedPath:      "none",
		SessionDuration: time.Hour,
		Anonymous:       scope,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })

	return app
}

func TestGuest_OffByDefault(t *testing.T) {
	app := guestApp(t, options.AnonymousBrowsing{})

	for _, path := range []string{"/guest", "/guest/entry/x", "/api/guest.json"} {
		_, location := getWith(t, app, path, nil)
		assert.Equal(t, "/login", location, path)
	}

	resp, err := app.fiber.Test(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/login", http.NoBody))
	require.NoError(t, err)
	assert.NotContains(t, readBody(t, resp), "/guest")
}

func TestNewGuestDirectory_RefusesSecrets(t *testing.T) {
	t.Parallel()

	_, err := newGuestDirectory("ldap://x", nil, options.AnonymousBrowsing{Enabled: true, BaseDN: accessBaseDN, Attributes: []string{"cn", "userPassword"}})
	require.ErrorContains(t, err, "holds a secret")
}

func testGuests(t *testing.T, attributes ...string) *guestDirectory {
	t.Helper()

	g, err := newGuestDirectory("ldap://x", nil, options.AnonymousBrowsing{Enabled: true, BaseDN: accessBaseDN, Attributes: attributes})
	require.NoError(t, err)

	return g
}

// The scope holds even when the server answers with more than was asked for.
func TestGuestDirectory_CollectAppliesTheScope(t *testing.T) {
	t.Parallel()

	g := testGuests(t, "cn", "telephoneNumber")
	snapshot := &guestSnapshot{}
	g.collect(snapshot, []*goldap.Entry{
		goldap.NewEntry("uid=a,"+accessBaseDN, map[string][]string{"CN": {"Ada"}, "cn;lang-de": {"Ada-de"}, "uid": {"a"}, "mail": {"a@x"}}),
		goldap.NewEntry("uid=b,dc=other", map[string][]string{"cn": {"Outside"}}),
		goldap.NewEntry("uid=c,"+accessBaseDN, map[string][]string{"mail": {"c@x"}}),
	})

	require.Len(t, snapshot.entries, 1)

	entry := snapshot.entries[0]
	require.Len(t, entry.attributes, 1)
	assert.Equal(t, "cn", entry.attributes[0].Name)
	assert.Len(t, entry.attributes[0].Values, 2)
	assert.Regexp(t, "^[0-9a-f]{32}$", entry.id)
	assert.Empty(t, snapshot.search("a@x"))
	assert.NotEqual(t, entry.id, testGuests(t, "cn").idOf("uid=a,"+accessBaseDN), "the key differs per process")
}

func TestGuestDirectory_CapsOneReading(t *testing.T) {
	t.Parallel()

	g := testGuests(t, "cn")
	entries := make([]*goldap.Entry, guestDirectoryCap+1)

	for i := range entries {
		entries[i] = goldap.NewEntry(fmt.Sprintf("cn=%d,%s", i, accessBaseDN), map[string][]string{"cn": {"x"}})
	}

	snapshot := &guestSnapshot{}
	g.collect(snapshot, entries)
	assert.Len(t, snapshot.entries, guestDirectoryCap)
	assert.True(t, snapshot.truncated)
}

// Visitors share one reading, also a failed one, and a failure drops the
// entries of the reading before it.
func TestGuestDirectory_LoadIsShared(t *testing.T) {
	t.Parallel()

	reads, fail := 0, error(nil)
	g := testGuests(t, "cn")
	g.read = func(context.Context) (*guestSnapshot, error) {
		reads++

		return &guestSnapshot{entries: []guestEntry{{id: "1"}}}, fail
	}

	for range 3 {
		snapshot, err := g.load()
		require.NoError(t, err)
		require.Len(t, snapshot.entries, 1)
	}

	assert.Equal(t, 1, reads)

	fail, g.expires = errors.New("bind refused"), time.Time{}

	for range 3 {
		snapshot, err := g.load()
		require.Error(t, err)
		assert.Nil(t, snapshot)
	}

	assert.Equal(t, 2, reads)
}

func TestGuest_ListIsCappedAndEscaped(t *testing.T) {
	app := guestApp(t, options.AnonymousBrowsing{Enabled: true, BaseDN: accessBaseDN, Attributes: []string{"cn"}})
	app.guests.read = func(context.Context) (*guestSnapshot, error) {
		snapshot := &guestSnapshot{}
		for i := range guestListCap + 5 {
			app.guests.collect(snapshot, []*goldap.Entry{
				goldap.NewEntry(fmt.Sprintf("cn=%d,%s", i, accessBaseDN), map[string][]string{"cn": {fmt.Sprintf("<b>n%d", i)}}),
			})
		}

		return snapshot, nil
	}

	resp, err := app.fiber.Test(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/guest?q=%3Cb%3E", http.NoBody))
	require.NoError(t, err)
	body := readBody(t, resp)

	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Empty(t, resp.Cookies(), "a visitor gets no session")
	assert.Equal(t, guestListCap, strings.Count(body, "/guest/entry/"))
	assert.Contains(t, body, fmt.Sprintf("Showing the first %d of %d entries", guestListCap, guestListCap+5))
	assert.NotContains(t, body, "<b>")
}
