package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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

func guestApp(t *testing.T, scope options.AnonymousBrowsing, trustedProxies ...string) *App {
	t.Helper()

	app, err := NewApp(&options.Opts{
		LDAP:            ldap.Config{Server: unreachableLDAPServer, BaseDN: accessBaseDN},
		PinnedPath:      "none",
		SessionDuration: time.Hour,
		Anonymous:       scope,
		TrustedProxies:  trustedProxies,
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

	_, err := newGuestDirectory("ldap://x", nil, options.AnonymousBrowsing{Enabled: true, BaseDN: accessBaseDN, Attributes: []string{"cn", "ipaTokenOTPkey"}})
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

// A blank value names no entry: the link to it would have no text.
func TestGuestEntry_LabelSkipsBlankValues(t *testing.T) {
	t.Parallel()

	g := testGuests(t, "displayName", "cn")
	snapshot := &guestSnapshot{}
	g.collect(snapshot, []*goldap.Entry{
		goldap.NewEntry("uid=a,"+accessBaseDN, map[string][]string{"displayName": {" "}, "cn": {"Ada"}}),
		goldap.NewEntry("uid=b,"+accessBaseDN, map[string][]string{"displayName": {" "}}),
	})

	require.Len(t, snapshot.entries, 2)
	assert.Equal(t, "Ada", snapshot.entries[0].label())
	assert.Equal(t, "Unnamed entry", snapshot.entries[1].label())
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
	assert.WithinDuration(t, time.Now().Add(30*time.Second), g.expires, 3*time.Second)

	fail, g.expires = errors.New("bind refused"), time.Time{}

	for range 3 {
		snapshot, err := g.load()
		require.Error(t, err)
		assert.Nil(t, snapshot)
	}

	assert.Equal(t, 2, reads)
	assert.WithinDuration(t, time.Now().Add(5*time.Second), g.expires, 3*time.Second)
}

func TestGuestDirectory_ConcurrentVisitorsShareOneReading(t *testing.T) {
	t.Parallel()

	var reads atomic.Int32

	g := testGuests(t, "cn")
	g.read = func(context.Context) (*guestSnapshot, error) {
		reads.Add(1)
		time.Sleep(50 * time.Millisecond)

		return &guestSnapshot{entries: []guestEntry{{id: "1"}}}, nil
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			_, err := g.load()
			assert.NoError(t, err)
		})
	}

	wg.Wait()
	assert.EqualValues(t, 1, reads.Load())
}

// An entry whose DN does not compare as below the base is dropped, and the log
// names that cause when nothing else is left.
func TestGuestDirectory_EntriesOutsideTheBaseAreNamedAsCause(t *testing.T) {
	t.Parallel()

	g := testGuests(t, "cn")
	g.read = func(context.Context) (*guestSnapshot, error) {
		snapshot := &guestSnapshot{}
		g.collect(snapshot, []*goldap.Entry{goldap.NewEntry("cn=a,dc=other", map[string][]string{"cn": {"a"}})})

		return snapshot, nil
	}

	_, err := g.load()
	require.ErrorIs(t, err, errGuestOutside)
}

// The guest connection uses the TLS settings of the other LDAP connections.
func TestNewGuests_TakesTheTLSSettings(t *testing.T) {
	t.Parallel()

	opts := &options.Opts{
		LDAP:      ldap.Config{Server: "ldaps://x", BaseDN: accessBaseDN},
		Anonymous: options.AnonymousBrowsing{Enabled: true, BaseDN: accessBaseDN, Attributes: []string{"cn"}},
	}

	g, err := newGuests(opts)
	require.NoError(t, err)
	assert.Nil(t, g.tlsConfig)

	opts.TLSMinVersion = tls.VersionTLS13
	g, err = newGuests(opts)
	require.NoError(t, err)
	require.NotNil(t, g.tlsConfig)
	assert.Equal(t, uint16(tls.VersionTLS13), g.tlsConfig.MinVersion)
}

func TestGuestDirectory_NothingVisibleIsAFailure(t *testing.T) {
	t.Parallel()

	g := testGuests(t, "cn")
	g.read = func(context.Context) (*guestSnapshot, error) { return &guestSnapshot{}, nil }

	snapshot, err := g.load()
	require.ErrorIs(t, err, errGuestEmpty)
	assert.Nil(t, snapshot)
}

// A server that accepts the connection and never answers ends at the deadline.
func TestGuestDirectory_SilentServerEndsAtTheDeadline(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig

	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })

	g := testGuests(t, "cn")
	g.server = "ldap://" + l.Addr().String()

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := g.readAnonymously(ctx)
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the reading outlives its deadline")
	}
}

// Every place that cuts something says so: the values of a cell, the values of
// an attribute, a range of the directory and the list of entries.
func TestGuest_TruncationIsStated(t *testing.T) {
	app := guestApp(t, options.AnonymousBrowsing{
		Enabled: true, BaseDN: accessBaseDN, Attributes: []string{"cn", "member", "uniqueMember", "jpegPhoto"},
	})

	values := make([]string, directoryValueCap+100)
	for i := range values {
		values[i] = fmt.Sprintf("value-%03d", i)
	}

	app.guests.read = func(context.Context) (*guestSnapshot, error) {
		snapshot := &guestSnapshot{truncated: true}
		app.guests.collect(snapshot, []*goldap.Entry{goldap.NewEntry("cn=g,"+accessBaseDN, map[string][]string{
			"cn": {"g"}, "member": values, "uniqueMember;range=0-299": values, "jpegPhoto": {"\xff\xd8"},
		})})

		return snapshot, nil
	}

	get := func(path string) string {
		resp, err := app.fiber.Test(httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
		require.NoError(t, err)

		return readBody(t, resp)
	}

	app.attributeLabels = map[string]string{"member": "People"}

	list := get("/guest")
	assert.Contains(t, list, ">People<")
	assert.Equal(t, 2*guestCellCap, strings.Count(list, "value-"))
	assert.Contains(t, list, "+295 more")
	assert.Contains(t, list, "and more")
	assert.Contains(t, list, "the list may be incomplete")

	entry := get("/guest/entry/" + app.guests.idOf("cn=g,"+accessBaseDN))
	assert.Contains(t, entry, ">People<")
	assert.Equal(t, 2*directoryValueCap, strings.Count(entry, "value-"))
	assert.Contains(t, entry, "+100 more")

	answer := get("/api/guest.json")
	assert.Contains(t, answer, `"incomplete":true`)
	assert.Contains(t, answer, `"truncated":["member","uniqueMember","jpegPhoto"]`)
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

	resp, err = app.fiber.Test(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/guest.json", http.NoBody))
	require.NoError(t, err)
	body = readBody(t, resp)
	assert.Equal(t, guestListCap, strings.Count(body, `"id":`))
	assert.Contains(t, body, fmt.Sprintf(`"total":%d`, guestListCap+5))
}
