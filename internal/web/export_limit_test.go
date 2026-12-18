package web

import (
	"bytes"
	"net/http"
	"net/url"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

// TestNewApp_ExportMaxEntries checks that NewApp takes the cap from the
// options.
func TestNewApp_ExportMaxEntries(t *testing.T) {
	app, _ := newAppForCoverage(t, func(o *options.Opts) { o.ExportMaxEntries = 7 })
	assert.Equal(t, 7, app.exportMax)
}

// TestExport_MaxEntries checks EXPORT_MAX_ENTRIES at its boundary for the
// filter and the selection export in every format. The fixture holds three
// users: a cap of 3 allows them, a cap of 2 refuses them with 422 and no
// file, and 0 means no cap.
func TestExport_MaxEntries(t *testing.T) {
	selection := url.Values{"target_dn": {fxAliceDN, fxBobDN, fxCarolDN}}

	for _, format := range exportFormats {
		path := "/export/users." + string(format)

		for _, tc := range []struct {
			name    string
			max     int
			refused bool
		}{
			{name: "no cap", max: 0},
			{name: "cap equals count", max: 3},
			{name: "cap one below count", max: 2, refused: true},
		} {
			t.Run(string(format)+"/"+tc.name, func(t *testing.T) {
				app, store := setupFullTestApp(t)
				app.exportMax = tc.max
				seedExportFixture(t, app)
				cookies := createAuthSession(t, app, store)

				status, body := getBody(t, app, path+"?show-disabled=1", cookies, nil)
				resp, posted := postExport(t, app, path, cookies, selection)

				if !tc.refused {
					assert.Equal(t, http.StatusOK, status, "GET")
					assert.Contains(t, body, fxCarolDN, "GET writes every entry")
					assert.Equal(t, http.StatusOK, resp.StatusCode, "POST")
					assert.Contains(t, posted, fxCarolDN, "POST writes every entry")

					return
				}

				want := "This export holds 3 entries; this server exports at most 2 at once. " +
					"Narrow the filters or select fewer entries."
				for method, got := range map[string]string{"GET": body, "POST": posted} {
					assert.Contains(t, got, want, method)
					assert.NotContains(t, got, fxAliceDN, "%s sends no part of the file", method)
				}
				assert.Equal(t, http.StatusUnprocessableEntity, status, "GET")
				assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "POST")
				assert.Empty(t, resp.Header.Get("Content-Disposition"), "POST is no download")
			})
		}
	}
}

// TestExport_MaxEntriesPage follows the header link the way a browser
// does, asking for HTML: the refusal arrives as the app's error page with
// the reason, not as a download.
func TestExport_MaxEntriesPage(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.exportMax = 2
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	status, body := getBody(t, app, "/export/users.csv?show-disabled=1", cookies,
		map[string]string{"Accept": "text/html,application/xhtml+xml"})
	assert.Equal(t, http.StatusUnprocessableEntity, status)
	assert.Contains(t, body, "<!doctype html>")
	assert.Contains(t, body, "Too many entries")
	assert.Contains(t, body, "Narrow the filters or select fewer entries.")
	assert.NotContains(t, body, fxAliceDN)
}

// TestExport_MaxEntriesLogLine checks that a refused export is logged with
// the count it held and the cap, and names no entry.
func TestExport_MaxEntriesLogLine(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = previous })

	app, store := setupFullTestApp(t)
	app.exportMax = 2
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	status, _ := getBody(t, app, "/export/users.json?show-disabled=1", cookies, nil)
	require.Equal(t, http.StatusUnprocessableEntity, status)

	logged := buf.String()
	assert.Contains(t, logged, `"level":"warn","format":"json","user":"cn=john.doe,ou=users,dc=test,dc=com",`+
		`"type":"users","rows":3,"max":2,"filters":["show-disabled"],"message":"directory export refused: too many entries"`)
	assert.NotContains(t, logged, `"message":"directory export"`, "nothing was exported")
	assert.NotContains(t, logged, fxAliceDN)
}
