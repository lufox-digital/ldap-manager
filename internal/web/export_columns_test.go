package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/go-ldap/ldif"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// TestExport_ColumnChoice checks the columns parameter: the chosen columns
// in the list's column order, for GET and for the selection, and the DN in
// every LDIF record even when it is not chosen.
func TestExport_ColumnChoice(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	status, body := getBody(t, app, "/export/users.csv?show-disabled=1&columns=dn,cn", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	header, records := readExport(t, body)
	assert.Equal(t, []string{"Name", "DN"}, header, "list order, not request order")
	require.Len(t, records, 3)

	status, body = getBody(t, app, "/export/groups.json?columns=memberCount", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	var objects []map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &objects))
	require.NotEmpty(t, objects)
	for _, o := range objects {
		assert.Equal(t, []string{"memberCount"}, mapKeys(o))
	}

	// Only alice has a description. LDIF keeps the DN and the name of
	// every entry, so each record has an attribute (RFC 2849).
	status, body = getBody(t, app, "/export/users.ldif?show-disabled=1&columns=description", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	parsed, err := ldif.Parse(body)
	require.NoError(t, err, body)
	require.Len(t, parsed.Entries, 3, body)
	assert.Equal(t, fxAliceDN, parsed.Entries[0].Entry.DN, "LDIF keeps the DN")
	assert.NotEmpty(t, parsed.Entries[0].Entry.GetAttributeValue("description"))
	for _, e := range parsed.Entries {
		assert.NotEmpty(t, e.Entry.GetAttributeValue("cn"), "LDIF keeps the name")
		for _, a := range e.Entry.Attributes {
			assert.Contains(t, []string{"cn", "description"}, a.Name)
		}
	}

	resp, body := postExport(t, app, "/export/users.json", cookies, url.Values{"target_dn": {fxAliceDN}, "columns": {"username,enabled"}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	objects = nil
	require.NoError(t, json.Unmarshal([]byte(body), &objects))
	require.Len(t, objects, 1)
	assert.Equal(t, map[string]any{"username": objects[0]["username"], "enabled": true}, objects[0])

	status, body = getBody(t, app, "/export/users.csv?columns=", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	header, _ = readExport(t, body)
	assert.Len(t, header, len(templates.UserExportColumns), "an empty choice means every column")
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	return keys
}

// TestExport_UnknownColumnIsRefused checks that only keys of the list's
// fixed columns are accepted, and that the answer does not echo the input.
func TestExport_UnknownColumnIsRefused(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, path := range []string{
		"/export/users.csv?columns=cn,userPassword",
		"/export/groups.json?columns=member",
		"/export/computers.ldif?columns=" + url.QueryEscape("<b>x</b>"),
		"/export/groups.csv?columns=sAMAccountName",
	} {
		status, body := getBody(t, app, path, cookies, nil)
		assert.Equal(t, http.StatusBadRequest, status, path)
		assert.NotContains(t, body, "userPassword", path)
		assert.NotContains(t, body, "<b>x", path)
	}

	resp, _ := postExport(t, app, "/export/users.csv", cookies, url.Values{"target_dn": {fxAliceDN}, "columns": {"nope"}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestExport_LogLineNamesColumns pins the chosen column keys in the audit
// line, and that no data goes with them.
func TestExport_LogLineNamesColumns(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logged)
	t.Cleanup(func() { log.Logger = previous })

	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	status, _ := getBody(t, app, "/export/users.json?columns=mail,dn", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, logged.String(), `"format":"json","columns":["mail","dn"],"user":`)
	assert.NotContains(t, logged.String(), "@")

	logged.Reset()
	status, _ = getBody(t, app, "/export/users.json", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	assert.NotContains(t, logged.String(), `"columns"`, "no choice, no columns field")
}

// TestExportColumnOptionsMatchColumns keeps the picker's options, which
// the templates package renders, equal to the columns the export writes.
func TestExportColumnOptionsMatchColumns(t *testing.T) {
	t.Parallel()

	dir := ldap_cache.New(nil)
	assert.Equal(t, templates.UserExportColumns, columnOptions(userExportColumns(dir)))
	assert.Equal(t, templates.GroupExportColumns, columnOptions(groupExportColumns(dir)))
	assert.Equal(t, templates.ComputerExportColumns, columnOptions(computerExportColumns(dir)))
}

func columnOptions[T any](columns []exportColumn[T]) []templates.ExportColumnOption {
	out := make([]templates.ExportColumnOption, 0, len(columns))
	for _, col := range columns {
		out = append(out, templates.ExportColumnOption{Key: col.Key, Label: col.Label})
	}

	return out
}

// TestExport_PickerOnListPages checks the format and column choice next
// to the export link of every list page.
func TestExport_PickerOnListPages(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	notes := map[string]string{
		"/users":     "LDIF always has the DN and Name, and leaves out Username, Enabled, Last logon.",
		"/groups":    "LDIF always has the DN and Name, and leaves out Members.",
		"/computers": "LDIF always has the DN and Name, and leaves out Account name, Enabled, Last logon.",
	}

	for list, columns := range map[string][]templates.ExportColumnOption{
		"/users":     templates.UserExportColumns,
		"/groups":    templates.GroupExportColumns,
		"/computers": templates.ComputerExportColumns,
	} {
		status, body := getBody(t, app, list, cookies, nil)
		require.Equal(t, http.StatusOK, status)
		assert.Contains(t, body, notes[list], list)
		assert.Contains(t, body, "data-export-options", list)
		for _, f := range exportFormats {
			assert.Contains(t, body, `data-export-format value="`+string(f)+`"`, list)
		}
		assert.Equal(t, len(columns), strings.Count(body, "data-export-column "), list)
		for _, col := range columns {
			assert.Contains(t, body, `value="`+col.Key+`"`, list)
		}
	}
}

// TestExport_SelectionCountsSkippedLDIFRecords covers an entry LDIF cannot
// write: without a value in any exported attribute (no cn, no chosen
// value) it gets no record, and the selection export says so in
// X-Export-Skipped, so the status line counts the records in the file.
func TestExport_SelectionCountsSkippedLDIFRecords(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	const noCNDN = "uid=nocn,ou=people,dc=test,dc=local"
	users := append(fixtureUsers(), cachetest.NewUserWithDN(noCNDN, "", "nocn", true, nil))
	cachetest.Seed(app.ldapCache, users, fixtureGroups(), nil)
	cookies := createAuthSession(t, app, store)

	form := url.Values{"target_dn": {fxAliceDN, noCNDN}, "columns": {"mail"}}
	resp, body := postExport(t, app, "/export/users.ldif", cookies, form)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "0", resp.Header.Get(exportOmittedHeader))
	assert.Equal(t, "1", resp.Header.Get(exportSkippedHeader))
	assert.Equal(t, []string{fxAliceDN}, dnLines(body))

	resp, _ = postExport(t, app, "/export/users.json", cookies, form)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "0", resp.Header.Get(exportSkippedHeader), "JSON writes every entry")
}
