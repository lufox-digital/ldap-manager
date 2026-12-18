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

	// Only alice has a description: the other users get no record, since
	// an LDIF record needs one attribute besides the DN.
	status, body = getBody(t, app, "/export/users.ldif?show-disabled=1&columns=description", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	parsed, err := ldif.Parse(body)
	require.NoError(t, err, body)
	require.Len(t, parsed.Entries, 1, body)
	assert.Equal(t, fxAliceDN, parsed.Entries[0].Entry.DN, "LDIF keeps the DN")
	for _, a := range parsed.Entries[0].Entry.Attributes {
		assert.Equal(t, "description", a.Name)
	}

	resp, body := postExport(t, app, "/export/users.json", cookies, url.Values{"target_dn": {fxAliceDN}, "columns": {"sAMAccountName,enabled"}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	objects = nil
	require.NoError(t, json.Unmarshal([]byte(body), &objects))
	require.Len(t, objects, 1)
	assert.Equal(t, map[string]any{"sAMAccountName": objects[0]["sAMAccountName"], "enabled": true}, objects[0])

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

	for list, columns := range map[string][]templates.ExportColumnOption{
		"/users":     templates.UserExportColumns,
		"/groups":    templates.GroupExportColumns,
		"/computers": templates.ComputerExportColumns,
	} {
		status, body := getBody(t, app, list, cookies, nil)
		require.Equal(t, http.StatusOK, status)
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
