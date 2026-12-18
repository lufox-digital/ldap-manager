package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/go-ldap/ldif"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLDIFAttrValSpec derives its cases from the RFC 2849 grammar: a value
// is written as is only when it is a SAFE-STRING, which starts with a
// SAFE-INIT-CHAR (not NUL, LF, CR, space, ":" or "<") and goes on with
// SAFE-CHARs (not NUL, LF or CR), all below 0x80. Note 8 of the RFC asks
// for base64 on a value ending in a space. Other control characters are
// SAFE-CHARs, but are base64-encoded too so that no tool mangles them;
// base64 is always allowed.
func TestLDIFAttrValSpec(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		value, want string
	}{
		{"plain value", "description: plain value"},
		{"a:b<c", "description: a:b<c"},
		{"#not a comment", "description: #not a comment"},
		{"-dash", "description: -dash"},
		{"=x", "description: =x"},
		{"x;=y", "description: x;=y"},
		{" lead", "description:: IGxlYWQ="},
		{":colon", "description:: OmNvbG9u"},
		{"<lt", "description:: PGx0"},
		{"trail ", "description:: dHJhaWwg"},
		{"J\u00fcrgen", "description:: SsO8cmdlbg=="},
		{"line1\nline2", "description:: bGluZTEKbGluZTI="},
		{"a\rb", "description:: YQ1i"},
		{"a\x00b", "description:: YQBi"},
		{"\x00", "description:: AA=="},
		{"\n", "description:: Cg=="},
		{"\r", "description:: DQ=="},
		{"tab\there", "description:: dGFiCWhlcmU="},
		{"del\x7f", "description:: ZGVsfw=="},
	} {
		var buf bytes.Buffer
		writeLDIFAttrVal(&buf, "description", tc.value)
		assert.Equal(t, tc.want+"\n", buf.String(), "%q", tc.value)
	}
}

func ldifTestColumns() []exportColumn[[]string] {
	return []exportColumn[[]string]{
		{Label: "Name", Key: "cn", Attr: true, Values: func(r []string) []string { return r[1:2] }},
		{Label: "Description", Key: "description", Attr: true, Values: func(r []string) []string { return r[2:3] }},
		{Label: "Enabled", Key: "enabled", Values: func([]string) []string { return []string{"yes"} }},
		{Label: colMemberOf, Key: "memberOf", Attr: true, Multi: true, Values: func(r []string) []string { return r[3:] }},
		{Label: colDN, Key: "dn", Values: func(r []string) []string { return r[:1] }},
	}
}

// TestWriteExportLDIF_RoundTrip writes entries with every kind of unsafe
// DN and value and reads the file back with go-ldap/ldif's parser, which
// this package did not write: each DN and value must come back exactly.
func TestWriteExportLDIF_RoundTrip(t *testing.T) {
	t.Parallel()

	rows := [][]string{
		{"cn=J\u00fcrgen M\u00fcller,ou=people,dc=example,dc=org", "J\u00fcrgen M\u00fcller", " lead and trail ", "cn=a\\,b,dc=example,dc=org", "cn=c,dc=example,dc=org"},
		{"cn=plain,dc=example,dc=org", "plain", "line1\nline2", "cn=\u00e4,dc=example,dc=org"},
		{"cn=x,dc=example,dc=org", "x", ":<=+-@", "cn=y,dc=example,dc=org"},
		{"cn=empty,dc=example,dc=org", "empty", ""},
	}

	var buf bytes.Buffer
	writeExportLDIF(&buf, ldifTestColumns(), rows)
	out := buf.String()
	require.True(t, strings.HasPrefix(out, "version: 1\n"), out)
	assert.Contains(t, out, "dn:: ", "a non-ASCII DN is base64")
	assert.NotContains(t, out, "enabled", "a derived column is not an attribute")

	parsed, err := ldif.Parse(out)
	require.NoError(t, err, out)
	require.Len(t, parsed.Entries, len(rows))

	for i, row := range rows {
		e := parsed.Entries[i].Entry
		require.NotNil(t, e, "entry %d", i)
		assert.Equal(t, row[0], e.DN)
		assert.Equal(t, []string{row[1]}, e.GetAttributeValues("cn"))
		if row[2] == "" {
			assert.Empty(t, e.GetAttributeValues("description"), "an empty value is left out")
		} else {
			assert.Equal(t, []string{row[2]}, e.GetAttributeValues("description"))
		}
		assert.Equal(t, row[3:], nonNil(e.GetAttributeValues("memberOf")))
	}

	buf.Reset()
	written := writeExportLDIF(&buf, ldifTestColumns()[1:], [][]string{{"cn=a,dc=x", "a", ""}, {"cn=b,dc=x", "b", "set"}})
	assert.Equal(t, 1, written, "the records written, for the log line")
	assert.Equal(t, "version: 1\n\ndn: cn=b,dc=x\ndescription: set\n", buf.String(),
		"an entry without any exported value gets no record: RFC 2849 needs one attribute")

	buf.Reset()
	writeExportLDIF(&buf, ldifTestColumns(), nil)
	assert.Equal(t, "version: 1\n", buf.String(), "an empty result is the version line alone")
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}

	return s
}

// TestWriteExportJSON checks the JSON shape: one object per row, keys in
// column order, arrays for multi-valued columns, typed derived values, and
// no CSV formula guard.
func TestWriteExportJSON(t *testing.T) {
	t.Parallel()

	columns := []exportColumn[[]string]{
		{Label: "Name", Key: "cn", Attr: true, Values: func(r []string) []string { return r[:1] }},
		{Label: "Enabled", Key: "enabled", Values: func([]string) []string { return []string{"yes"} }, JSON: func([]string) any { return true }},
		{Label: colMemberOf, Key: "memberOf", Attr: true, Multi: true, Values: func(r []string) []string {
			if len(r) == 1 {
				return nil // a Multi column without values is [], never null
			}

			return r[1:]
		}},
	}

	var buf bytes.Buffer
	writeExportJSON(&buf, columns, [][]string{{"=x", "x;=y", "J\u00fcrgen"}, {"<b>"}})
	assert.Equal(t,
		"[\n"+
			`{"cn":"=x","enabled":true,"memberOf":["x;=y","Jürgen"]},`+"\n"+
			`{"cn":"<b>","enabled":true,"memberOf":[]}`+"\n"+
			"]\n",
		buf.String())

	buf.Reset()
	writeExportJSON(&buf, columns, nil)
	assert.Equal(t, "[]\n", buf.String())
}

var ldifDNRe = regexp.MustCompile(`(?m)^dn: (.*)$`)

// TestExport_FormatsMatchTheCSV exports every list as JSON and LDIF, as a
// filter export and as a selection, and checks that both hold the rows of
// the CSV export, with the attribute names of the directory.
func TestExport_FormatsMatchTheCSV(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, list := range []string{"/users?show-disabled=1", "/groups", "/computers"} {
		path, query, _ := strings.Cut(list, "?")
		kind := strings.TrimPrefix(path, "/")
		status, csvBody := getBody(t, app, "/export/"+kind+".csv?"+query, cookies, nil)
		require.Equal(t, http.StatusOK, status)
		wantDNs := exportColumnValues(t, csvBody, "DN")
		require.NotEmpty(t, wantDNs)

		status, body := getBody(t, app, "/export/"+kind+".json?"+query, cookies, nil)
		require.Equal(t, http.StatusOK, status, "%s json", kind)
		var objects []map[string]any
		require.NoError(t, json.Unmarshal([]byte(body), &objects), body)
		var gotDNs []string
		for _, o := range objects {
			gotDNs = append(gotDNs, o["dn"].(string))
			assert.Contains(t, o, "cn")
			assert.IsType(t, []any{}, o["memberOf"], "memberOf is an array")
		}
		assert.Equal(t, wantDNs, gotDNs, "%s json", kind)

		status, body = getBody(t, app, "/export/"+kind+".ldif?"+query, cookies, nil)
		require.Equal(t, http.StatusOK, status, "%s ldif", kind)
		parsed, err := ldif.Parse(body)
		require.NoError(t, err, body)
		gotDNs = nil
		for _, e := range parsed.Entries {
			gotDNs = append(gotDNs, e.Entry.DN)
			for _, a := range e.Entry.Attributes {
				assert.Contains(t, []string{
					"cn", "displayName", "mail", "title", "department", "description",
					"memberOf", "dNSHostName", "operatingSystem", "operatingSystemVersion",
				}, a.Name, "%s ldif: only directory attributes", kind)
			}
		}
		assert.Equal(t, wantDNs, gotDNs, "%s ldif", kind)
		assert.NotContains(t, body, fxHiddenGroupDN, "a group the viewer cannot read is left out")
	}

	resp, body := postExport(t, app, "/export/users.json", cookies, url.Values{"target_dn": {fxCarolDN, fxAliceDN, "cn=gone"}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "1", resp.Header.Get(exportOmittedHeader))
	var objects []map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &objects))
	require.Len(t, objects, 2)
	assert.Equal(t, fxAliceDN, objects[0]["dn"])
	assert.Equal(t, "=HYPERLINK(\"https://evil.example\")", objects[0]["description"], "no CSV guard in JSON")
	assert.Equal(t, true, objects[0]["enabled"])
	assert.Equal(t, false, objects[1]["enabled"], "carol is disabled")
	assert.Nil(t, objects[0]["lastLogon"], "no logon is null")

	resp, body = postExport(t, app, "/export/groups.ldif", cookies, url.Values{"target_dn": {fxMidDN}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{fxMidDN}, dnLines(body))
	assert.NotContains(t, body, "member:", "member DNs are not exported")

	status, body := getBody(t, app, "/export/groups.json?ou=ou%3Dgroups", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	objects = nil
	require.NoError(t, json.Unmarshal([]byte(body), &objects))
	var counts []float64
	for _, o := range objects {
		counts = append(counts, o["memberCount"].(float64))
	}
	assert.Equal(t, []float64{2, 0, 1, 1}, counts)
}

func dnLines(body string) []string {
	var out []string
	for _, m := range ldifDNRe.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}

	return out
}

// TestExport_FormatHeaders checks the content type and file name of every
// export route.
func TestExport_FormatHeaders(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, kind := range []string{"users", "groups", "computers"} {
		for ext, ctype := range map[string]string{
			"csv":  "text/csv; charset=utf-8",
			"json": "application/json",
			"ldif": "text/x-ldif; charset=utf-8",
		} {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/export/"+kind+"."+ext, http.NoBody)
			for _, c := range cookies {
				req.AddCookie(c)
			}
			resp, err := app.fiber.Test(req)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode, "%s.%s", kind, ext)
			assert.Equal(t, ctype, resp.Header.Get("Content-Type"), "%s.%s", kind, ext)
			assert.Equal(t, `attachment; filename="`+kind+"."+ext+`"`, resp.Header.Get("Content-Disposition"))
			assert.Equal(t, "private, no-store", resp.Header.Get("Cache-Control"))
		}
	}
}

// TestExport_FormatsDisabledAndNeedCSRF covers the JSON and LDIF routes
// with the rules of the CSV export: 403 when exports are off, and a
// selection needs the CSRF token.
func TestExport_FormatsDisabledAndNeedCSRF(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.exportDisabled = true
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, kind := range []string{"users", "groups", "computers"} {
		for _, ext := range []string{"json", "ldif"} {
			path := "/export/" + kind + "." + ext
			status, _ := getBody(t, app, path, cookies, nil)
			assert.Equal(t, http.StatusForbidden, status, "GET %s", path)
			resp, _ := postExport(t, app, path, cookies, url.Values{"target_dn": {fxAliceDN}})
			assert.Equal(t, http.StatusForbidden, resp.StatusCode, "POST %s", path)
		}
	}

	csrfApp, csrfStore := setupCSRFBulkTestApp(t)
	csrfCookies := createAuthSession(t, csrfApp, csrfStore)
	for _, ext := range []string{"json", "ldif"} {
		resp, body := postExport(t, csrfApp, "/export/users."+ext, csrfCookies, url.Values{"target_dn": {"cn=john.doe,ou=users,dc=example,dc=com"}})
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, ext)
		assert.False(t, strings.HasPrefix(body, "[") || strings.HasPrefix(body, "version:"), ext)
	}
}

// TestExport_LogLineNamesFormat pins the format in the audit line.
func TestExport_LogLineNamesFormat(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logged)
	t.Cleanup(func() { log.Logger = previous })

	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, ext := range []string{"csv", "json", "ldif"} {
		status, _ := getBody(t, app, "/export/users."+ext, cookies, nil)
		require.Equal(t, http.StatusOK, status)
		assert.Contains(t, logged.String(), `"format":"`+ext+`"`)
	}
	assert.Equal(t, 3, strings.Count(logged.String(), "directory export"))
}

// TestExportFormat_Valid pins the format set and rejects others.
func TestExportFormat_Valid(t *testing.T) {
	t.Parallel()

	for _, f := range exportFormats {
		assert.True(t, f.Valid(), f)
		assert.NotEmpty(t, f.contentType(), f)
	}
	assert.False(t, exportFormat("xml").Valid())
	assert.Empty(t, exportFormat("xml").contentType())
}
