package web

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

const (
	fxWs01DN = "cn=ws01,ou=computers,dc=test,dc=local"
	fxSrv1DN = "cn=srv1,ou=servers,dc=test,dc=local"
	// fxHiddenGroupDN is named by a memberOf value but missing from the
	// viewer's snapshot, as a group the viewer may not read would be.
	fxHiddenGroupDN = "cn=grp-hidden,ou=groups,dc=test,dc=local"
)

// seedExportFixture seeds the directory fixture plus two computers, a
// formula-shaped description and a memberOf value naming a group outside
// the snapshot.
func seedExportFixture(t *testing.T, app *App) {
	t.Helper()

	users := fixtureUsers()
	users[0].Description = "=HYPERLINK(\"https://evil.example\")"
	users[0].Groups = []string{fxMidDN, fxHiddenGroupDN}
	groups := fixtureGroups()
	groups = append(groups, fixtureGroup("cn=grp-team,ou=groups,dc=test,dc=local", "grp-team", []string{fxAliceDN}, nil))
	computers := []ldap.Computer{
		cachetest.NewComputerWithDN(fxWs01DN, "ws01", "ws01$", true, []string{fxOtherDN}),
		cachetest.NewComputerWithDN(fxSrv1DN, "srv1", "srv1$", false, nil),
	}
	cachetest.Seed(app.ldapCache, users, groups, computers)
}

// readExport parses an export body: it must start with the UTF-8 BOM and
// hold a header record.
func readExport(t *testing.T, body string) (header []string, records [][]string) {
	t.Helper()

	require.True(t, strings.HasPrefix(body, "\uFEFF"), "export must start with a UTF-8 BOM")
	all, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\uFEFF"))).ReadAll()
	require.NoError(t, err)
	require.NotEmpty(t, all, "export must hold a header record")

	return all[0], all[1:]
}

// exportColumnValues returns the values of the named column.
func exportColumnValues(t *testing.T, body, column string) []string {
	t.Helper()

	header, records := readExport(t, body)
	idx := -1
	for i, h := range header {
		if h == column {
			idx = i
		}
	}
	require.GreaterOrEqual(t, idx, 0, "column %q in %v", column, header)

	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r[idx])
	}

	return out
}

var listRowCheckRe = regexp.MustCompile(`class="list-row__check" data-bulk value="([^"]+)"`)

// listedDNs returns the DNs of the rows a list page renders.
func listedDNs(t *testing.T, app *App, path string, cookies []*http.Cookie) []string {
	t.Helper()

	status, body := getBody(t, app, path, cookies, nil)
	require.Equal(t, http.StatusOK, status, "GET %s", path)

	var out []string
	for _, m := range listRowCheckRe.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}

	return out
}

func postExport(t *testing.T, app *App, path string, cookies []*http.Cookie, form url.Values) (*http.Response, string) {
	t.Helper()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp, string(body)
}

// exportPathFor is the export address of a list page path such as "/users".
func exportPathFor(list string) string {
	return "/export" + list + ".csv"
}

func TestCSVSafeCell(t *testing.T) {
	t.Parallel()

	for _, in := range []string{
		"=1+1", "+49 30 1234", "-2", "@SUM(A1)", "\tx", "\rx", "\nx",
		"\uFF1D1+1", "\uFF0B1", "\uFF0D1", "\uFF20x",
	} {
		assert.Equal(t, "'"+in, csvSafeCell(in), "%q starts like a formula", in)
	}

	for _, in := range []string{
		"", "plain", "Jürgen Müller", "a=b", "x; y", "a,b", "'quoted",
		// A comma never splits a quoted field, so text after it is left.
		"Pauschale 50,-", "x,=1", "x,  -1", `cn=a\, -b,dc=test`,
	} {
		assert.Equal(t, in, csvSafeCell(in), "%q is left as it is", in)
	}

	// Text after a ";", and spaces before the formula character: a
	// spreadsheet that trims spaces would otherwise see the formula. The
	// apostrophe goes right before it, so a trimmed cell starts with it.
	for in, want := range map[string]string{
		" =y":      " '=y",
		"x; =y":    "x; '=y",
		"x;  -1":   "x;  '-1",
		"x;=y":     "x;'=y",
		"=1;=2,+3": "'=1;'=2,+3",
		// A line break ends the row for a reader that ignores the quotes,
		// so the next line starts a cell too.
		"line1\n=cmd()":    "line1\n'=cmd()",
		"line1\r\n =cmd()": "line1\r\n '=cmd()",
		"x;\n-1":           "x;\n'-1",
		"line1\nline2":     "line1\nline2",
		// A quote in a value is written doubled, and a reader that ignores
		// the quotes may drop it, so quotes are skipped like spaces.
		"x;\"=1":     "x;\"'=1",
		"a\n\"=1":    "a\n\"'=1",
		"\"=1":       "\"'=1",
		"x; \" \"-1": "x; \" \"'-1",
		"say \"hi\"": "say \"hi\"",
	} {
		assert.Equal(t, want, csvSafeCell(in), "%q", in)
	}
}

func TestWriteExportCSV(t *testing.T) {
	t.Parallel()

	columns := []exportColumn[[]string]{
		{Label: "Name", Values: func(r []string) []string { return r[:1] }},
		{Label: "Values", Values: func(r []string) []string { return r[1:] }},
	}

	var buf bytes.Buffer
	writeExportCSV(&buf, columns, [][]string{
		{`He said "hi"`, "a", "b"},
		{"Jürgen Müller", "line1\nline2"},
		{"=cmd()", "x;=y"},
		{"solo"},
	})

	want := "\uFEFF" +
		"\"Name\",\"Values\"\r\n" +
		"\"He said \"\"hi\"\"\",\"a; b\"\r\n" +
		"\"Jürgen Müller\",\"line1\nline2\"\r\n" +
		"\"'=cmd()\",\"x;'=y\"\r\n" +
		"\"solo\",\"\"\r\n"
	assert.Equal(t, want, buf.String())

	buf.Reset()
	writeExportCSV(&buf, columns, nil)
	assert.Equal(t, "\uFEFF\"Name\",\"Values\"\r\n", buf.String(), "an empty result is the header alone")
}

// TestExport_FilterExportMatchesList proves the filter export holds
// exactly the rows the list page renders for the same query parameters.
func TestExport_FilterExportMatchesList(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, qs := range []string{
		"/users", "/users?show-disabled=1", "/users?ou=ou%3Dpeople", "/users?memberOf=" + url.QueryEscape(fxMidDN),
		"/users?show-disabled=1&ou=ou%3Dpeople&last-logon=never",
		"/groups", "/groups?ou=ou%3Dteams", "/groups?member=" + url.QueryEscape(fxAliceDN),
		"/computers", "/computers?ou=ou%3Dservers",
		"/users?ou=ou%3Dnowhere",
	} {
		t.Run(qs, func(t *testing.T) {
			path, query, _ := strings.Cut(qs, "?")
			exportPath := exportPathFor(path)
			if query != "" {
				exportPath += "?" + query
			}

			status, body := getBody(t, app, exportPath, cookies, nil)
			require.Equal(t, http.StatusOK, status)
			assert.Equal(t, sorted(listedDNs(t, app, qs, cookies)), sorted(exportColumnValues(t, body, "DN")))
		})
	}
}

var searchItemRe = regexp.MustCompile(`data-search-text="([^"]*)"`)

// TestExport_TypedSearchMatchesListFilter proves that "q" keeps the rows
// the list's text filter keeps. The rule below is the one in
// static/js/v2-search-filter.js: the trimmed, lower-cased query is
// contained in the lower-cased data-search-text of the row.
func TestExport_TypedSearchMatchesListFilter(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, page := range []string{"/users?show-disabled=1", "/groups", "/computers"} {
		status, html := getBody(t, app, page, cookies, nil)
		require.Equal(t, http.StatusOK, status)
		texts := searchItemRe.FindAllStringSubmatch(html, -1)
		dns := listRowCheckRe.FindAllStringSubmatch(html, -1)
		require.Len(t, dns, len(texts), "one search text per row on %s", page)

		for _, q := range []string{"alice", "  ALICE ", "usr-", "OU=PEOPLE", "ws01", "grp-team", "nothing-matches", " "} {
			t.Run(page+" q="+q, func(t *testing.T) {
				var want []string
				query := strings.ToLower(strings.TrimSpace(q))
				for i, m := range texts {
					haystack := strings.ToLower(htmlUnescape(m[1]))
					if strings.Contains(haystack, query) {
						want = append(want, dns[i][1])
					}
				}

				path, query2, _ := strings.Cut(page, "?")
				v, err := url.ParseQuery(query2)
				require.NoError(t, err)
				v.Set("q", q)

				status, body := getBody(t, app, exportPathFor(path)+"?"+v.Encode(), cookies, nil)
				require.Equal(t, http.StatusOK, status)
				assert.Equal(t, sorted(want), sorted(exportColumnValues(t, body, "DN")))
			})
		}
	}
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&#34;", `"`, "&#39;", "'", "&quot;", `"`).Replace(s)
}

// TestExport_Selection covers the selection export: duplicates count once,
// DNs outside the viewer's snapshot or of another type are left out and
// counted, and read-only mode keeps the export.
func TestExport_Selection(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "writable", true: "read-only"}[readOnly], func(t *testing.T) {
			app, store := setupFullTestApp(t)
			app.readOnlyMode = readOnly
			seedExportFixture(t, app)
			cookies := createAuthSession(t, app, store)

			resp, body := postExport(t, app, "/export/users.csv", cookies, url.Values{"target_dn": {
				fxAliceDN, fxCarolDN, fxAliceDN, fxMidDN, "cn=nobody,ou=people,dc=test,dc=local",
			}})
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, "2", resp.Header.Get(exportOmittedHeader), "a group DN and an unknown DN are left out")
			assert.Equal(t, []string{fxAliceDN, fxCarolDN}, exportColumnValues(t, body, "DN"))

			resp, body = postExport(t, app, "/export/groups.csv", cookies, url.Values{"target_dn": {fxMidDN, fxAliceDN}})
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, "1", resp.Header.Get(exportOmittedHeader))
			assert.Equal(t, []string{fxMidDN}, exportColumnValues(t, body, "DN"))

			resp, body = postExport(t, app, "/export/computers.csv", cookies, url.Values{"target_dn": {fxSrv1DN}})
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, "0", resp.Header.Get(exportOmittedHeader))
			assert.Equal(t, []string{fxSrv1DN}, exportColumnValues(t, body, "DN"))
		})
	}
}

func TestExport_EmptySelectionIsRefused(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	resp, _ := postExport(t, app, "/export/users.csv", cookies, url.Values{})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestExport_Columns pins the response headers and the cell values: the
// formula guard, multi-valued membership from both sources with groups
// outside the snapshot left out, and the member count.
func TestExport_Columns(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/export/users.csv?show-disabled=1", http.NoBody)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := app.fiber.Test(req)
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.Equal(t, "text/csv; charset=utf-8", resp.Header.Get("Content-Type"))
	assert.Equal(t, `attachment; filename="users.csv"`, resp.Header.Get("Content-Disposition"))
	assert.Equal(t, "private, no-store", resp.Header.Get("Cache-Control"))

	header, records := readExport(t, string(raw))
	assert.Equal(t, []string{
		"Name", "Username", "Display name", "Email", "Title", "Department", "Description",
		"Enabled", "Last logon", "Member of", "DN",
	}, header)
	require.Len(t, records, 3)

	alice := records[0]
	assert.Equal(t, "usr-alice", alice[0])
	assert.Equal(t, "'=HYPERLINK(\"https://evil.example\")", alice[6])
	assert.Equal(t, "yes", alice[7])
	// memberOf names grp-mid and the hidden group; grp-team lists alice in
	// its member list only. The hidden group is not in the snapshot.
	assert.Equal(t, "cn=grp-mid,ou=groups,dc=test,dc=local; cn=grp-team,ou=groups,dc=test,dc=local", alice[9])
	assert.NotContains(t, string(raw), fxHiddenGroupDN)
	assert.Equal(t, "no", records[2][7], "carol is disabled")

	status, body := getBody(t, app, "/export/groups.csv?ou=ou%3Dgroups", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []string{"2", "0", "1", "1"}, exportColumnValues(t, body, "Members"), "grp-mid, grp-other, grp-root, grp-team")
	assert.Equal(t, []string{fxRootDN, "", "", ""}, exportColumnValues(t, body, "Member of"))
}

// TestExport_Disabled proves DISABLE_EXPORT removes both the routes and the
// controls.
func TestExport_Disabled(t *testing.T) {
	app, store := setupFullTestApp(t)
	app.exportDisabled = true
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, list := range []string{"/users", "/groups", "/computers"} {
		status, body := getBody(t, app, exportPathFor(list), cookies, nil)
		assert.Equal(t, http.StatusForbidden, status, "GET %s", exportPathFor(list))
		assert.NotContains(t, body, "\uFEFF")

		resp, _ := postExport(t, app, exportPathFor(list), cookies, url.Values{"target_dn": {fxAliceDN}})
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "POST %s", exportPathFor(list))

		status, body = getBody(t, app, list, cookies, nil)
		require.Equal(t, http.StatusOK, status)
		assert.NotContains(t, body, "data-export-link")
		assert.NotContains(t, body, "data-bulk-export")
		assert.Contains(t, body, "data-bulk-writes", "the write actions stay")
	}
}

// TestExport_ControlsOnListPages pins the controls the export adds while
// writes are allowed: the filter export link carrying the list's filters,
// and the export marker beside the write marker.
func TestExport_ControlsOnListPages(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	status, body := getBody(t, app, "/users?ou=ou%3Dpeople&show-disabled=1", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, `href="/export/users.csv?ou=ou%3Dpeople&amp;show-disabled=1"`)
	assert.Contains(t, body, `data-bulk-export="4096"`)
	assert.Contains(t, body, "data-bulk-writes")

	for _, list := range []string{"/groups", "/computers"} {
		status, body = getBody(t, app, list, cookies, nil)
		require.Equal(t, http.StatusOK, status)
		assert.Contains(t, body, `href="`+exportPathFor(list)+`"`)
	}
}

// TestExport_LogLine checks the audit line: viewer, type, row count and the
// names of the filters, never their values or the exported entries.
func TestExport_LogLine(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = previous })

	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	status, _ := getBody(t, app, "/export/users.csv?ou=ou%3Dpeople&q=alice", cookies, nil)
	require.Equal(t, http.StatusOK, status)
	resp, _ := postExport(t, app, "/export/groups.csv", cookies, url.Values{"target_dn": {fxMidDN, "cn=gone"}})
	require.Equal(t, http.StatusOK, resp.StatusCode)

	logged := buf.String()
	assert.Contains(t, logged, `"user":"cn=john.doe,ou=users,dc=test,dc=com","type":"users","rows":1,"omitted":0,"filters":["ou","q"],"message":"directory export"`)
	assert.Contains(t, logged, `"type":"groups","rows":1,"omitted":1,"filters":["selection"],"message":"directory export"`)
	for _, value := range []string{"ou=people", "alice", fxMidDN, "cn=gone"} {
		assert.NotContains(t, logged, value)
	}
}

// TestExport_SelectionNeedsCSRFToken runs the selection export through the
// real RequireAuth and CSRF chain: without a token it is refused, with the
// token the list page exposes it is answered.
func TestExport_SelectionNeedsCSRFToken(t *testing.T) {
	app, store := setupCSRFBulkTestApp(t)
	cookies := createAuthSession(t, app, store)
	form := url.Values{"target_dn": {"cn=john.doe,ou=users,dc=example,dc=com"}}

	resp, body := postExport(t, app, "/export/users.csv", cookies, form)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.NotContains(t, body, "\uFEFF")

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/users", http.NoBody)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	getResp, err := app.fiber.Test(req)
	require.NoError(t, err)
	page, err := io.ReadAll(getResp.Body)
	require.NoError(t, err)
	_ = getResp.Body.Close()
	m := dataCSRFRe.FindSubmatch(page)
	require.NotNil(t, m)
	cookies = append(cookies, getResp.Cookies()...)

	form.Set("csrf_token", string(m[1]))
	resp, body = postExport(t, app, "/export/users.csv", cookies, form)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, strings.HasPrefix(body, "\uFEFF"))
}

// TestWriteExportCSV_NoFormulaAfterSeparator reads the export the two
// ways a spreadsheet may: as a comma-separated file that honours the
// quotes, and the way a ";" locale reads it, ignoring the quotes and
// cutting at every ";" and line break. In neither may a cell start (after
// spaces and the quote) with a formula character, so a value such as
// "x;=1+1;" or "x\n=cmd()" cannot become a cell that holds a formula.
func TestWriteExportCSV_NoFormulaAfterSeparator(t *testing.T) {
	t.Parallel()

	columns := []exportColumn[string]{{Label: "Value", Values: func(r string) []string { return []string{r} }}}
	values := []string{
		"x;=1+1;", "a;+1", "a;-1", "a;@SUM(A1)", "a;\tx", "a;\rx", "a;\nx",
		"a;\uFF1D1", "=1;=2,+3", "x;;=y", "x; =1+1", "a;  -1", " =y",
		`cn=a\;=b,dc=test`, "line1\n=cmd()", "line1\r\n =cmd()", "x;\r+1",
		"x;\"=1", "a\n\"=1", "\"=1",
	}

	var buf bytes.Buffer
	writeExportCSV(&buf, columns, values)

	startsLikeFormula := func(cell string) bool {
		r, _ := utf8.DecodeRuneInString(strings.TrimLeft(cell, "\" "))

		return strings.ContainsRune("=+-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20", r)
	}

	_, records := readExport(t, buf.String())
	for _, rec := range records {
		for _, cell := range rec {
			assert.False(t, startsLikeFormula(cell), "comma reader: cell %q starts like a formula", cell)
		}
	}

	semicolonReader := func(r rune) bool { return r == ';' || r == '\r' || r == '\n' }
	for _, cell := range strings.FieldsFunc(strings.TrimPrefix(buf.String(), "\uFEFF"), semicolonReader) {
		assert.False(t, startsLikeFormula(cell), "\";\" reader: cell %q starts like a formula", cell)
	}
}

// TestExport_SelectionCostDoesNotGrowWithDirectory pins that a selection
// export looks each DN up in the directory index instead of copying the
// whole directory once per selected DN: 150 DNs against 20,000 users must
// stay far below what one copy per DN allocates.
func TestExport_SelectionCostDoesNotGrowWithDirectory(t *testing.T) {
	app, store := setupFullTestApp(t)
	users := make([]ldap.User, 0, 20000)
	for i := range 20000 {
		users = append(users, cachetest.NewUserWithDN(fmt.Sprintf("cn=u%05d", i), fmt.Sprintf("u%05d", i), fmt.Sprintf("u%05d", i), true, nil))
	}
	cachetest.Seed(app.ldapCache, users, nil, nil)
	cookies := createAuthSession(t, app, store)

	form := url.Values{}
	for i := range 150 {
		form.Add("target_dn", fmt.Sprintf("cn=u%05d", i*100))
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	resp, body := postExport(t, app, "/export/users.csv", cookies, form)
	runtime.ReadMemStats(&after)

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Len(t, exportColumnValues(t, body, "DN"), 150)
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(64<<20), "a 150-DN selection allocated %d bytes", allocated)
}

// TestExportUserByDN_LeavesOutComputerAccounts pins that a selected DN
// the computer cache holds is not exported as a user, as FindUsers leaves
// it out of the users list: Active Directory lists computer accounts among
// the users. It seeds the Manager directly, because the handler tests'
// snapshot copy already drops such DNs.
func TestExportUserByDN_LeavesOutComputerAccounts(t *testing.T) {
	t.Parallel()

	dir := ldap_cache.New(nil)
	cachetest.Seed(dir,
		[]ldap.User{
			cachetest.NewUserWithDN(fxAliceDN, "usr-alice", "alice", true, nil),
			cachetest.NewUserWithDN(fxWs01DN, "ws01", "ws01$", true, nil),
		},
		nil,
		[]ldap.Computer{cachetest.NewComputerWithDN(fxWs01DN, "ws01", "ws01$", true, nil)},
	)

	u, ok := exportUserByDN(dir, fxAliceDN)
	require.True(t, ok)
	assert.Equal(t, fxAliceDN, u.DN())

	_, ok = exportUserByDN(dir, fxWs01DN)
	assert.False(t, ok, "a computer account is not a user")

	_, ok = exportUserByDN(dir, "cn=nobody,dc=test,dc=local")
	assert.False(t, ok)
}

// TestWriteExportCSV_DNColumns pins that the DN and "Member of" columns
// get the same guard as every other column: a DN with an escaped comma
// stays exact, and one with an escaped ";" followed by a formula character
// is neutralised, because a ";" locale splits there.
func TestWriteExportCSV_DNColumns(t *testing.T) {
	t.Parallel()

	const commaDN = `cn=Pauschale 50\,-,ou=people,dc=test,dc=local`
	const spaceDN = `cn=a\, -b,ou=people,dc=test,dc=local`
	const semiDN = `cn=a\;=b,ou=groups,dc=test,dc=local`
	columns := []exportColumn[[]string]{
		{Label: colMemberOf, Values: func(r []string) []string { return r[1:] }},
		{Label: colDN, Values: func(r []string) []string { return r[:1] }},
	}

	var buf bytes.Buffer
	writeExportCSV(&buf, columns, [][]string{{commaDN, spaceDN}, {semiDN, semiDN}, {"=x", "-y"}})

	_, records := readExport(t, buf.String())
	require.Len(t, records, 3)
	assert.Equal(t, []string{spaceDN, commaDN}, records[0], "an escaped comma stays exact")
	assert.Equal(t, []string{`cn=a\;'=b,ou=groups,dc=test,dc=local`, `cn=a\;'=b,ou=groups,dc=test,dc=local`}, records[1],
		"an escaped \";\" followed by a formula character is neutralised")
	assert.Equal(t, []string{"'-y", "'=x"}, records[2])
}

// TestExport_SelectedDNStaysExact exports a user whose DN holds an escaped
// comma followed by "-" and checks the DN column against the directory.
func TestExport_SelectedDNStaysExact(t *testing.T) {
	app, store := setupFullTestApp(t)
	const dn = `cn=Pauschale 50\,-,ou=people,dc=test,dc=local`
	cachetest.Seed(app.ldapCache, []ldap.User{cachetest.NewUserWithDN(dn, "Pauschale 50,-", "pauschale", true, nil)}, nil, nil)
	cookies := createAuthSession(t, app, store)

	resp, body := postExport(t, app, "/export/users.csv", cookies, url.Values{"target_dn": {dn}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{dn}, exportColumnValues(t, body, "DN"))
	assert.Equal(t, []string{"Pauschale 50,-"}, exportColumnValues(t, body, "Name"), "a comma is never neutralised")
}

// TestExport_TypedFilterTrimsLikeThePage pins that the server trims the
// typed filter with the whitespace set of JavaScript's String.prototype.trim,
// which the list page uses: U+0085 is not trimmed (Go's TrimSpace would
// remove it, and a query of only U+0085 would export every row), and a
// leading U+FEFF is trimmed (TrimSpace would keep it and match nothing).
func TestExport_TypedFilterTrimsLikeThePage(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedExportFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for q, want := range map[string][]string{
		"\u0085":                 {},
		"\uFEFF usr-alice\u00A0": {fxAliceDN},
		" usr-alice ":            {fxAliceDN},
	} {
		status, body := getBody(t, app, "/export/users.csv?q="+url.QueryEscape(q), cookies, nil)
		require.Equal(t, http.StatusOK, status, "q=%q", q)
		assert.ElementsMatch(t, want, exportColumnValues(t, body, "DN"), "q=%q", q)
		for _, u := range fixtureUsers() {
			if !slices.Contains(want, u.DN()) {
				assert.False(t, templates.UserMatchesSearch(u, q), "q=%q must not match %s", q, u.DN())
			}
		}
	}
}
