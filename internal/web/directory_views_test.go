package web

import (
	"context"
	"errors"
	"iter"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/options"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

const viewsBase = "dc=test,dc=com"

// issueExample is the file the feature request sketches, with the base moved
// under the test base.
const issueExample = `
directory_views:
  - id: printers
    label: Printers
    icon: computer
    base_dn: "ou=Printer,dc=test,dc=com"
    filter: "(objectClass=*)"
    columns:
      - cn
      - description

  - id: field-employees
    label: Field Employees
    icon: user
    base_dn: "ou=FieldEmployees,dc=test,dc=com"
    filter: "(objectClass=person)"
    columns:
      - cn
      - attribute: mail
        label: E-mail
`

// parseDirectoryViews and loadDirectoryViews give the views of a file.
func parseDirectoryViews(raw []byte, baseDN string) ([]DirectoryView, error) {
	cfg, err := parseDirectoryConfig(raw, baseDN)

	return cfg.Views, err
}

func loadDirectoryViews(path, baseDN string) ([]DirectoryView, error) {
	cfg, err := loadDirectoryConfig(path, baseDN)

	return cfg.Views, err
}

func TestDirectoryViews_ParseTheFileOfTheIssue(t *testing.T) {
	views, err := parseDirectoryViews([]byte(issueExample), viewsBase)
	require.NoError(t, err)
	require.Len(t, views, 2)

	assert.Equal(t, DirectoryView{
		ID: "printers", Label: "Printers", Icon: "computer", BaseDN: "ou=Printer,dc=test,dc=com", Filter: "(objectClass=*)",
		Columns: []templates.DirectoryViewColumn{{Attribute: "cn", Label: "cn"}, {Attribute: "description", Label: "description"}},
	}, views[0])
	assert.Equal(t, []templates.DirectoryViewColumn{{Attribute: "cn", Label: "cn"}, {Attribute: "mail", Label: "E-mail"}}, views[1].Columns)
	assert.Equal(t, "(objectClass=person)", views[1].Filter)
}

func TestDirectoryViews_Defaults(t *testing.T) {
	views, err := parseDirectoryViews([]byte("directory_views:\n  - id: all\n    label: All\n    base_dn: dc=test,dc=com\n"), viewsBase)
	require.NoError(t, err)
	require.Len(t, views, 1)

	assert.Equal(t, "(objectClass=*)", views[0].Filter)
	assert.Equal(t, "container", views[0].Icon)
	assert.Equal(t, []templates.DirectoryViewColumn{{Attribute: "cn", Label: "cn"}}, views[0].Columns)
}

// viewEntry builds a one-entry file around one field the case breaks.
func viewEntry(fields string) string {
	return "directory_views:\n  - id: one\n    label: One\n    base_dn: dc=test,dc=com\n" + fields
}

// A refused file names the entry and the field.
func TestDirectoryViews_RefuseWithEntryAndField(t *testing.T) {
	cases := map[string]struct {
		file  string
		field string
		why   string
	}{
		"no id":                  {"directory_views:\n  - label: L\n    base_dn: dc=test,dc=com\n", "id", "1 to 32 characters"},
		"bad id":                 {"directory_views:\n  - id: Not Ok\n    label: L\n    base_dn: dc=test,dc=com\n", "id", "a-z"},
		"no label":               {"directory_views:\n  - id: one\n    base_dn: dc=test,dc=com\n", "label", "1 to 40"},
		"long label":             {"directory_views:\n  - id: one\n    label: " + strings.Repeat("l", 41) + "\n    base_dn: dc=test,dc=com\n", "label", "1 to 40"},
		"unknown icon":           {viewEntry("    icon: rocket\n"), "icon", "one of user, group, computer, container"},
		"no base":                {"directory_views:\n  - id: one\n    label: One\n", "base_dn", "empty"},
		"base not a DN":          {"directory_views:\n  - id: one\n    label: One\n    base_dn: not a dn\n", "base_dn", "does not parse"},
		"base outside":           {"directory_views:\n  - id: one\n    label: One\n    base_dn: dc=other,dc=com\n", "base_dn", "must be dc=test,dc=com or below"},
		"filter broken":          {viewEntry("    filter: \"(cn=a\"\n"), "filter", "not an LDAP filter"},
		"filter too long":        {viewEntry("    filter: \"(cn=" + strings.Repeat("a", 1030) + ")\"\n"), "filter", "longer than 1024"},
		"filter control":         {viewEntry("    filter: \"(cn=a\\tb)\"\n"), "filter", "control characters"},
		"filter denylisted":      {viewEntry("    filter: \"(&(cn=a)(userPassword=*))\"\n"), "filter", "secret attribute"},
		"filter denylisted case": {viewEntry("    filter: \"(|(cn=a)(UNICODEPWD=x))\"\n"), "filter", "secret attribute"}, // pragma: allowlist secret
		"filter denylisted opt":  {viewEntry("    filter: \"(userPassword;binary=x)\"\n"), "filter", "secret attribute"},
		"filter denylisted ext":  {viewEntry("    filter: \"(userPassword:caseExactMatch:=x)\"\n"), "filter", "secret attribute"},
		"filter denylisted not":  {viewEntry("    filter: \"(!(ntPassword=*))\"\n"), "filter", "secret attribute"},
		"column denylisted":      {viewEntry("    columns: [cn, userPassword]\n"), "columns", "secret attribute"},
		"column denylisted opt":  {viewEntry("    columns: [\"cn\", {attribute: unicodePwd}]\n"), "columns", "secret attribute"},
		"column with option":     {viewEntry("    columns: [\"cn;lang-en\"]\n"), "columns", "not an attribute name"},
		"column twice":           {viewEntry("    columns: [cn, CN]\n"), "columns", "listed twice"},
		"column empty":           {viewEntry("    columns: [{label: x}]\n"), "columns", "not an attribute name"},
		"too many columns":       {viewEntry("    columns: [a, b, c, d, e, f, g, h, i]\n"), "columns", "at most 8"},
		"column unknown key":     {viewEntry("    columns:\n      - attribute: cn\n        sort: asc\n"), "", "unknown field \"sort\""},
		"column key twice":       {viewEntry("    columns:\n      - attribute: cn\n        attribute: mail\n"), "", "set twice"},
		"column label list":      {viewEntry("    columns:\n      - attribute: cn\n        label: [Name]\n"), "", "must be text"},
		"column bad label":       {viewEntry("    columns:\n      - attribute: cn\n        label: \"a\\nb\"\n"), "columns", "label"},
		"column long label":      {viewEntry("    columns:\n      - attribute: cn\n        label: " + strings.Repeat("l", 41) + "\n"), "columns", "label"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseDirectoryViews([]byte(tc.file), viewsBase)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.why)

			if tc.field == "" {
				return
			}

			var vErr *directoryViewError
			require.ErrorAs(t, err, &vErr)
			assert.Equal(t, tc.field, vErr.Field)
			assert.Contains(t, vErr.Entry, "entry 1")
		})
	}
}

func TestDirectoryViews_RefuseWholeFile(t *testing.T) {
	two := "directory_views:\n  - id: one\n    label: One\n    base_dn: dc=test,dc=com\n  - id: one\n    label: Two\n    base_dn: dc=test,dc=com\n"
	_, err := parseDirectoryViews([]byte(two), viewsBase)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "entry 2")
	assert.Contains(t, err.Error(), "field id")
	assert.Contains(t, err.Error(), "earlier entry")

	var many strings.Builder

	many.WriteString("directory_views:\n")

	for i := range directoryViewsMax + 1 {
		many.WriteString("  - id: v" + itoa(i) + "\n    label: V\n    base_dn: dc=test,dc=com\n")
	}

	_, err = parseDirectoryViews([]byte(many.String()), viewsBase)
	require.ErrorContains(t, err, "at most 12")

	for name, file := range map[string]string{
		"empty document":  "",
		"no views":        "directory_views: []\n",
		"unknown top key": "views:\n  - id: one\n",
		"unknown field":   viewEntry("    colour: red\n"),
		"not yaml":        "directory_views: [\n",
		"views not list":  "directory_views: one\n",
		"second document": viewEntry("") + "---\ndirectory_views: []\n",
		"second unknown":  viewEntry("") + "---\ncolour: red\n",
		"second broken":   viewEntry("") + "---\n[\n",
	} {
		_, err := parseDirectoryViews([]byte(file), viewsBase)
		assert.Error(t, err, name)
	}
}

// A filter that only mentions an attribute name inside a value is no
// reference to the attribute.
// An alias in a column resolves to the text it stands for, not to its name.
func TestDirectoryViews_ColumnAliasesResolve(t *testing.T) {
	file := viewEntry("    columns:\n      - {attribute: cn, label: &team Team name}\n      - {attribute: &col mail, label: *team}\n      - {attribute: sn, label: *col}\n")
	views, err := parseDirectoryViews([]byte(file), viewsBase)
	require.NoError(t, err)
	require.Len(t, views, 1)
	assert.Equal(t, []templates.DirectoryViewColumn{
		{Attribute: "cn", Label: "Team name"}, {Attribute: "mail", Label: "Team name"}, {Attribute: "sn", Label: "mail"},
	}, views[0].Columns)
}

// A cell shows five values at most, whatever spellings of the attribute carry
// them, and counts the rest once.
func TestDirectoryViewCells_OneLimitAcrossSpellings(t *testing.T) {
	entry := &goldap.Entry{DN: "cn=a,dc=test,dc=com", Attributes: []*goldap.EntryAttribute{
		{Name: "cn", ByteValues: [][]byte{[]byte("a1"), []byte("a2"), []byte("a3"), []byte("a4")}},
		{Name: "cn;lang-de", ByteValues: [][]byte{[]byte("d1"), []byte("d2"), []byte("d3"), []byte("d4")}},
	}}

	cells := directoryViewCells(entry, []templates.DirectoryViewColumn{{Attribute: "cn", Label: "cn"}})
	require.Len(t, cells, 1)
	require.Len(t, cells[0], directoryViewCellCap+1)
	assert.Equal(t, templates.DirectoryViewItem{Text: "+3 more", Note: true}, cells[0][directoryViewCellCap])
	assert.Equal(t, "d1", cells[0][4].Text)
}

func TestDirectoryViews_FilterCheckAcceptsPlainFilters(t *testing.T) {
	for _, filter := range []string{
		"(objectClass=*)",
		"(&(objectClass=printer)(cn=*a*))",
		"(cn=userPassword)",
		"(description=*unicodePwd*)",
		"(|(uid=a)(mail=b@example.com))",
		"(!(cn=x))",
		"(cn=\\28userPassword\\29)",
	} {
		assert.NoError(t, checkDirectoryViewFilter(filter), filter)
	}
}

func TestLoadDirectoryViews_FileAccess(t *testing.T) {
	none, err := loadDirectoryViews("", viewsBase)
	require.NoError(t, err)
	assert.Empty(t, none)

	_, err = loadDirectoryViews(filepath.Join(t.TempDir(), "missing.yaml"), viewsBase)
	require.ErrorContains(t, err, "directory views file")

	path := filepath.Join(t.TempDir(), "views.yaml")
	require.NoError(t, os.WriteFile(path, []byte(issueExample), 0o600))

	views, err := loadDirectoryViews(path, viewsBase)
	require.NoError(t, err)
	assert.Len(t, views, 2)

	require.NoError(t, os.WriteFile(path, []byte(viewEntry("    icon: rocket\n")), 0o600))

	_, err = loadDirectoryViews(path, viewsBase)
	require.ErrorContains(t, err, path)
	require.ErrorContains(t, err, "entry 1")
	require.ErrorContains(t, err, "field icon")
}

// An invalid file stops the start, with the message that names the entry.
func TestNewApp_RefusesAnInvalidViewsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "views.yaml")
	require.NoError(t, os.WriteFile(path, []byte(viewEntry("    filter: \"(userPassword=*)\"\n")), 0o600))

	app, err := NewApp(&options.Opts{
		LDAP:               ldap.Config{Server: unreachableLDAPServer, BaseDN: viewsBase, SkipConnectionCheck: true},
		DirectoryViewsFile: path,
		PinnedPath:         "none",
	})
	require.Error(t, err)
	assert.Nil(t, app)
	assert.Contains(t, err.Error(), "entry 1")
	assert.Contains(t, err.Error(), "field filter")
}

func viewApp(t *testing.T, f *fakeDirectory, views ...DirectoryView) (*App, []*http.Cookie) {
	t.Helper()

	app, cookies := directoryApp(t, f)
	app.directoryViews = views

	return app, cookies
}

var printersView = DirectoryView{
	ID: "printers", Label: "Printers", Icon: "computer", BaseDN: dirOU, Filter: "(objectClass=*)",
	Columns: []templates.DirectoryViewColumn{{Attribute: "cn", Label: "Name"}, {Attribute: "description", Label: "Notes"}},
}

func TestDirectoryView_ListsTheMatchesAsTheViewer(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirOU] = []*goldap.Entry{
		dirEntry("cn=zed,"+dirOU, map[string][]string{"objectClass": {"device"}, "cn": {"zed"}, "description": {"<b>bold</b>"}}),
		dirEntry("cn=alice,"+dirOU, map[string][]string{"objectClass": {"inetOrgPerson"}, "cn": {"alice"}, "description": {"one", "two"}}),
	}
	app, cookies := viewApp(t, f, printersView)

	status, body := dirGet(t, app, cookies, "/directory/views/printers", nil)
	require.Equal(t, http.StatusOK, status)

	reqs := f.asked()
	require.Len(t, reqs, 1)
	assert.Equal(t, dirOU, reqs[0].BaseDN)
	assert.Equal(t, goldap.ScopeWholeSubtree, reqs[0].Scope)
	assert.Equal(t, "(objectClass=*)", reqs[0].Filter)
	assert.Equal(t, 8, reqs[0].TimeLimit)
	assert.Equal(t, []string{"objectClass", "cn", "description"}, reqs[0].Attributes)
	assert.Equal(t, []string{"cn=john.doe,ou=users,dc=test,dc=com|testpass"}, f.dialedAs)

	has(t, body, "<h1")
	has(t, body, "Printers")
	has(t, body, ">Name</th>")
	has(t, body, ">Notes</th>")
	has(t, body, `href="/directory?dn=cn%3Dalice%2Cou%3Dusers%2Cdc%3Dtest%2Cdc%3Dcom"`)
	has(t, body, "&lt;b&gt;bold&lt;/b&gt;")
	lacks(t, body, "<b>bold</b>")
	assert.Less(t, strings.Index(body, "cn=alice"), strings.Index(body, "cn=zed"), "sorted by name")
	has(t, body, `data-kind="user"`)
	has(t, body, `data-kind="other"`)
	has(t, body, `class="topnav-secondary__link topnav-secondary__link--active"`)
}

func TestDirectoryView_CellsShowTextBinaryAndMore(t *testing.T) {
	f := newFakeDirectory()
	entry := dirEntry("cn=x,"+dirOU, map[string][]string{"objectClass": {"device"}, "description": {"1", "2", "3", "4", "5", "6", "7"}})
	entry.Attributes = append(entry.Attributes, &goldap.EntryAttribute{Name: "jpegPhoto", Values: []string{"\xff"}, ByteValues: [][]byte{{0xff, 0xd8, 0x00}}})
	f.children[dirOU] = []*goldap.Entry{entry}

	view := printersView
	view.Columns = []templates.DirectoryViewColumn{{Attribute: "description", Label: "d"}, {Attribute: "JPEGPHOTO", Label: "p"}, {Attribute: "mail", Label: "m"}}
	app, cookies := viewApp(t, f, view)

	status, body := dirGet(t, app, cookies, "/directory/views/printers", nil)
	require.Equal(t, http.StatusOK, status)

	has(t, body, "+2 more")
	has(t, body, "binary, 3 bytes")

	cells := regexp.MustCompile(`(?s)<td>(.*?)</td>`).FindAllStringSubmatch(body, -1)
	require.Len(t, cells, 3)
	assert.Contains(t, cells[0][1], ">1</span>", "each value in the cell of its column")
	assert.Contains(t, cells[0][1], `<em class="dir-value__note">+2 more</em>`, "a note the code adds is not a value")
	assert.NotContains(t, cells[0][1], `<span class="dir-value__text">+2 more`)
	assert.Contains(t, cells[1][1], `<em class="dir-value__note">binary, 3 bytes</em>`)
	assert.NotContains(t, cells[2][1], "dir-value", "the entry has no mail")
	assert.Equal(t, directoryViewCellCap, strings.Count(body, `class="dir-value__text"`), "five values; the notes and the binary value are not text values")
}

// A secret column is never asked for and never shown, also if it got past the
// file check.
func TestDirectoryView_SecretColumnIsNeverReadOrShown(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirOU] = []*goldap.Entry{
		dirEntry("cn=x,"+dirOU, map[string][]string{"objectClass": {"device"}, "cn": {"x"}, "userPassword": {"Zx-hash"}}),
	}

	view := printersView
	view.Columns = []templates.DirectoryViewColumn{{Attribute: "cn", Label: "cn"}, {Attribute: "userPassword", Label: "pw"}}
	app, cookies := viewApp(t, f, view)

	status, body := dirGet(t, app, cookies, "/directory/views/printers", nil)
	require.Equal(t, http.StatusOK, status)

	lacks(t, body, "Zx-hash")
	assert.Equal(t, []string{"objectClass", "cn"}, f.asked()[0].Attributes)
}

func TestDirectoryView_StopsAtTheCap(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirOU] = viewMatches(directoryViewCap + 30)
	app, cookies := viewApp(t, f, printersView)

	status, body := dirGet(t, app, cookies, "/directory/views/printers", nil)
	require.Equal(t, http.StatusOK, status)

	has(t, body, `data-dir-state="truncated"`)
	has(t, body, "It lists 200 of them, chosen by the directory and sorted by name. A narrower filter shows the rest.")
	lacks(t, body, "Showing the first")
	assert.Equal(t, directoryViewCap, strings.Count(body, `<tr data-kind=`))
	assert.LessOrEqual(t, f.pulled, directoryViewCap+1)
}

func TestDirectoryView_ServerLimitUnreadableAndEmpty(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirOU] = viewMatches(directoryPageSize + 2)
	f.errs[dirOU] = &goldap.Error{ResultCode: goldap.LDAPResultSizeLimitExceeded}
	app, cookies := viewApp(t, f, printersView)

	_, body := dirGet(t, app, cookies, "/directory/views/printers", nil)
	has(t, body, `data-dir-state="incomplete"`)
	assert.Equal(t, directoryPageSize+2, strings.Count(body, `<tr data-kind=`), "the rows read before the stop stay")

	// A stop before the first entry leaves no row, and that is not "no entries
	// match".
	f = newFakeDirectory()
	f.children[dirOU] = nil
	f.errs[dirOU] = &goldap.Error{ResultCode: goldap.LDAPResultSizeLimitExceeded}
	app, cookies = viewApp(t, f, printersView)

	_, body = dirGet(t, app, cookies, "/directory/views/printers", nil)
	has(t, body, `data-dir-state="limited"`)
	has(t, body, "stopped the search for this view at a limit")
	lacks(t, body, "No entries match this view")
	lacks(t, body, "<table")

	f = newFakeDirectory()
	f.errs[dirOU] = &goldap.Error{ResultCode: goldap.LDAPResultNoSuchObject}
	app, cookies = viewApp(t, f, printersView)

	_, body = dirGet(t, app, cookies, "/directory/views/printers", nil)
	has(t, body, `data-dir-state="unreadable"`)

	f = newFakeDirectory()
	f.children[dirOU] = nil
	app, cookies = viewApp(t, f, printersView)

	_, body = dirGet(t, app, cookies, "/directory/views/printers", nil)
	has(t, body, `data-dir-state="empty"`)
}

// On Active Directory a column that is multi-valued by nature is asked for
// with its first range only; elsewhere, and for other columns, it is not.
func TestDirectoryView_AsksForTheFirstRangeOnActiveDirectory(t *testing.T) {
	view := printersView
	view.Columns = []templates.DirectoryViewColumn{{Attribute: "cn", Label: "n"}, {Attribute: "Member", Label: "m"}, {Attribute: "userPassword", Label: "p"}}

	for _, ad := range []bool{true, false} {
		f := newFakeDirectory()
		app, cookies := viewApp(t, f, view)
		app.ldapConfig.IsActiveDirectory = ad

		status, _ := dirGet(t, app, cookies, "/directory/views/printers", nil)
		require.Equal(t, http.StatusOK, status)

		want := []string{"objectClass", "cn", "Member"}
		if ad {
			want = []string{"objectClass", "cn", "Member;range=0-" + itoa(directoryViewCellCap)}
		}

		assert.Equal(t, want, f.asked()[0].Attributes, "active directory: %v", ad)
	}
}

// A first range matches its column by name and shows the cut as "more".
func TestDirectoryView_RangedValuesShowMore(t *testing.T) {
	entry := dirEntry("cn=g,"+dirOU, map[string][]string{"objectClass": {"group"}})
	members := []string{"cn=1", "cn=2", "cn=3", "cn=4", "cn=5", "cn=6"}
	entry.Attributes = append(entry.Attributes, goldap.NewEntryAttribute("member;range=0-5", members))

	cells := directoryViewCells(entry, []templates.DirectoryViewColumn{{Attribute: "member", Label: "m"}})
	assert.Equal(t, []string{"cn=1", "cn=2", "cn=3", "cn=4", "cn=5", "more"}, itemTexts(cells[0]))
	assert.Equal(t, []bool{false, false, false, false, false, true}, itemNotes(cells[0]), "the cut is a note, the members are values")

	last := dirEntry("cn=g,"+dirOU, map[string][]string{"objectClass": {"group"}})
	last.Attributes = append(last.Attributes, goldap.NewEntryAttribute("member;range=0-*", members[:2]))

	cells = directoryViewCells(last, []templates.DirectoryViewColumn{{Attribute: "member", Label: "m"}})
	assert.Equal(t, []string{"cn=1", "cn=2"}, itemTexts(cells[0]), "the last range is complete")

	named := dirEntry("cn=g,"+dirOU, map[string][]string{"objectClass": {"group"}})
	named.Attributes = append(named.Attributes,
		goldap.NewEntryAttribute("userCertificate;binary", []string{"c1"}),
		goldap.NewEntryAttribute("cn;lang-de", []string{"Gruppe"}),
	)

	cells = directoryViewCells(named, []templates.DirectoryViewColumn{{Attribute: "userCertificate", Label: "c"}, {Attribute: "CN", Label: "n"}})
	assert.Equal(t, []string{"c1"}, itemTexts(cells[0]), "an option other than range names the same attribute")
	assert.Equal(t, []string{"Gruppe"}, itemTexts(cells[1]))

	short := dirEntry("cn=g,"+dirOU, map[string][]string{"objectClass": {"group"}})
	short.Attributes = append(short.Attributes, goldap.NewEntryAttribute("member;range=0-199", members[:2]))

	cells = directoryViewCells(short, []templates.DirectoryViewColumn{{Attribute: "member", Label: "m"}})
	assert.Equal(t, []string{"cn=1", "cn=2", "more"}, itemTexts(cells[0]))
	assert.Equal(t, []bool{false, false, true}, itemNotes(cells[0]))
}

// A column written as a bare attribute name keeps the attribute's own limit of
// 64 characters; only a label the operator wrote is held to 40.
func TestDirectoryViews_BareLongAttributeNameIsItsOwnLabel(t *testing.T) {
	long := "msDS-FailedInteractiveLogonCountAtLastSuccessfulLogon"
	require.Greater(t, len(long), directoryViewLabelMax)

	views, err := parseDirectoryViews([]byte("directory_views:\n  - id: one\n    label: One\n    base_dn: dc=test,dc=com\n    columns: [cn, "+long+"]\n"), viewsBase)
	require.NoError(t, err)
	require.Len(t, views[0].Columns, 2)
	assert.Equal(t, long, views[0].Columns[1].Label)

	_, err = parseDirectoryViews([]byte("directory_views:\n  - id: one\n    label: One\n    base_dn: dc=test,dc=com\n    columns:\n      - attribute: "+long+"\n        label: "+strings.Repeat("l", 41)+"\n"), viewsBase)
	require.Error(t, err, "a written label is held to 40 characters")
}

func itemTexts(items []templates.DirectoryViewItem) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.Text)
	}

	return out
}

func itemNotes(items []templates.DirectoryViewItem) []bool {
	out := make([]bool, 0, len(items))
	for _, it := range items {
		out = append(out, it.Note)
	}

	return out
}

// scriptedReader yields what it is given, as the library's paged iterator does
// when the follow-up of one entry's ranges fails and the search goes on.
type scriptedReader struct {
	*fakeDirectory
	steps []scriptStep
}

type scriptStep struct {
	entry *goldap.Entry
	err   error
}

func (s scriptedReader) SearchPagedIter(context.Context, *goldap.SearchRequest, uint32) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) {
		for _, step := range s.steps {
			if !yield(step.entry, step.err) {
				return
			}
		}
	}
}

// Before the first entry an error is the read's own. After it, every error
// except a lost connection or an ended context keeps the rows read so far and
// adds one note that the table may be incomplete, whatever its position and
// result code.
func TestDirectoryView_ErrorsAfterTheFirstEntryKeepTheRows(t *testing.T) {
	rows := viewMatches(3)
	rowErr := errors.New("ranged retrieval of member on \"cn=m1\": failed")

	run := func(steps ...scriptStep) (int, string) {
		f := newFakeDirectory()
		app, cookies := viewApp(t, f, printersView)
		app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
			return scriptedReader{f, steps}, func() {}, nil
		}

		return dirGet(t, app, cookies, "/directory/views/printers", nil)
	}

	codes := []uint16{
		goldap.LDAPResultNoSuchObject, goldap.LDAPResultInsufficientAccessRights, goldap.LDAPResultSizeLimitExceeded,
		goldap.LDAPResultBusy, goldap.LDAPResultTimeLimitExceeded,
	}
	errs := []error{rowErr}

	for _, code := range codes {
		errs = append(errs, &goldap.Error{ResultCode: code})
	}

	for _, err := range errs {
		// In the middle and as the last thing yielded.
		for _, steps := range [][]scriptStep{
			{{entry: rows[0]}, {err: err}, {entry: rows[2]}},
			{{entry: rows[0]}, {entry: rows[2]}, {err: err}},
		} {
			status, body := run(steps...)
			require.Equal(t, http.StatusOK, status, "%v", err)
			has(t, body, "cn=m0")
			has(t, body, "cn=m2")
			has(t, body, `data-dir-state="incomplete"`)
			has(t, body, "may be incomplete")
			lacks(t, body, `data-dir-state="unreadable"`)
			lacks(t, body, `data-dir-state="truncated"`)
		}
	}

	// Several errors give one note.
	_, body := run(scriptStep{entry: rows[0]}, scriptStep{err: rowErr}, scriptStep{err: rowErr}, scriptStep{entry: rows[2]})
	assert.Equal(t, 1, strings.Count(body, `data-dir-state="incomplete"`))

	// A lost connection ends the read.
	status, _ := run(scriptStep{entry: rows[0]}, scriptStep{err: &goldap.Error{ResultCode: goldap.ErrorNetwork, Err: errors.New("connection lost")}})
	assert.Equal(t, http.StatusBadGateway, status)

	// A failed range follow-up concerns one entry, also the first one.
	rangeErr := &ldap.AttributeRangeError{DN: "cn=m1", Attribute: "member", Err: errors.New("failed")}

	status, body = run(scriptStep{err: rangeErr}, scriptStep{entry: rows[2]})
	require.Equal(t, http.StatusOK, status)
	has(t, body, "cn=m2")
	has(t, body, `data-dir-state="incomplete"`)

	status, body = run(scriptStep{err: rangeErr})
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="incomplete"`)
	lacks(t, body, "No entries match this view")

	// Before the first entry the read's own handling stays.
	status, _ = run(scriptStep{err: rowErr}, scriptStep{entry: rows[2]})
	assert.Equal(t, http.StatusBadGateway, status)

	status, body = run(scriptStep{err: &goldap.Error{ResultCode: goldap.LDAPResultSizeLimitExceeded}})
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="limited"`)
	lacks(t, body, `data-dir-state="incomplete"`)

	status, body = run(scriptStep{err: &goldap.Error{ResultCode: goldap.LDAPResultNoSuchObject}})
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="unreadable"`)
}

func TestDirectoryView_UnknownIDSessionAndFailures(t *testing.T) {
	f := newFakeDirectory()
	app, cookies := viewApp(t, f, printersView)

	status, _ := dirGet(t, app, cookies, "/directory/views/nothing", nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Empty(t, f.dialedAs, "an unknown view reads nothing")

	status, _ = dirGet(t, app, nil, "/directory/views/printers", nil)
	assert.NotEqual(t, http.StatusOK, status)
	assert.Empty(t, f.dialedAs)

	app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
		return failingReader{f, &goldap.Error{ResultCode: goldap.LDAPResultTimeLimitExceeded}}, func() {}, nil
	}

	status, _ = dirGet(t, app, cookies, "/directory/views/printers", nil)
	assert.Equal(t, http.StatusGatewayTimeout, status)

	app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
		return failingReader{f, errors.New("connection reset")}, func() {}, nil
	}

	status, _ = dirGet(t, app, cookies, "/directory/views/printers", nil)
	assert.Equal(t, http.StatusBadGateway, status)
}

// The navigation lists the views after "Directory", only where views are
// configured, with the label escaped.
func TestDirectoryViews_NavigationEntries(t *testing.T) {
	f := newFakeDirectory()
	app, cookies := viewApp(t, f)

	_, body := dirGet(t, app, cookies, "/directory", nil)
	lacks(t, body, "/directory/views/")

	app.directoryViews = []DirectoryView{printersView, {ID: "odd", Label: "<i>Odd</i>", BaseDN: dirBase, Filter: "(cn=*)", Icon: "container"}}

	_, body = dirGet(t, app, cookies, "/directory", nil)
	has(t, body, `href="/directory/views/printers"`)
	has(t, body, `>Printers</a>`)
	has(t, body, `href="/directory/views/odd"`)
	has(t, body, "&lt;i&gt;Odd&lt;/i&gt;")
	lacks(t, body, "<i>Odd</i>")
	assert.Less(t, strings.Index(body, ">Directory</a>"), strings.Index(body, ">Printers</a>"))

	_, body = dirGet(t, app, cookies, "/users", nil)
	has(t, body, `href="/directory/views/printers"`)
}

func viewMatches(n int) []*goldap.Entry {
	out := make([]*goldap.Entry, n)
	for i := range out {
		out[i] = dirEntry("cn=m"+itoa(i)+","+dirOU, map[string][]string{"objectClass": {"device"}, "cn": {"m" + itoa(i)}})
	}

	return out
}
