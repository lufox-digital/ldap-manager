package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

func TestAttributeLabels_ParseAndLowerCase(t *testing.T) {
	cfg, err := parseDirectoryConfig([]byte("attribute_labels:\n  serialNumber: Serial number\n  Mail: E-mail address\n"), viewsBase)
	require.NoError(t, err)

	assert.Empty(t, cfg.Views, "a file may hold labels only")
	assert.Equal(t, map[string]string{"serialnumber": "Serial number", "mail": "E-mail address"}, cfg.AttributeLabels)

	cfg, err = parseDirectoryConfig([]byte(issueExample+"attribute_labels:\n  cn: Name\n"), viewsBase)
	require.NoError(t, err)
	assert.Len(t, cfg.Views, 2)
	assert.Equal(t, map[string]string{"cn": "Name"}, cfg.AttributeLabels)

	cfg, err = parseDirectoryConfig([]byte(issueExample), viewsBase)
	require.NoError(t, err)
	assert.Nil(t, cfg.AttributeLabels, "no labels in the file: the names as they are")
}

func TestAttributeLabels_Refuse(t *testing.T) {
	cases := map[string]struct{ file, field, why string }{
		"bad name":       {"attribute_labels:\n  \"not a name\": X\n", "attribute", "not an attribute name"},
		"name with opt":  {"attribute_labels:\n  \"cn;lang-en\": X\n", "attribute", "not an attribute name"},
		"empty label":    {"attribute_labels:\n  cn: \"  \"\n", "label", "1 to 40"},
		"long label":     {"attribute_labels:\n  cn: " + strings.Repeat("l", 41) + "\n", "label", "1 to 40"},
		"control label":  {"attribute_labels:\n  cn: \"a\\u0007b\"\n", "label", "control"},
		"case duplicate": {"attribute_labels:\n  cn: A\n  CN: B\n", "attribute", "differ only in case"},
		"not a map":      {"attribute_labels: [cn]\n", "", "not a valid"},
		"nested":         {"attribute_labels:\n  cn: {a: b}\n", "", "not a valid"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseDirectoryConfig([]byte(tc.file), viewsBase)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.why)

			if tc.field != "" {
				var vErr *directoryViewError
				require.ErrorAs(t, err, &vErr)
				assert.Equal(t, tc.field, vErr.Field)
				assert.Contains(t, vErr.Entry, "attribute_labels")
			}
		})
	}

	var many strings.Builder

	many.WriteString("attribute_labels:\n")

	for i := range directoryAttributeLabelsMax + 1 {
		many.WriteString("  a" + itoa(i) + ": L\n")
	}

	_, err := parseDirectoryConfig([]byte(many.String()), viewsBase)
	require.ErrorContains(t, err, "at most 200")

	_, err = parseDirectoryConfig([]byte("directory_views: []\nattribute_labels: {}\n"), viewsBase)
	require.ErrorContains(t, err, "lists no view and no attribute label")
}

func TestAttributeLabels_NewAppRefusesAndKeeps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "views.yaml")
	require.NoError(t, os.WriteFile(path, []byte("attribute_labels:\n  cn: \"\"\n"), 0o600))

	app, err := NewApp(&options.Opts{
		LDAP:               ldap.Config{Server: unreachableLDAPServer, BaseDN: viewsBase, SkipConnectionCheck: true},
		DirectoryViewsFile: path,
		PinnedPath:         "none",
	})
	require.Error(t, err)
	assert.Nil(t, app)
	assert.Contains(t, err.Error(), "attribute_labels")
	assert.Contains(t, err.Error(), "field label")

	require.NoError(t, os.WriteFile(path, []byte("attribute_labels:\n  description: Notes\n"), 0o600))

	app, err = NewApp(&options.Opts{
		LDAP:               ldap.Config{Server: unreachableLDAPServer, BaseDN: viewsBase, SkipConnectionCheck: true},
		DirectoryViewsFile: path,
		PinnedPath:         "none",
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"description": "Notes"}, app.attributeLabels)
	assert.Empty(t, app.directoryViews)
}

func labelEntry(t *testing.T, labels map[string]string) (string, string) {
	t.Helper()

	f := newFakeDirectory()
	dn := "cn=alice," + dirOU
	f.entries[strings.ToLower(dn)] = dirEntry(dn, map[string][]string{
		"objectClass":  {"inetOrgPerson"},
		"cn":           {"alice"},
		"mail":         {"alice@example.com"},
		"description":  {"first"},
		"serialNumber": {"SN-1"},
	})
	app, cookies := directoryApp(t, f)
	app.attributeLabels = labels

	status, body := dirGet(t, app, cookies, "/directory/entry", url.Values{"dn": {dn}})
	require.Equal(t, http.StatusOK, status)

	return body, dn
}

// Without labels the page is as before: the names, ordered by name, with the
// controls for sorting and filtering and no second line per row.
func TestDirectoryEntry_NoLabelsShowsTheNames(t *testing.T) {
	body, _ := labelEntry(t, nil)

	has(t, body, `<th scope="row" class="dir-attrs__name">mail</th>`)
	lacks(t, body, "dir-attrs__attr")
	assert.Less(t, strings.Index(body, ">cn<"), strings.Index(body, ">description<"))
	assert.Less(t, strings.Index(body, ">description<"), strings.Index(body, ">mail<"))
	has(t, body, `data-attr-sort="serialnumber"`)
}

// A label replaces the name in the row and the order follows the shown text;
// the attribute name stays visible under it.
func TestDirectoryEntry_LabelsReplaceTheNameAndOrderTheRows(t *testing.T) {
	body, _ := labelEntry(t, map[string]string{"serialnumber": "Article number", "mail": "E-mail <b>x</b>", "unused": "Never shown"})

	has(t, body, `>Article number <span class="dir-attrs__attr">serialNumber</span></th>`)
	has(t, body, "E-mail &lt;b&gt;x&lt;/b&gt; ")
	lacks(t, body, "<b>x</b>")
	lacks(t, body, "Never shown")
	has(t, body, `data-attr-sort="article number"`)
	has(t, body, `<th scope="row" class="dir-attrs__name">cn</th>`)

	article := strings.Index(body, "Article number")
	cn := strings.Index(body, ">cn<")
	description := strings.Index(body, ">description<")
	mail := strings.Index(body, "E-mail")

	assert.Less(t, article, cn, "A comes before c")
	assert.Less(t, cn, description)
	assert.Less(t, description, mail, "the label is what the order follows")
}

// The page route (the address of an entry without JavaScript) reads the same
// labels as the fragment route.
func TestDirectoryPage_UsesTheLabels(t *testing.T) {
	f := newFakeDirectory()
	dn := "cn=alice," + dirOU
	f.entries[strings.ToLower(dn)] = dirEntry(dn, map[string][]string{"objectClass": {"inetOrgPerson"}, "cn": {"alice"}, "serialNumber": {"SN-1"}})
	app, cookies := directoryApp(t, f)
	app.attributeLabels = map[string]string{"serialnumber": "Article number"}

	status, body := dirGet(t, app, cookies, "/directory", url.Values{"dn": {dn}})
	require.Equal(t, http.StatusOK, status)
	has(t, body, "Article number ")
}

// The controls are in the fragment; the filter box has a label of its own and
// the sort button names its state.
func TestDirectoryEntry_HasTheSortAndFilterControls(t *testing.T) {
	body, _ := labelEntry(t, nil)

	has(t, body, `<label class="dir-attrs-tools__label" for="dir-attrs-filter">Filter attributes by name</label>`)
	has(t, body, `id="dir-attrs-filter"`)
	has(t, body, `type="button" class="dir-attrs-tools__sort" data-attrs-sort>Sort by name: A to Z</button>`)
	has(t, body, "data-attrs-table")
	has(t, body, "data-attrs-none")
}

// The controls need the script: the stylesheet shows them only where it marks
// the page, and the script marks it.
func TestDirectoryEntry_ControlsAreHiddenWithoutTheScript(t *testing.T) {
	css, err := os.ReadFile("static/app.css")
	require.NoError(t, err)

	text := string(css)
	has(t, text, ".dir-attrs-tools { display: none;")
	has(t, text, "[data-attrs-ready] .dir-attrs-tools { display: flex; }")

	js, err := os.ReadFile("static/js/v2-directory.js")
	require.NoError(t, err)
	has(t, string(js), `root.setAttribute("data-attrs-ready", "")`)
}
