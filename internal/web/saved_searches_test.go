package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/netresearch/ldap-manager/internal/options"
)

const savedViewer = "cn=john.doe,ou=users,dc=test,dc=com"

// Saved searches are on where the pins' bbolt file is, and off without it.
func TestOpenSavedSearchStore(t *testing.T) {
	assert.Nil(t, openSavedSearchStore(nil))

	db, err := bolt.Open(filepath.Join(t.TempDir(), "open.bbolt"), 0o600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	assert.NotNil(t, openSavedSearchStore(db))

	require.NoError(t, db.Close())
	assert.Nil(t, openSavedSearchStore(db), "a closed file turns saved searches off instead of failing")
}

func newSavedStore(t *testing.T) *SavedSearchStore {
	t.Helper()

	db, err := bolt.Open(filepath.Join(t.TempDir(), "saved.bbolt"), 0o600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	s, err := NewSavedSearchStore(db)
	require.NoError(t, err)

	return s
}

// savedSearchApp mounts the saved-search routes behind the real session and
// CSRF middleware, in production order, and returns the cookies and the token
// the list carries.
func savedSearchApp(t *testing.T) (app *App, cookies []*http.Cookie, token string) {
	t.Helper()

	app, store := setupCSRFBulkTestApp(t)

	var err error

	app.savedSearchStore, err = NewSavedSearchStore(app.pinnedDB)
	require.NoError(t, err)

	app.ldapConfig.BaseDN = dirBase
	app.fiber = fiber.New(fiber.Config{ErrorHandler: handle500})

	csrf := createCSRFConfig(&options.Opts{CookieSecure: false}, store)
	app.registerDirectorySavedSearches(app.fiber, app.requireSession(), csrf)

	session := createAuthSession(t, app, store)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, savedSearchesPath, http.NoBody)
	for _, c := range session {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	body := new(strings.Builder)
	buf := make([]byte, 4096)

	for {
		n, rerr := resp.Body.Read(buf)
		body.Write(buf[:n])

		if rerr != nil {
			break
		}
	}

	m := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(body.String())
	require.NotNil(t, m, "the list carries the token")

	return app, append(append([]*http.Cookie{}, session...), resp.Cookies()...), m[1]
}

func saveForm(token, name, base, text string) url.Values {
	return url.Values{"csrf_token": {token}, "name": {name}, "dn": {base}, "q": {text}}
}

func TestSavedSearchStore_KeepsSearchesPerUser(t *testing.T) {
	s := newSavedStore(t)
	other := "cn=other,ou=users,dc=test,dc=com"

	require.NoError(t, s.Save(savedViewer, SavedSearch{Name: "alpha", Base: dirOU, Text: "zz"}))
	require.NoError(t, s.Save(savedViewer, SavedSearch{Name: "Zeta", Base: dirBase, Text: "aa"}))
	require.NoError(t, s.Save(other, SavedSearch{Name: "mine", Base: dirBase, Text: "mm"}))

	mine, err := s.List(savedViewer)
	require.NoError(t, err)
	require.Len(t, mine, 2)
	assert.Equal(t, []string{"alpha", "Zeta"}, []string{mine[0].Name, mine[1].Name}, "sorted by name, case-insensitive")
	assert.False(t, mine[0].Created.IsZero())

	theirs, err := s.List(other)
	require.NoError(t, err)
	require.Len(t, theirs, 1)
	assert.Equal(t, "mine", theirs[0].Name)

	require.NoError(t, s.Delete(savedViewer, "alpha"))
	require.NoError(t, s.Delete(savedViewer, "never saved"))

	mine, err = s.List(savedViewer)
	require.NoError(t, err)
	assert.Len(t, mine, 1)

	theirs, err = s.List(other)
	require.NoError(t, err)
	assert.Len(t, theirs, 1, "deleting for one user leaves the other's searches")
}

// A record holds the base and the text, never a filter: the filter is built
// again, escaped, whenever the search runs.
func TestSavedSearchStore_RecordHoldsNoFilter(t *testing.T) {
	s := newSavedStore(t)
	require.NoError(t, s.Save(savedViewer, SavedSearch{Name: "n", Base: dirOU, Text: "(uid=*)"}))

	var raw []byte

	require.NoError(t, s.db.View(func(tx *bolt.Tx) error {
		raw = append(raw, tx.Bucket(savedSearchBucketName).Bucket(userBucketKey(savedViewer)).Get([]byte("n"))...)

		return nil
	}))

	var keys map[string]any

	require.NoError(t, json.Unmarshal(raw, &keys))
	assert.ElementsMatch(t, []string{"name", "base", "text", "created"}, recordKeys(keys))
}

func TestSavedSearchStore_LimitCountsNewNamesOnly(t *testing.T) {
	s := newSavedStore(t)

	for i := range savedSearchMax {
		require.NoError(t, s.Save(savedViewer, SavedSearch{Name: "s" + itoa(i), Base: dirBase, Text: "aa"}))
	}

	err := s.Save(savedViewer, SavedSearch{Name: "one too many", Base: dirBase, Text: "aa"})
	require.ErrorIs(t, err, errSavedSearchLimit)

	require.NoError(t, s.Save(savedViewer, SavedSearch{Name: "s0", Base: dirOU, Text: "bb"}), "an existing name is replaced")

	items, err := s.List(savedViewer)
	require.NoError(t, err)
	assert.Len(t, items, savedSearchMax)

	require.NoError(t, s.Save("cn=other,ou=users,dc=test,dc=com", SavedSearch{Name: "x", Base: dirBase, Text: "aa"}), "the limit is per user")
}

func TestSavedSearchStore_NilAndEmptyInput(t *testing.T) {
	var off *SavedSearchStore

	items, err := off.List(savedViewer)
	require.NoError(t, err)
	assert.Empty(t, items)
	require.Error(t, off.Save(savedViewer, SavedSearch{Name: "n"}))
	require.Error(t, off.Delete(savedViewer, "n"))

	s := newSavedStore(t)
	_, err = s.List("")
	require.Error(t, err)
	require.Error(t, s.Save("", SavedSearch{Name: "n"}))
	require.Error(t, s.Delete("", "n"))

	_, err = NewSavedSearchStore(nil)
	require.Error(t, err)
}

func TestCleanSavedSearchName(t *testing.T) {
	got, err := cleanSavedSearchName("  Printers  ")
	require.NoError(t, err)
	assert.Equal(t, "Printers", got)

	for name, in := range map[string]string{
		"empty":    "",
		"blank":    "  ",
		"too long": strings.Repeat("a", savedSearchNameMax+1),
		"newline":  "a\nb",
		"nul":      "a\x00b",
		"bad utf8": "a\xffb",
	} {
		_, err := cleanSavedSearchName(in)
		assert.ErrorIs(t, err, errSavedSearchName, name)
	}
}

func TestSavedSearches_SaveListDeleteForTheSignedInUser(t *testing.T) {
	app, cookies, token := savedSearchApp(t)

	status, body := postForm(t, app, savedSearchesPath, cookies, saveForm(token, "Printers <b>", dirOU, "printer"), nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "Printers &lt;b&gt;")
	lacks(t, body, "Printers <b>")
	has(t, body, `data-saved-base="`+dirOU+`"`)
	has(t, body, `data-saved-text="printer"`)
	has(t, body, `action="/directory/searches/delete"`)
	has(t, body, `data-name-max="`+strconv.Itoa(savedSearchNameMax)+`"`)
	lacks(t, body, "maxlength", "the browser counts UTF-16 units; the script counts code points")

	items, err := app.savedSearchStore.List(savedViewer)
	require.NoError(t, err)
	require.Len(t, items, 1, "stored under the signed-in user")
	assert.Equal(t, SavedSearch{Name: "Printers <b>", Base: dirOU, Text: "printer", Created: items[0].Created}, items[0])

	status, body = getBody(t, app, savedSearchesPath, cookies, nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "Printers")

	status, body = postForm(t, app, savedSearchesPath+"/delete", cookies, url.Values{"csrf_token": {token}, "name": {"Printers <b>"}}, nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "No saved searches")

	items, err = app.savedSearchStore.List(savedViewer)
	require.NoError(t, err)
	assert.Empty(t, items)
}

func TestSavedSearches_RefuseBadInputWithoutAWrite(t *testing.T) {
	app, cookies, token := savedSearchApp(t)

	for name, form := range map[string]url.Values{
		"no name":       saveForm(token, "", dirOU, "printer"),
		"long name":     saveForm(token, strings.Repeat("n", savedSearchNameMax+1), dirOU, "printer"),
		"control name":  saveForm(token, "a\x01b", dirOU, "printer"),
		"base outside":  saveForm(token, "n", "dc=other,dc=com", "printer"),
		"base no DN":    saveForm(token, "n", "not a dn", "printer"),
		"text short":    saveForm(token, "n", dirOU, "p"),
		"text too long": saveForm(token, "n", dirOU, strings.Repeat("p", directorySearchMax+1)),
		"control text":  saveForm(token, "n", dirOU, "p\x00q"),
	} {
		status, _ := postForm(t, app, savedSearchesPath, cookies, form, nil)
		assert.Equal(t, http.StatusBadRequest, status, name)
	}

	status, _ := postForm(t, app, savedSearchesPath+"/delete", cookies, url.Values{"csrf_token": {token}, "name": {""}}, nil)
	assert.Equal(t, http.StatusBadRequest, status)

	items, err := app.savedSearchStore.List(savedViewer)
	require.NoError(t, err)
	assert.Empty(t, items)
}

func TestSavedSearches_AnswerTheLimitWith409(t *testing.T) {
	app, cookies, token := savedSearchApp(t)

	for i := range savedSearchMax {
		status, _ := postForm(t, app, savedSearchesPath, cookies, saveForm(token, "s"+itoa(i), dirOU, "printer"), nil)
		require.Equal(t, http.StatusOK, status)
	}

	status, body := postForm(t, app, savedSearchesPath, cookies, saveForm(token, "one too many", dirOU, "printer"), nil)
	assert.Equal(t, http.StatusConflict, status)
	has(t, body, "Delete one to save another")

	status, _ = postForm(t, app, savedSearchesPath, cookies, saveForm(token, "s0", dirBase, "printer"), nil)
	assert.Equal(t, http.StatusOK, status, "replacing a name is allowed at the limit")
}

func TestSavedSearches_WritesNeedTheCSRFToken(t *testing.T) {
	app, cookies, token := savedSearchApp(t)

	form := saveForm("wrong", "n", dirOU, "printer")
	status, _ := postForm(t, app, savedSearchesPath, cookies, form, nil)
	assert.Equal(t, http.StatusForbidden, status)

	form.Del("csrf_token")
	status, _ = postForm(t, app, savedSearchesPath, cookies, form, nil)
	assert.Equal(t, http.StatusForbidden, status)

	status, _ = postForm(t, app, savedSearchesPath+"/delete", cookies, url.Values{"csrf_token": {"wrong"}, "name": {"n"}}, nil)
	assert.Equal(t, http.StatusForbidden, status)

	items, err := app.savedSearchStore.List(savedViewer)
	require.NoError(t, err)
	assert.Empty(t, items)

	status, _ = postForm(t, app, savedSearchesPath, cookies, saveForm(token, "n", dirOU, "printer"), nil)
	assert.Equal(t, http.StatusOK, status, "the valid token passes")
}

func TestSavedSearches_NeedASession(t *testing.T) {
	app, _, token := savedSearchApp(t)

	status, _ := getBody(t, app, savedSearchesPath, nil, nil)
	assert.NotEqual(t, http.StatusOK, status)

	status, _ = postForm(t, app, savedSearchesPath, nil, saveForm(token, "n", dirOU, "printer"), nil)
	assert.NotEqual(t, http.StatusOK, status)

	items, err := app.savedSearchStore.List(savedViewer)
	require.NoError(t, err)
	assert.Empty(t, items)
}

// Saved searches are the app's own data, not the directory's: read-only mode
// keeps them writable, and with the store off every route answers 503.
func TestSavedSearches_ReadOnlyModeAndStoreOff(t *testing.T) {
	app, cookies, token := savedSearchApp(t)

	app.readOnlyMode = true

	status, _ := postForm(t, app, savedSearchesPath, cookies, saveForm(token, "n", dirOU, "printer"), nil)
	assert.Equal(t, http.StatusOK, status)

	app.savedSearchStore = nil

	status, _ = getBody(t, app, savedSearchesPath, cookies, nil)
	assert.Equal(t, http.StatusServiceUnavailable, status)

	status, _ = postForm(t, app, savedSearchesPath, cookies, saveForm(token, "n2", dirOU, "printer"), nil)
	assert.Equal(t, http.StatusServiceUnavailable, status)

	status, _ = postForm(t, app, savedSearchesPath+"/delete", cookies, url.Values{"csrf_token": {token}, "name": {"n"}}, nil)
	assert.Equal(t, http.StatusServiceUnavailable, status)
}

func TestDirectory_PageOffersSavedSearchesToScripts(t *testing.T) {
	app, cookies := directoryApp(t, newFakeDirectory())

	status, body := dirGet(t, app, cookies, "/directory", nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-saved-url="/directory/searches"`)
	has(t, body, "data-directory-saved")
}

func recordKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}

	return out
}

// A refusal for a script that accepts no HTML is its plain-text message, which
// the page shows in the status line.
func TestSavedSearches_RefusalsAreAPlainTextMessage(t *testing.T) {
	app, cookies, token := savedSearchApp(t)
	accept := map[string]string{"Accept": "text/plain, */*;q=0.1"}

	resp, body := postFormResponse(t, app, savedSearchesPath, cookies, saveForm(token, "", dirOU, "printer"), accept)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Content-Type"), "text/plain")
	assert.Equal(t, "Give the search a name of up to 64 characters, a base below the directory base and a text of 2 to 64 characters.", body)

	for i := range savedSearchMax {
		status, _ := postForm(t, app, savedSearchesPath, cookies, saveForm(token, "s"+itoa(i), dirOU, "printer"), accept)
		require.Equal(t, http.StatusOK, status)
	}

	resp, body = postFormResponse(t, app, savedSearchesPath, cookies, saveForm(token, "one too many", dirOU, "printer"), accept)
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	assert.Equal(t, "You can keep 25 saved searches. Delete one to save another.", body)
}
