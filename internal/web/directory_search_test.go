package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func searchGet(t *testing.T, app *App, cookies []*http.Cookie, dn, q string) (int, string) {
	t.Helper()

	return dirGet(t, app, cookies, "/directory/search", url.Values{"dn": {dn}, "q": {q}})
}

// The text reaches the filter only as an escaped value: no character of it
// adds a clause, and the filter always compiles to the same shape.
func TestDirectorySearchFilter_EscapesTheText(t *testing.T) {
	cases := map[string]string{
		"plain":           "(|(cn=*plain*)(uid=*plain*)(sAMAccountName=*plain*)(displayName=*plain*)(mail=*plain*)(ou=*plain*))",
		"a*b":             "(|(cn=*a\\2ab*)(uid=*a\\2ab*)(sAMAccountName=*a\\2ab*)(displayName=*a\\2ab*)(mail=*a\\2ab*)(ou=*a\\2ab*))",
		"x)(userPassword": "(|(cn=*x\\29\\28userPassword*)(uid=*x\\29\\28userPassword*)(sAMAccountName=*x\\29\\28userPassword*)(displayName=*x\\29\\28userPassword*)(mail=*x\\29\\28userPassword*)(ou=*x\\29\\28userPassword*))",
		"a\\b":            "(|(cn=*a\\5cb*)(uid=*a\\5cb*)(sAMAccountName=*a\\5cb*)(displayName=*a\\5cb*)(mail=*a\\5cb*)(ou=*a\\5cb*))",
	}

	for text, want := range cases {
		t.Run(text, func(t *testing.T) {
			got := directorySearchFilter(text)
			assert.Equal(t, want, got)

			_, err := goldap.CompileFilter(got)
			require.NoError(t, err)
			assert.Equal(t, len(directorySearchAttrs), strings.Count(got, "=*"), "one clause per attribute, none added by the text")
		})
	}
}

// None of the searched attributes is on the secret list: a filter on one of
// those would let a match reveal what the entry view hides.
func TestDirectorySearchAttrs_AreNotSecret(t *testing.T) {
	for _, attr := range directorySearchAttrs {
		assert.False(t, isSensitiveAttribute(attr), attr)
	}

	assert.Equal(t, []string{"objectClass"}, directorySearchResultAttrs, "a match carries its classes only")
}

func TestCleanDirectorySearchText(t *testing.T) {
	ok := map[string]string{" ab ": "ab", "Müller": "Müller", strings.Repeat("a", directorySearchMax): strings.Repeat("a", directorySearchMax)}
	for in, want := range ok {
		got, err := cleanDirectorySearchText(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}

	for name, in := range map[string]string{
		"empty":         "",
		"one char":      "a",
		"blank":         "   ",
		"too long":      strings.Repeat("a", directorySearchMax+1),
		"newline":       "a\nb",
		"nul":           "a\x00b",
		"bad utf8":      "a\xffb",
		"escape key":    "a\x1bb",
		"bidi override": "a\u202eb",
		"bidi isolate":  "a\u2066b",
		"bidi first":    "\u202ab",
		"bidi last":     "a\u2069",
	} {
		_, err := cleanDirectorySearchText(in)
		assert.ErrorIs(t, err, errDirectorySearchText, name)
	}
}

func matches(n int) []*goldap.Entry {
	out := make([]*goldap.Entry, n)
	for i := range out {
		out[i] = dirEntry("cn=m"+itoa(i)+","+dirOU, map[string][]string{"objectClass": {"person"}})
	}

	return out
}

// A search reads below the chosen entry with the viewer's own bind, subtree
// scope, a bounded time, the escaped filter and the class attribute only; the
// matches are links to their entry view, sorted by name.
func TestDirectory_SearchReadsBelowTheEntryAsTheViewer(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirOU] = []*goldap.Entry{
		dirEntry("cn=zed,"+dirOU, map[string][]string{"objectClass": {"person"}}),
		dirEntry("cn=alice,"+dirOU, map[string][]string{"objectClass": {"person"}}),
	}
	app, cookies := directoryApp(t, f)

	status, body := searchGet(t, app, cookies, dirOU, "a*")
	require.Equal(t, http.StatusOK, status)

	reqs := f.asked()
	require.Len(t, reqs, 1)
	assert.Equal(t, dirOU, reqs[0].BaseDN)
	assert.Equal(t, goldap.ScopeWholeSubtree, reqs[0].Scope)
	assert.InDelta(t, 7, reqs[0].TimeLimit, 1, "about one second less than the 8 second deadline")
	assert.Equal(t, directorySearchFilter("a*"), reqs[0].Filter)
	assert.Equal(t, []string{"objectClass"}, reqs[0].Attributes)
	assert.Equal(t, []string{"cn=john.doe,ou=users,dc=test,dc=com|testpass"}, f.dialedAs)

	has(t, body, `href="/directory?dn=cn%3Dalice%2Cou%3Dusers%2Cdc%3Dtest%2Cdc%3Dcom"`)
	has(t, body, "2 matches for")
	assert.Less(t, strings.Index(body, "cn=alice"), strings.Index(body, "cn=zed"), "sorted by name")
}

func TestDirectory_SearchTextIsEscapedInTheAnswer(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirBase] = nil
	app, cookies := directoryApp(t, f)

	status, body := searchGet(t, app, cookies, dirBase, "<b>x</b>")
	require.Equal(t, http.StatusOK, status)
	lacks(t, body, "<b>x</b>")
	has(t, body, "No entries match")
	has(t, body, `data-dir-state="empty"`)
}

// More matches than the cap list the first ones and say so; the read stops
// after the first surplus match.
func TestDirectory_SearchStopsAtTheCap(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirBase] = matches(directorySearchCap + 50)
	app, cookies := directoryApp(t, f)

	status, _ := searchGet(t, app, cookies, dirBase, "m")
	require.Equal(t, http.StatusBadRequest, status, "one character is too short")

	status, body := searchGet(t, app, cookies, dirBase, "mm")
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="truncated"`)
	has(t, body, "Showing the first 100 matches")
	assert.Equal(t, directorySearchCap, strings.Count(body, "dir-results__item"))
	assert.LessOrEqual(t, f.pulled, directorySearchCap+1)
}

// The cap is detected on the first page: it holds one entry more than the cap,
// so a search with exactly the cap lists all and is not cut, and one with more
// asks for no second page.
func TestDirectory_SearchAsksForOnePageAndStopsAtTheExtraEntry(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirBase] = matches(directorySearchCap)
	app, cookies := directoryApp(t, f)

	status, body := searchGet(t, app, cookies, dirBase, "mm")
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="found"`)
	assert.Equal(t, directorySearchCap, strings.Count(body, "dir-results__item"))
	assert.Equal(t, uint32(directorySearchCap+1), f.pageSize, "one page holds the cap and the extra entry")
	assert.Equal(t, 1, f.pages)

	f = newFakeDirectory()
	f.children[dirBase] = matches(directorySearchCap + 1)
	app, cookies = directoryApp(t, f)

	status, body = searchGet(t, app, cookies, dirBase, "mm")
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="truncated"`)
	assert.Equal(t, directorySearchCap, strings.Count(body, "dir-results__item"))
	assert.Equal(t, 1, f.pages)
	assert.Equal(t, directorySearchCap+1, f.pulled)

	// A server limit behind the full first page is never reached.
	for _, code := range []uint16{goldap.LDAPResultSizeLimitExceeded, goldap.LDAPResultTimeLimitExceeded, goldap.LDAPResultAdminLimitExceeded} {
		f = newFakeDirectory()
		f.children[dirBase] = matches(directorySearchCap + 20)
		f.errs[dirBase] = &goldap.Error{ResultCode: code}
		app, cookies = directoryApp(t, f)

		status, body = searchGet(t, app, cookies, dirBase, "mm")
		require.Equal(t, http.StatusOK, status)
		has(t, body, "Showing the first 100 matches")
	}
}

// A size limit that stops the search says so: with the matches found until
// then, and without a match neither as "no match" nor as a list.
func TestDirectory_SearchLimitIsNotAnEmptyResult(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirBase] = matches(3)
	f.errs[dirBase] = &goldap.Error{ResultCode: goldap.LDAPResultSizeLimitExceeded}
	app, cookies := directoryApp(t, f)

	status, body := searchGet(t, app, cookies, dirBase, "mm")
	require.Equal(t, http.StatusOK, status)
	has(t, body, "Showing the first 3 matches")
	has(t, body, "More may exist")

	f = newFakeDirectory()
	f.errs[dirBase] = &goldap.Error{ResultCode: goldap.LDAPResultSizeLimitExceeded}
	app, cookies = directoryApp(t, f)

	status, body = searchGet(t, app, cookies, dirBase, "mm")
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="limited"`)
	has(t, body, "stopped the search")
	has(t, body, "use a longer text")
	lacks(t, body, "No entries match")
	lacks(t, body, "dir-results__item")
}

// A time or administrative limit is an error that tells the user to narrow the
// search; the matches found until then are not listed.
func TestDirectory_SearchStoppedOnTimeIsAnErrorToNarrow(t *testing.T) {
	cases := map[string]struct {
		code uint16
		want int
	}{
		"time limit":  {goldap.LDAPResultTimeLimitExceeded, http.StatusGatewayTimeout},
		"admin limit": {goldap.LDAPResultAdminLimitExceeded, http.StatusBadGateway},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeDirectory()
			f.children[dirBase] = matches(3)
			f.errs[dirBase] = &goldap.Error{ResultCode: tc.code}
			app, cookies := directoryApp(t, f)

			status, body := searchGet(t, app, cookies, dirBase, "mm")
			assert.Equal(t, tc.want, status)
			has(t, body, "to narrow the search")
			lacks(t, body, "dir-results__item")
		})
	}
}

// The server's time limit follows the time left on the request: one second
// less, whole seconds, never below one.
func TestDirectorySearchServerLimit(t *testing.T) {
	at := func(left time.Duration) int {
		ctx, cancel := context.WithTimeout(t.Context(), left)
		defer cancel()

		return directorySearchServerLimit(ctx)
	}

	assert.Equal(t, 9, at(10500*time.Millisecond))
	assert.Equal(t, 2, at(3500*time.Millisecond))
	assert.Equal(t, 1, at(1500*time.Millisecond))
	assert.Equal(t, 1, at(300*time.Millisecond), "at least one second")
	assert.Equal(t, 1, at(-time.Second), "an expired deadline")
	assert.Equal(t, int(directoryTimeout/time.Second)-1, directorySearchServerLimit(context.Background()))
}

// The request carries the limit computed from the context it is built with.
func TestDirectory_SearchRequestUsesTheTimeLeft(t *testing.T) {
	f := newFakeDirectory()
	ctx, cancel := context.WithTimeout(t.Context(), 4500*time.Millisecond)
	defer cancel()

	_, err := searchDirectory(ctx, f, dirBase, "mm")
	require.NoError(t, err)
	require.Len(t, f.asked(), 1)
	assert.Equal(t, 3, f.asked()[0].TimeLimit)
}

func TestDirectory_SearchOfAHiddenBaseIsNotReadable(t *testing.T) {
	f := newFakeDirectory()
	f.errs[dirOU] = &goldap.Error{ResultCode: goldap.LDAPResultNoSuchObject}
	app, cookies := directoryApp(t, f)

	status, body := searchGet(t, app, cookies, dirOU, "mm")
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-dir-state="unreadable"`)
}

// A bad base or a bad text is answered with 400 and reads nothing.
func TestDirectory_SearchRefusesBadInputWithoutARead(t *testing.T) {
	f := newFakeDirectory()
	app, cookies := directoryApp(t, f)

	for name, q := range map[string]url.Values{
		"base outside":  {"dn": {"dc=other,dc=com"}, "q": {"mm"}},
		"base no DN":    {"dn": {"not a dn"}, "q": {"mm"}},
		"text missing":  {"dn": {dirBase}},
		"text too long": {"dn": {dirBase}, "q": {strings.Repeat("a", directorySearchMax+1)}},
		"control char":  {"dn": {dirBase}, "q": {"a\x01b"}},
		"bidi override": {"dn": {dirBase}, "q": {"a\u202eb"}},
	} {
		status, _ := dirGet(t, app, cookies, "/directory/search", q)
		assert.Equal(t, http.StatusBadRequest, status, name)
	}

	assert.Empty(t, f.asked())
	assert.Empty(t, f.dialedAs)
}

func TestDirectory_SearchWithoutASessionIsRefused(t *testing.T) {
	f := newFakeDirectory()
	app, _ := directoryApp(t, f)

	status, _ := searchGet(t, app, nil, dirBase, "mm")
	assert.NotEqual(t, http.StatusOK, status)
	assert.Empty(t, f.dialedAs)
}

// The search shares the session's one-read slot with the tree, rejects like it
// and does not load the viewer snapshot.
func TestDirectory_SearchFollowsTheReadRules(t *testing.T) {
	t.Run("rejected sign-in ends the session", func(t *testing.T) {
		f := newFakeDirectory()
		app, cookies := directoryApp(t, f)
		app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
			return nil, nil, &goldap.Error{ResultCode: goldap.LDAPResultInvalidCredentials}
		}

		status, _ := searchGet(t, app, cookies, dirBase, "mm")
		assert.NotEqual(t, http.StatusOK, status)
		assert.Equal(t, 1, rejectedNotes(app))
	})

	t.Run("server time limit answers 504", func(t *testing.T) {
		f := newFakeDirectory()
		app, cookies := directoryApp(t, f)
		app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
			return failingReader{f, &goldap.Error{ResultCode: goldap.LDAPResultTimeLimitExceeded}}, func() {}, nil
		}

		status, _ := searchGet(t, app, cookies, dirBase, "mm")
		assert.Equal(t, http.StatusGatewayTimeout, status)
	})

	t.Run("other failure answers 502", func(t *testing.T) {
		f := newFakeDirectory()
		app, cookies := directoryApp(t, f)
		app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
			return failingReader{f, errors.New("connection reset")}, func() {}, nil
		}

		status, _ := searchGet(t, app, cookies, dirBase, "mm")
		assert.Equal(t, http.StatusBadGateway, status)
	})
}

func TestDirectory_PageOffersTheSearchToScripts(t *testing.T) {
	app, cookies := directoryApp(t, newFakeDirectory())

	status, body := dirGet(t, app, cookies, "/directory", nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, `data-search-url="/directory/search"`)
	has(t, body, `role="search"`)
	has(t, body, `minlength="2"`)
	lacks(t, body, "maxlength", "the browser counts UTF-16 units; the script counts code points")
}

func TestDirectory_SearchStartsFromTheSelectedEntryOfADeepLink(t *testing.T) {
	app, cookies := directoryApp(t, newFakeDirectory())

	_, body := dirGet(t, app, cookies, "/directory", nil)
	has(t, body, `name="dn" value="`+dirBase+`"`)

	f := newFakeDirectory()
	f.entries[strings.ToLower(dirOU)] = dirEntry(dirOU, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"users"}})
	app, cookies = directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory", url.Values{"dn": {dirOU}})
	require.Equal(t, http.StatusOK, status)
	has(t, body, `name="dn" value="`+dirOU+`"`)
	has(t, body, "Searching below "+dirOU)
}
