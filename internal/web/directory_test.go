package web

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	dirBase = "dc=test,dc=com"
	dirOU   = "ou=users,dc=test,dc=com"
)

// fakeDirectory answers the reads of the directory browser from a table and
// records what it was asked.
type fakeDirectory struct {
	mu       sync.Mutex
	entries  map[string]*goldap.Entry   // base-scope reads by lower-case DN
	children map[string][]*goldap.Entry // one-level reads by lower-case DN
	errs     map[string]error           // error for a DN, either scope
	block    chan struct{}              // when set, every read waits for it
	requests []*goldap.SearchRequest
	pulled   int // children the paged iterator handed out
	dialedAs []string
}

func newFakeDirectory() *fakeDirectory {
	return &fakeDirectory{
		entries:  map[string]*goldap.Entry{},
		children: map[string][]*goldap.Entry{},
		errs:     map[string]error{},
	}
}

func dirEntry(dn string, attrs map[string][]string) *goldap.Entry {
	e := &goldap.Entry{DN: dn}
	for name, values := range attrs {
		e.Attributes = append(e.Attributes, goldap.NewEntryAttribute(name, values))
	}

	return e
}

func (f *fakeDirectory) wait() {
	if f.block != nil {
		<-f.block
	}
}

func (f *fakeDirectory) SearchIter(_ context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) {
		f.wait()
		f.mu.Lock()
		f.requests = append(f.requests, req)
		err, entry := f.errs[strings.ToLower(req.BaseDN)], f.entries[strings.ToLower(req.BaseDN)]
		f.mu.Unlock()

		if err != nil {
			yield(nil, err)

			return
		}

		if entry != nil {
			yield(entry, nil)
		}
	}
}

func (f *fakeDirectory) SearchPagedIter(_ context.Context, req *goldap.SearchRequest, _ uint32) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) {
		f.wait()
		f.mu.Lock()
		f.requests = append(f.requests, req)
		err, kids := f.errs[strings.ToLower(req.BaseDN)], f.children[strings.ToLower(req.BaseDN)]
		f.mu.Unlock()

		for _, kid := range kids {
			f.mu.Lock()
			f.pulled++
			f.mu.Unlock()

			if !yield(kid, nil) {
				return
			}
		}

		if err != nil {
			yield(nil, err)
		}
	}
}

func (f *fakeDirectory) asked() []*goldap.SearchRequest {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]*goldap.SearchRequest(nil), f.requests...)
}

// directoryApp is an app whose browser reads from f. The sign-in of the test
// session is cn=john.doe with password testpass.
func directoryApp(t *testing.T, f *fakeDirectory) (*App, []*http.Cookie) {
	t.Helper()

	app, store := setupFullTestApp(t)
	app.ldapConfig.BaseDN = dirBase
	app.directoryDial = func(_ context.Context, dn, password string) (directoryReader, func(), error) {
		f.mu.Lock()
		f.dialedAs = append(f.dialedAs, dn+"|"+password)
		f.mu.Unlock()

		return f, func() {}, nil
	}

	return app, createAuthSession(t, app, store)
}

func dirGet(t *testing.T, app *App, cookies []*http.Cookie, route string, q url.Values) (int, string) {
	t.Helper()

	if len(q) > 0 {
		route += "?" + q.Encode()
	}

	return getBody(t, app, route, cookies, nil)
}

// The page shows the base as the tree's only item, with the tree pattern's
// roles, one tab stop, and reads nothing until the user opens or selects.
func TestDirectory_PageShowsTheBaseAndReadsNothing(t *testing.T) {
	f := newFakeDirectory()
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory", nil)
	require.Equal(t, http.StatusOK, status)

	has(t, body, `role="tree"`)
	has(t, body, `role="treeitem"`)
	has(t, body, `aria-level="1"`)
	has(t, body, `aria-expanded="false"`)
	has(t, body, `data-dn="`+dirBase+`"`)
	has(t, body, `tabindex="0"`)
	has(t, body, "Select an entry in the tree")
	has(t, body, `src="/static/js/v2-directory.js"`, "the script that opens the tree")
	assert.Empty(t, f.asked(), "the page alone reads nothing from the directory")
	assert.Equal(t, 1, strings.Count(body, `tabindex="0"`), "the tree has one tab stop")
}

// The navigation offers the page.
func TestDirectory_NavigationLinksToIt(t *testing.T) {
	app, cookies := directoryApp(t, newFakeDirectory())

	_, body := dirGet(t, app, cookies, "/users", nil)
	has(t, body, `href="/directory"`)
}

// Children come back sorted, containers first, with the depth, the icon kind
// and the leaf marker; the search is one level, paged and read with the
// signed-in user's bind.
func TestDirectory_ChildrenAreListedForTheTree(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirBase] = []*goldap.Entry{
		dirEntry("cn=zed,"+dirBase, map[string][]string{"objectClass": {"inetOrgPerson"}, "hasSubordinates": {"FALSE"}}),
		dirEntry("ou=groups,"+dirBase, map[string][]string{"objectClass": {"organizationalUnit"}, "hasSubordinates": {"TRUE"}}),
		dirEntry("cn=ops,"+dirBase, map[string][]string{"objectClass": {"groupOfNames"}}),
		dirEntry("cn=ws-1,"+dirBase, map[string][]string{"objectClass": {"user", "computer"}}),
		dirEntry("cn=odd,"+dirBase, map[string][]string{"objectClass": {"device"}}),
	}
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
	require.Equal(t, http.StatusOK, status)

	order := []string{"ou=groups", "cn=odd", "cn=ops", "cn=ws-1", "cn=zed"}
	last := -1

	for _, label := range order {
		at := strings.Index(body, `aria-label="`+label+`"`)
		require.Positive(t, at+1, "%s is listed", label)
		assert.Greater(t, at, last, "%s comes after the previous one", label)
		last = at
	}

	has(t, body, `aria-level="2"`)
	has(t, body, `data-kind="container"`)
	has(t, body, `data-kind="group"`)
	has(t, body, `data-kind="user"`)
	has(t, body, `data-kind="other"`)
	has(t, body, `data-kind="computer"`, "a computer that is also a user is a computer")

	leaf := body[strings.Index(body, `aria-label="cn=zed"`):]
	leaf = leaf[:strings.Index(leaf, ">")]
	assert.NotContains(t, leaf, "aria-expanded", "an entry without children has no expand state")

	reqs := f.asked()
	require.Len(t, reqs, 1)
	assert.Equal(t, goldap.ScopeSingleLevel, reqs[0].Scope)
	assert.Equal(t, dirBase, reqs[0].BaseDN)
	assert.Equal(t, []string{"cn=john.doe,ou=users,dc=test,dc=com|testpass"}, f.dialedAs, "read with the signed-in user's own bind")
}

// More children than the cap list the first ones and say so; the search stops
// at the cap instead of reading the rest.
func TestDirectory_ChildrenStopAtTheCap(t *testing.T) {
	f := newFakeDirectory()

	for i := range directoryChildCap + 40 {
		dn := "cn=e" + strings.Repeat("0", 4-len(itoa(i))) + itoa(i) + "," + dirBase
		f.children[dirBase] = append(f.children[dirBase], dirEntry(dn, map[string][]string{"objectClass": {"person"}}))
	}

	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
	require.Equal(t, http.StatusOK, status)

	assert.Equal(t, directoryChildCap, strings.Count(body, `role="treeitem"`))
	has(t, body, `data-dir-state="truncated"`)
	has(t, body, "Showing the first 500 entries")
	assert.LessOrEqual(t, f.pulled, directoryChildCap+1, "the iterator was not drained")
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}

	var out []byte

	for ; i > 0; i /= 10 {
		out = append([]byte{digits[i%10]}, out...)
	}

	return string(out)
}

// A server that stops at its size limit gives the entries it had, marked cut.
func TestDirectory_ChildrenKeepWhatAServerLimitLeft(t *testing.T) {
	f := newFakeDirectory()
	f.children[dirBase] = []*goldap.Entry{dirEntry("cn=a,"+dirBase, map[string][]string{"objectClass": {"person"}})}
	f.errs[dirBase] = &goldap.Error{ResultCode: goldap.LDAPResultSizeLimitExceeded}
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
	require.Equal(t, http.StatusOK, status)
	has(t, body, `aria-label="cn=a"`)
	has(t, body, `data-dir-state="truncated"`)
}

// An entry the bind cannot see, and one that does not exist, read the same:
// a stated state, not an error page and not an empty list.
func TestDirectory_HiddenAndMissingEntriesReadAsNotReadable(t *testing.T) {
	for name, code := range map[string]uint16{
		"no such object":      goldap.LDAPResultNoSuchObject,
		"insufficient access": goldap.LDAPResultInsufficientAccessRights,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeDirectory()
			f.errs[strings.ToLower(dirOU)] = &goldap.Error{ResultCode: code}
			app, cookies := directoryApp(t, f)

			status, body := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirOU}})
			require.Equal(t, http.StatusOK, status)
			has(t, body, `data-dir-state="unreadable"`)
			lacks(t, body, `data-dir-state="empty"`)

			status, body = dirGet(t, app, cookies, "/directory/entry", url.Values{"dn": {dirOU}})
			require.Equal(t, http.StatusOK, status)
			has(t, body, `data-dir-state="unreadable"`)
			lacks(t, body, "<table")
		})
	}
}

func TestDirectory_EmptyContainerSaysSo(t *testing.T) {
	app, cookies := directoryApp(t, newFakeDirectory())

	_, body := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirOU}})
	has(t, body, `data-dir-state="empty"`)
}

// Any other failure is an error status, not an empty tree.
func TestDirectory_OtherFailuresAreErrors(t *testing.T) {
	f := newFakeDirectory()
	f.errs[strings.ToLower(dirOU)] = &goldap.Error{ResultCode: goldap.LDAPResultBusy}
	app, cookies := directoryApp(t, f)

	status, _ := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirOU}})
	assert.Equal(t, http.StatusBadGateway, status)
}

// The attribute view shows every attribute the bind got, sorted, multi-valued
// ones value by value, escaped, with bytes that are no text as their size and
// sensitive attributes withheld.
func TestDirectory_EntryShowsEveryAttribute(t *testing.T) {
	f := newFakeDirectory()
	dn := "cn=alice," + dirOU
	entry := dirEntry(dn, map[string][]string{
		"objectClass":     {"inetOrgPerson", "person"},
		"mail":            {"alice@example.com", "a@example.com"},
		"description":     {"<script>alert(1)</script>"},
		"userPassword":    {"{SSHA}secret-hash"},
		"createTimestamp": {"20260101000000Z"},
	})
	entry.Attributes = append(entry.Attributes, &goldap.EntryAttribute{Name: "jpegPhoto", Values: []string{"\xff\xd8"}, ByteValues: [][]byte{{0xff, 0xd8, 0x00, 0x01}}})
	f.entries[strings.ToLower(dn)] = entry
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/entry", url.Values{"dn": {dn}})
	require.Equal(t, http.StatusOK, status)

	has(t, body, "alice@example.com")
	has(t, body, "a@example.com")
	has(t, body, "createTimestamp", "operational attributes are shown")
	has(t, body, "binary, 4 bytes")
	has(t, body, "&lt;script&gt;alert(1)&lt;/script&gt;")
	lacks(t, body, "<script>alert(1)")
	has(t, body, "hidden: sensitive attribute")
	lacks(t, body, "secret-hash")
	assert.Less(t, strings.Index(body, "createTimestamp"), strings.Index(body, ">mail<"), "attributes are sorted by name")
	has(t, body, "<code>inetOrgPerson</code>")
	assert.Zero(t, strings.Count(body, ">objectClass<"), "classes are listed in their own list, not as a table row")

	reqs := f.asked()
	require.Len(t, reqs, 1)
	assert.Equal(t, goldap.ScopeBaseObject, reqs[0].Scope)
	assert.Equal(t, []string{"*", "+"}, reqs[0].Attributes)
}

// The page with a DN shows that entry without any script.
func TestDirectory_PageWithDNRendersTheEntry(t *testing.T) {
	f := newFakeDirectory()
	f.entries[strings.ToLower(dirOU)] = dirEntry(dirOU, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"users"}})
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory", url.Values{"dn": {dirOU}})
	require.Equal(t, http.StatusOK, status)
	has(t, body, "<code>"+dirOU+"</code>")
	lacks(t, body, "Select an entry in the tree")
}

// A DN that is no DN, or lies outside the base, is refused before any read.
func TestDirectory_RefusesDNsOutsideTheBase(t *testing.T) {
	cases := map[string]string{
		"outside the base":   "dc=other,dc=org",
		"sibling suffix":     "ou=x,dc=evil-test,dc=com",
		"does not parse":     "not a dn",
		"control character":  "cn=a\x00,dc=test,dc=com",
		"too long":           "cn=" + strings.Repeat("a", 7990) + "," + dirBase,
		"parent of the base": "dc=com",
	}

	for _, route := range []string{"/directory", "/directory/children", "/directory/entry"} {
		for name, dn := range cases {
			t.Run(route+" "+name, func(t *testing.T) {
				f := newFakeDirectory()
				app, cookies := directoryApp(t, f)

				status, _ := dirGet(t, app, cookies, route, url.Values{"dn": {dn}})
				assert.Equal(t, http.StatusBadRequest, status)
				assert.Empty(t, f.asked(), "nothing was read")
			})
		}
	}
}

// Without dn the children and the entry are those of the base.
func TestDirectory_NoDNMeansTheBase(t *testing.T) {
	f := newFakeDirectory()
	f.entries[dirBase] = dirEntry(dirBase, map[string][]string{"objectClass": {"dcObject"}, "dc": {"test"}})
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/entry", nil)
	require.Equal(t, http.StatusOK, status)
	has(t, body, "<code>"+dirBase+"</code>")
}

// A directory that rejects the sign-in ends the session instead of showing an
// empty tree.
func TestDirectory_RejectedSignInEndsTheSession(t *testing.T) {
	f := newFakeDirectory()
	app, cookies := directoryApp(t, f)
	app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
		return nil, nil, &goldap.Error{ResultCode: goldap.LDAPResultInvalidCredentials}
	}

	status, _ := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
	assert.Contains(t, []int{http.StatusSeeOther, http.StatusFound, http.StatusUnauthorized}, status)

	status, _ = dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
	assert.NotEqual(t, http.StatusOK, status, "the session is gone")
}

// A directory that does not answer gives a gateway timeout within the limit.
func TestDirectory_SilentDirectoryTimesOut(t *testing.T) {
	f := newFakeDirectory()
	f.block = make(chan struct{})

	defer close(f.block)

	app, cookies := directoryApp(t, f)
	app.directoryTimeout = 80 * time.Millisecond

	started := time.Now()
	status, _ := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})

	assert.Equal(t, http.StatusGatewayTimeout, status)
	assert.Less(t, time.Since(started), 2*time.Second)
}

// Read-only mode keeps the browser: it writes nothing.
func TestDirectory_ReadOnlyModeKeepsIt(t *testing.T) {
	f := newFakeDirectory()
	app, cookies := directoryApp(t, f)
	app.readOnlyMode = true

	status, _ := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
	assert.Equal(t, http.StatusOK, status)
}

// Without a session the routes send the visitor to sign in.
func TestDirectory_NeedsASession(t *testing.T) {
	app, _ := directoryApp(t, newFakeDirectory())

	for _, route := range []string{"/directory", "/directory/children", "/directory/entry"} {
		status, _ := dirGet(t, app, nil, route, nil)
		assert.NotEqual(t, http.StatusOK, status, route)
	}
}

func TestDirectoryKind(t *testing.T) {
	cases := map[string][]string{
		directoryKindComputer:  {"top", "user", "computer"},
		directoryKindGroup:     {"top", "groupOfUniqueNames"},
		directoryKindContainer: {"organizationalUnit"},
		directoryKindUser:      {"inetOrgPerson"},
		directoryKindOther:     {"device"},
	}

	for want, classes := range cases {
		assert.Equal(t, want, directoryKind(classes), classes)
	}

	assert.Equal(t, directoryKindOther, directoryKind(nil))
}

func TestDirectoryLevelAndLabel(t *testing.T) {
	assert.Equal(t, 1, directoryLevel(dirBase, dirBase))
	assert.Equal(t, 2, directoryLevel(dirBase, dirOU))
	assert.Equal(t, 3, directoryLevel(dirBase, "cn=a,"+dirOU))
	assert.Equal(t, "ou=users", directoryLabel(dirOU))
	assert.Equal(t, "cn=Smith, J", directoryLabel(`cn=Smith\, J,`+dirOU))
	assert.Equal(t, "garbage", directoryLabel("garbage"))
}

func TestResultCodeAndHidden(t *testing.T) {
	assert.True(t, hidden(&goldap.Error{ResultCode: goldap.LDAPResultNoSuchObject}))
	assert.True(t, hidden(errors.Join(errors.New("x"), &goldap.Error{ResultCode: goldap.LDAPResultInsufficientAccessRights})))
	assert.False(t, hidden(&goldap.Error{ResultCode: goldap.LDAPResultBusy}))
	assert.False(t, hidden(errors.New("plain")))
}

// An attribute with many values (a large group's members) shows the first
// directoryValueCap values and counts the rest.
func TestDirectory_LongValueListsAreCut(t *testing.T) {
	f := newFakeDirectory()
	dn := "cn=everyone," + dirOU
	members := make([]string, 0, directoryValueCap+7)

	for i := range directoryValueCap + 7 {
		members = append(members, "cn=m"+itoa(i)+","+dirOU)
	}

	f.entries[strings.ToLower(dn)] = dirEntry(dn, map[string][]string{"objectClass": {"groupOfNames"}, "member": members})
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/entry", url.Values{"dn": {dn}})
	require.Equal(t, http.StatusOK, status)

	has(t, body, "cn=m0,"+dirOU)
	has(t, body, "cn=m"+itoa(directoryValueCap-1)+",")
	lacks(t, body, "cn=m"+itoa(directoryValueCap)+",")
	has(t, body, "7 more values are not shown.")
}

// Credential attributes stay hidden under their option-carrying names and
// under the names directory servers use besides userPassword.
func TestDirectory_SensitiveAttributesStayHidden(t *testing.T) {
	f := newFakeDirectory()
	dn := "cn=pc01," + dirOU
	f.entries[strings.ToLower(dn)] = dirEntry(dn, map[string][]string{
		"objectClass":        {"computer"},
		"ms-Mcs-AdmPwd":      {"Zx-laps-one"},
		"msLAPS-Password":    {"Zx-laps-two"},
		"userPassword;x-opt": {"Zx-option-value"},
		"krbPrincipalKey":    {"Zx-kerberos-value"},
		"description":        {"visible text"},
	})
	app, cookies := directoryApp(t, f)

	_, body := dirGet(t, app, cookies, "/directory/entry", url.Values{"dn": {dn}})

	has(t, body, "visible text")

	for _, value := range []string{"Zx-laps-one", "Zx-laps-two", "Zx-option-value", "Zx-kerberos-value"} {
		lacks(t, body, value)
	}

	assert.Equal(t, 4, strings.Count(body, "hidden: sensitive attribute"))
}

// A value with a bidirectional override is shown as binary, not as text that
// reorders its surroundings.
func TestIsDisplayTextRefusesBidiOverrides(t *testing.T) {
	assert.True(t, isDisplayText([]byte("plain \u00e4 text\n")))
	assert.False(t, isDisplayText([]byte("ab\u202ecd")))
	assert.False(t, isDisplayText([]byte("ab\u2066cd")))
}

// failingReader fails every paged read at once with err, as a client does
// when its own timeout, set to the time left, fires before the request's.
type failingReader struct {
	*fakeDirectory
	err error
}

func (r failingReader) SearchPagedIter(context.Context, *goldap.SearchRequest, uint32) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) { yield(nil, r.err) }
}

type netTimeout struct{}

func (netTimeout) Error() string   { return "i/o timeout" }
func (netTimeout) Timeout() bool   { return true }
func (netTimeout) Temporary() bool { return false }

// A timeout the client reports itself is a 504 like the request's own deadline,
// not a 502; any other failure stays a 502.
func TestDirectory_ClientTimeoutsAnswer504(t *testing.T) {
	cases := map[string]struct {
		err  error
		want int
	}{
		"deadline error":  {context.DeadlineExceeded, http.StatusGatewayTimeout},
		"wrapped":         {fmt.Errorf("search: %w", context.DeadlineExceeded), http.StatusGatewayTimeout},
		"network timeout": {&net.OpError{Op: "read", Err: netTimeout{}}, http.StatusGatewayTimeout},
		"other failure":   {errors.New("connection reset"), http.StatusBadGateway},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeDirectory()
			app, cookies := directoryApp(t, f)
			app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
				return failingReader{f, tc.err}, func() {}, nil
			}

			status, _ := dirGet(t, app, cookies, "/directory/children", url.Values{"dn": {dirBase}})
			assert.Equal(t, tc.want, status)
		})
	}
}
