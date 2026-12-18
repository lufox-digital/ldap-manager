package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

// compareFixture seeds two users with their own and shared groups:
//
//	alice: department Sales,  groups grp-mid (member list), grp-other (memberOf only)
//	bob:   department Support, groups grp-mid (memberOf only), grp-leaf (member list)
//
// so that each of the three membership lists holds one group and "both"
// holds a group each user reaches through a different source.
func compareFixture(t *testing.T) (*App, []*http.Cookie) {
	t.Helper()

	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	alice := cachetest.NewUserWithDN(fxAliceDN, "usr-alice", "alice", true, []string{fxOtherDN})
	alice.Department = "Sales"
	alice.Title = "Clerk"
	bob := cachetest.NewUserWithDN(fxBobDN, "usr-bob", "bob", true, []string{fxMidDN})
	bob.Department = "Support"
	bob.Title = "Clerk"
	bob.Description = "Night shift"

	groups := []ldap.Group{
		fixtureGroup(fxMidDN, "grp-mid", []string{fxAliceDN}, nil),
		fixtureGroup(fxLeafDN, "grp-leaf", []string{fxBobDN}, nil),
		fixtureGroup(fxOtherDN, "grp-other", nil, nil),
	}
	cachetest.Seed(app.ldapCache, []ldap.User{alice, bob}, groups, []ldap.Computer{})

	return app, cookies
}

func comparePath(a, b string, extra ...string) string {
	q := url.Values{"type": {"user"}, "a": {a}, "b": {b}}
	for i := 0; i+1 < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}

	return "/compare?" + q.Encode()
}

// compareRowPattern matches the table row of an attribute and captures its
// result cell.
func compareRowPattern(label string) *regexp.Regexp {
	return regexp.MustCompile(`<tr data-compare-row[^>]*><th scope="row">` + regexp.QuoteMeta(label) + `</th>.*?</tr>`)
}

func compareRow(t *testing.T, body, label string) string {
	t.Helper()

	row := compareRowPattern(label).FindString(body)
	require.NotEmpty(t, row, "row %q", label)

	return row
}

// compareList returns the markup of one of the three membership lists.
func compareList(t *testing.T, body, title string) string {
	t.Helper()

	re := regexp.MustCompile(`<h3>` + regexp.QuoteMeta(title) + ` \(\d+\)</h3>.*?</div>`)
	list := re.FindString(body)
	require.NotEmpty(t, list, "list %q", title)

	return list
}

func TestCompare_DifferentUsers(t *testing.T) {
	app, cookies := compareFixture(t)

	status, body := getBody(t, app, comparePath(fxAliceDN, fxBobDN), cookies, nil)

	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "<h1")
	assert.Contains(t, body, "Compare users")

	dept := compareRow(t, body, "Department")
	assert.Contains(t, dept, "Sales")
	assert.Contains(t, dept, "Support")
	assert.Contains(t, dept, "<strong>Different</strong>")
	assert.NotContains(t, dept, "data-compare-same")

	title := compareRow(t, body, "Title")
	assert.Contains(t, title, "data-compare-same")
	assert.Contains(t, title, "Same")

	// The three lists: A only, both, B only. The group both users belong
	// to is known through the member list for one and through memberOf for
	// the other.
	onlyA := compareList(t, body, "Only usr-alice")
	assert.Contains(t, onlyA, "grp-other")
	assert.NotContains(t, onlyA, "grp-mid")
	assert.NotContains(t, onlyA, "grp-leaf")

	both := compareList(t, body, "Both")
	assert.Contains(t, both, "grp-mid")
	assert.NotContains(t, both, "grp-other")

	onlyB := compareList(t, body, "Only usr-bob")
	assert.Contains(t, onlyB, "grp-leaf")
	assert.NotContains(t, onlyB, "grp-mid")

	// Wording that keeps the page from being read as effective permissions.
	assert.Contains(t, body, "Direct group memberships visible to you")
	assert.Contains(t, body, "Nested groups and effective permissions are not shown")
	assert.Contains(t, body, "4 of 9 attributes differ")
}

// Two users with the same name and the same values are equal: no row
// differs, and the group lists show the same groups under "Both".
func TestCompare_EqualUsers(t *testing.T) {
	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	const (
		firstDN  = "cn=pat,ou=north,dc=test,dc=local"
		secondDN = "cn=pat,ou=south,dc=test,dc=local"
	)

	first := cachetest.NewUserWithDN(firstDN, "pat", "pat", true, nil)
	second := cachetest.NewUserWithDN(secondDN, "pat", "pat", true, nil)
	groups := []ldap.Group{fixtureGroup(fxMidDN, "grp-mid", []string{firstDN, secondDN}, nil)}
	cachetest.Seed(app.ldapCache, []ldap.User{first, second}, groups, []ldap.Computer{})

	status, body := getBody(t, app, comparePath(firstDN, secondDN), cookies, nil)

	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "0 of 9 attributes differ")
	assert.NotContains(t, body, "<strong>Different</strong>")
	assert.Contains(t, compareList(t, body, "Both"), "grp-mid")
	assert.Contains(t, compareList(t, body, "Only pat ("+firstDN+")"), "None.")
	assert.Contains(t, compareList(t, body, "Only pat ("+secondDN+")"), "None.")
	// Both columns carry the DN, so two users of one name stay apart.
	assert.Contains(t, body, firstDN)
	assert.Contains(t, body, secondDN)
}

// An attribute one user has and the other lacks differs, and the empty side
// says it is not set or not visible.
func TestCompare_MissingAttribute(t *testing.T) {
	app, cookies := compareFixture(t)

	_, body := getBody(t, app, comparePath(fxAliceDN, fxBobDN), cookies, nil)

	description := compareRow(t, body, "Description")
	assert.Contains(t, description, "not set or not visible")
	assert.Contains(t, description, "Night shift")
	assert.Contains(t, description, "<strong>Different</strong>")

	// Unset on both sides is equal, not different.
	email := compareRow(t, body, "Email")
	assert.Contains(t, email, "data-compare-same")
	assert.Equal(t, 2, strings.Count(email, "not set or not visible"))
}

// A user the viewer's snapshot does not hold answers like one that does not
// exist: the same 404, whichever side it is on, so the page cannot be used
// to probe for entries the viewer may not read.
func TestCompare_HiddenAndMissingUserAreIndistinguishable(t *testing.T) {
	app, cookies := compareFixture(t)

	const hiddenDN = "cn=hidden,ou=people,dc=test,dc=local"

	for _, side := range []string{"a", "b"} {
		t.Run("unknown user as "+side, func(t *testing.T) {
			path := func(unknown string) string {
				if side == "a" {
					return comparePath(unknown, fxBobDN)
				}

				return comparePath(fxAliceDN, unknown)
			}

			hiddenStatus, hiddenBody := getBody(t, app, path(hiddenDN), cookies, nil)
			missingStatus, missingBody := getBody(t, app, path("cn=never-existed,ou=people,dc=test,dc=local"), cookies, nil)

			require.Equal(t, http.StatusNotFound, hiddenStatus)
			assert.Equal(t, hiddenStatus, missingStatus)
			assert.Equal(t, hiddenBody, missingBody)
			assert.Contains(t, hiddenBody, "Page not found")
			assert.NotContains(t, hiddenBody, hiddenDN)
		})
	}

	// The choice of a second user is refused the same way for a first user
	// the viewer cannot read.
	status, _ := getBody(t, app, "/compare?type=user&a="+url.QueryEscape(hiddenDN), cookies, nil)
	assert.Equal(t, http.StatusNotFound, status)

	// A group is no user: it is as absent as a hidden entry.
	status, _ = getBody(t, app, comparePath(fxAliceDN, fxMidDN), cookies, nil)
	assert.Equal(t, http.StatusNotFound, status)
}

// Naming one user twice is refused, but only after the 404 check, so the
// refusal does not tell a readable user from an unreadable one.
func TestCompare_SameUserTwice(t *testing.T) {
	app, cookies := compareFixture(t)

	status, body := getBody(t, app, comparePath(fxAliceDN, fxAliceDN), cookies, nil)
	require.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, body, "Choose two different users")

	status, _ = getBody(t, app, comparePath("cn=hidden,dc=test", "cn=hidden,dc=test"), cookies, nil)
	assert.Equal(t, http.StatusNotFound, status)

	// Lookup is by exact DN, as on the user page: another spelling of the
	// same entry is not found and so never compares a user with itself.
	status, _ = getBody(t, app, comparePath(fxAliceDN, strings.ToUpper(fxAliceDN)), cookies, nil)
	assert.Equal(t, http.StatusNotFound, status)
}

func TestCompare_RefusesWhatItCannotCompare(t *testing.T) {
	app, cookies := compareFixture(t)

	for name, path := range map[string]string{
		"group":        "/compare?type=group&a=" + url.QueryEscape(fxMidDN) + "&b=" + url.QueryEscape(fxLeafDN),
		"computer":     "/compare?type=computer&a=x&b=y",
		"no type":      "/compare?a=" + url.QueryEscape(fxAliceDN) + "&b=" + url.QueryEscape(fxBobDN),
		"no first one": "/compare?type=user&b=" + url.QueryEscape(fxBobDN),
	} {
		t.Run(name, func(t *testing.T) {
			status, _ := getBody(t, app, path, cookies, nil)
			assert.Equal(t, http.StatusBadRequest, status)
		})
	}
}

// With a alone the page offers the other users as the second one.
func TestCompare_PickerOffersTheOtherUsers(t *testing.T) {
	app, cookies := compareFixture(t)

	status, body := getBody(t, app, "/compare?type=user&a="+url.QueryEscape(fxAliceDN), cookies, nil)

	require.Equal(t, http.StatusOK, status)
	assert.Regexp(t, `<label for="compare-b">Second user</label>`, body)
	assert.Regexp(t, `<select id="compare-b" name="b" required>`, body)
	assert.Contains(t, body, `<option value="`+fxBobDN+`">usr-bob (bob)`)
	assert.NotContains(t, body, `<option value="`+fxAliceDN+`">`, "the first user is not offered again")
}

// A membership only the user's memberOf records counts like one the group's
// member list records. Reading the member lists alone, as the user page did,
// would put grp-other under "only alice" although both users are in it.
func TestCompare_MembershipKnownOnlyThroughMemberOf(t *testing.T) {
	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	alice := cachetest.NewUserWithDN(fxAliceDN, "usr-alice", "alice", true, []string{fxOtherDN})
	bob := cachetest.NewUserWithDN(fxBobDN, "usr-bob", "bob", true, nil)
	// The group's member list names bob only: the member list of a group
	// above AD's range limit is read in part, and OpenLDAP fills memberOf
	// only with the overlay.
	groups := []ldap.Group{fixtureGroup(fxOtherDN, "grp-other", []string{fxBobDN}, nil)}
	cachetest.Seed(app.ldapCache, []ldap.User{alice, bob}, groups, []ldap.Computer{})

	_, body := getBody(t, app, comparePath(fxAliceDN, fxBobDN), cookies, nil)

	assert.Contains(t, compareList(t, body, "Both"), "grp-other")
	assert.Contains(t, compareList(t, body, "Only usr-alice"), "None.")
	assert.Contains(t, compareList(t, body, "Only usr-bob"), "None.")
}

// A memberOf value naming a group the viewer's snapshot lacks is left out of
// every list, as on the user page.
func TestCompare_LeavesOutGroupsTheViewerCannotRead(t *testing.T) {
	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	alice := cachetest.NewUserWithDN(fxAliceDN, "usr-alice", "alice", true, []string{fxHiddenGroupDN})
	bob := cachetest.NewUserWithDN(fxBobDN, "usr-bob", "bob", true, nil)
	cachetest.Seed(app.ldapCache, []ldap.User{alice, bob}, fixtureGroups(), []ldap.Computer{})

	_, body := getBody(t, app, comparePath(fxAliceDN, fxBobDN), cookies, nil)

	assert.NotContains(t, body, "grp-hidden")
	assert.NotContains(t, body, fxHiddenGroupDN)
}

// A memberOf value naming a group with no object in the snapshot renders no
// row at all, not a row with an empty name.
func TestCompare_GroupWithoutObjectRendersNoRow(t *testing.T) {
	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	alice := cachetest.NewUserWithDN(fxAliceDN, "usr-alice", "alice", true, []string{fxHiddenGroupDN})
	bob := cachetest.NewUserWithDN(fxBobDN, "usr-bob", "bob", true, nil)
	cachetest.Seed(app.ldapCache, []ldap.User{alice, bob}, []ldap.Group{}, []ldap.Computer{})

	status, body := getBody(t, app, comparePath(fxAliceDN, fxBobDN), cookies, nil)

	require.Equal(t, http.StatusOK, status)

	for _, heading := range []string{"Only usr-alice", "Both", "Only usr-bob"} {
		list := compareList(t, body, heading)

		assert.Contains(t, list, "None.", heading)
		assert.NotContains(t, list, "<li", heading)
	}
}

// "Show differences only" without a script: the server hides the rows whose
// values are equal and renders the switch checked.
func TestCompare_DifferencesOnlyHidesEqualRows(t *testing.T) {
	app, cookies := compareFixture(t)

	_, all := getBody(t, app, comparePath(fxAliceDN, fxBobDN), cookies, nil)
	_, diff := getBody(t, app, comparePath(fxAliceDN, fxBobDN, "diff", "1"), cookies, nil)

	assert.NotContains(t, compareRow(t, all, "Title"), " hidden")
	assert.NotContains(t, all, "data-compare-diff-only checked")

	assert.Contains(t, compareRow(t, diff, "Title"), " hidden")
	assert.NotContains(t, compareRow(t, diff, "Department"), " hidden")
	assert.Contains(t, diff, "data-compare-diff-only checked")
}

// The page is a real table with header cells, a caption and a real switch.
func TestCompare_Markup(t *testing.T) {
	app, cookies := compareFixture(t)

	_, body := getBody(t, app, comparePath(fxAliceDN, fxBobDN), cookies, nil)

	assert.Equal(t, 1, strings.Count(body, "<h1"), "one h1")
	assert.Contains(t, body, `<h2 id="compare-attributes"`)
	assert.Contains(t, body, `<h2 id="compare-groups"`)
	assert.Contains(t, body, `<caption class="sr-only">Attributes of usr-alice and usr-bob</caption>`)
	assert.Equal(t, 4, strings.Count(body, `<th scope="col">`), "attribute, A, B, result")
	assert.Equal(t, 9, strings.Count(body, `<th scope="row">`), "one row head per attribute")
	assert.Contains(t, body, `<input type="checkbox" role="switch" name="diff" value="1" data-compare-diff-only`)
	assert.Contains(t, body, `<label class="compare-toolbar__switch">`)
	assert.Contains(t, body, `role="status" data-compare-status`)
}

// A DN with characters that are special in a URL, in a filter and in HTML
// round-trips through the query string and is escaped in the page.
func TestCompare_DNWithSpecialCharacters(t *testing.T) {
	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	const oddDN = `cn=R&D\, <b>Team</b> #1+x,ou=people,dc=test,dc=local`

	odd := cachetest.NewUserWithDN(oddDN, "R&D, <b>Team</b> #1+x", "rd", true, nil)
	bob := cachetest.NewUserWithDN(fxBobDN, "usr-bob", "bob", true, nil)
	cachetest.Seed(app.ldapCache, []ldap.User{odd, bob}, fixtureGroups(), []ldap.Computer{})

	status, body := getBody(t, app, comparePath(oddDN, fxBobDN), cookies, nil)

	require.Equal(t, http.StatusOK, status)
	assert.NotContains(t, body, "<b>Team</b>", "markup in a name is escaped")
	assert.Contains(t, body, "&lt;b&gt;Team&lt;/b&gt;")

	status, body = getBody(t, app, "/compare?type=user&a="+url.QueryEscape(oddDN), cookies, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, `<option value="`+fxBobDN+`">`)
}

// The page is a read: read-only mode keeps it, with or without the export,
// and it carries no write control or CSRF token.
func TestCompare_ReadOnlyMode(t *testing.T) {
	for _, exportDisabled := range []bool{false, true} {
		app, cookies, _ := readOnlyFixtureApp(t)
		app.exportDisabled = exportDisabled

		for _, path := range []string{
			comparePath(fxAliceDN, fxBobDN),
			"/compare?type=user&a=" + url.QueryEscape(fxAliceDN),
		} {
			status, body := getBody(t, app, path, cookies, nil)

			require.Equal(t, http.StatusOK, status, path)

			for _, control := range readOnlyWriteControls {
				assert.NotContains(t, body, control, path)
			}

			assert.NotContains(t, body, "csrf", path)
			assert.NotContains(t, body, `method="post"`, path)
		}
	}
}

// Both entry points that need no selection: the user page links to the
// choice of a second user, also in read-only mode and with export disabled.
func TestCompare_UserPageLinksToIt(t *testing.T) {
	app, cookies, _ := readOnlyFixtureApp(t)
	app.exportDisabled = true

	href := "/compare?type=user&amp;a=" + url.QueryEscape(fxAliceDN)

	for _, path := range []string{
		"/users/" + url.PathEscape(fxAliceDN),
		"/users/" + url.PathEscape(fxAliceDN) + "?fragment=drawer",
	} {
		_, body := getBody(t, app, path, cookies, map[string]string{"HX-Request": "true"})

		assert.Contains(t, body, `<a href="`+href+`">Compare with…</a>`, path)
	}
}

// The comparison needs a signed-in user.
func TestCompare_RequiresSignIn(t *testing.T) {
	app, _ := compareFixture(t)

	status, _ := getBody(t, app, comparePath(fxAliceDN, fxBobDN), nil, nil)

	assert.Equal(t, http.StatusSeeOther, status)
}

// Two users of the same name must not get two identical headings over the
// group lists: the DN tells them apart, as in the column heads.
func TestCompare_SameNameUsersGetDistinctGroupHeadings(t *testing.T) {
	const (
		patADN = "cn=pat,ou=a,dc=test"
		patBDN = "cn=pat,ou=b,dc=test"
		gADN   = "cn=grp-a,ou=groups,dc=test"
		gBDN   = "cn=grp-b,ou=groups,dc=test"
	)

	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	patA := cachetest.NewUserWithDN(patADN, "pat", "pat.a", true, nil)
	patB := cachetest.NewUserWithDN(patBDN, "pat", "pat.b", true, nil)
	groups := []ldap.Group{
		fixtureGroup(gADN, "grp-a", []string{patADN}, nil),
		fixtureGroup(gBDN, "grp-b", []string{patBDN}, nil),
	}
	cachetest.Seed(app.ldapCache, []ldap.User{patA, patB}, groups, []ldap.Computer{})

	status, body := getBody(t, app, comparePath(patADN, patBDN), cookies, nil)
	require.Equal(t, http.StatusOK, status)

	onlyA := compareList(t, body, "Only pat ("+patADN+")")
	assert.Contains(t, onlyA, "grp-a")
	assert.NotContains(t, onlyA, "grp-b")

	onlyB := compareList(t, body, "Only pat ("+patBDN+")")
	assert.Contains(t, onlyB, "grp-b")

	// Different names keep the short heading.
	app2, cookies2 := compareFixture(t)
	_, body = getBody(t, app2, comparePath(fxAliceDN, fxBobDN), cookies2, nil)
	assert.Contains(t, body, "<h3>Only usr-alice (")
}
