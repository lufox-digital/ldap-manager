package web

import (
	"slices"
	"sort"
	"strings"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// compareTypeUser is the only value of the type parameter of /compare.
const compareTypeUser = "user"

// handleCompare answers GET /compare?type=user&a=<DN>&b=<DN>: the
// attributes and the direct group memberships of two users side by side.
// With a alone it offers the users to choose b from.
//
// Both users come from the viewer's own directory snapshot, the entries
// the user page shows. A DN the snapshot does not hold gets the same 404
// whether the entry does not exist or the viewer may not read it, so the
// page tells nothing about entries the viewer cannot see. The page writes
// nothing to the directory, so it needs no CSRF token and read-only mode
// keeps it.
func (a *App) handleCompare(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	if c.Query("type") != compareTypeUser {
		return sendError(c, fiber.StatusBadRequest, "Cannot compare these",
			"Only users can be compared: the type parameter must be \"user\".")
	}

	aDN, bDN := c.Query("a"), c.Query("b")
	if aDN == "" {
		return sendError(c, fiber.StatusBadRequest, "Nothing to compare", "Name the first user in the a parameter.")
	}

	dir := viewerDirectoryFor(c)

	userA, ok := lookupUserByDN(dir, aDN)
	if !ok {
		return compareNotFound(c)
	}

	if bDN == "" {
		return a.renderComparePicker(c, dir, viewerDN, userA)
	}

	userB, ok := lookupUserByDN(dir, bDN)
	if !ok {
		return compareNotFound(c)
	}

	if userA.DN() == userB.DN() {
		return sendError(c, fiber.StatusBadRequest, "Choose two different users",
			"The a and b parameters name the same user. Choose two different users.")
	}

	vm := buildCompareVM(dir, userA, userB)
	vm.DiffOnly = c.Query("diff") == "1"

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.ComparePageV2(vm, a.paletteContextFor(dir, viewerDN)).
		Render(c.Context(), c.Response().BodyWriter())
}

// compareNotFound is the answer for a user the viewer's snapshot does not
// hold: the user page's own 404.
func compareNotFound(c fiber.Ctx) error {
	c.Status(fiber.StatusNotFound)
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.FourOhFour(c.Path(), isSignedIn(c)).Render(c.Context(), c.Response().BodyWriter())
}

// renderComparePicker offers every other user of the viewer's snapshot as
// the second user of a comparison with first.
func (a *App) renderComparePicker(c fiber.Ctx, dir *ldap_cache.Manager, viewerDN string, first ldap.User) error {
	others := slices.DeleteFunc(dir.FindUsers(true), func(u ldap.User) bool { return u.DN() == first.DN() })
	sortUsersByCN(others)

	candidates := make([]templates.CompareCandidate, 0, len(others))
	for _, u := range others {
		candidates = append(candidates, templates.CompareCandidate{
			DN:    u.DN(),
			Label: u.CN() + " (" + u.SAMAccountName + ") \u00b7 " + immediateOU(u.DN()),
		})
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.ComparePickerV2(templates.CompareSubjectOf(first), candidates, a.paletteContextFor(dir, viewerDN)).
		Render(c.Context(), c.Response().BodyWriter())
}

// buildCompareVM lines up the attributes and the direct group memberships
// of two users of one directory snapshot.
//
// The attribute rows are the columns of the user export (userExportColumns)
// except the DN, which the column heads show, and the group column, which
// the group lists replace. A value the directory hides from the viewer is
// indistinguishable from an empty one, so both read "not set or not
// visible" and count as equal.
func buildCompareVM(dir *ldap_cache.Manager, a, b ldap.User) templates.ComparePageVM {
	vm := templates.ComparePageVM{
		A: templates.CompareSubjectOf(a),
		B: templates.CompareSubjectOf(b),
	}

	for _, col := range userExportColumns(dir) {
		if col.Key == keyDN || col.Key == keyMemberOf {
			continue
		}

		row := templates.CompareRow{Label: col.Label, A: nonEmpty(col.Values(a)), B: nonEmpty(col.Values(b))}
		row.Same = slices.Equal(row.A, row.B)

		if !row.Same {
			vm.Differing++
		}

		vm.Rows = append(vm.Rows, row)
	}

	vm.OnlyA, vm.Both, vm.OnlyB = compareGroups(dir, a, b)

	return vm
}

// compareGroups splits the direct group memberships the viewer can see
// into the groups of a only, of both, and of b only. A membership counts
// when the user's memberOf names the group or the group's member list names
// the user (ldap_cache.MemberGroupDNs), and only for groups in the viewer's
// snapshot. Nested groups are not followed.
func compareGroups(dir *ldap_cache.Manager, a, b ldap.User) (onlyA, both, onlyB []templates.CompareGroup) {
	// One read of the snapshot serves both the membership lookup and the
	// DN index, so the two cannot disagree about which groups exist.
	groups := dir.FindGroups()
	lookup := ldap_cache.NewMemberGroupLookup(groups)

	byDN := make(map[string]ldap.Group, len(groups))
	for _, g := range groups {
		byDN[g.DN()] = g
	}

	groupsOf := func(dn string, memberOf []string) []string {
		out := slices.DeleteFunc(lookup.GroupDNs(dn, memberOf), func(groupDN string) bool {
			_, ok := byDN[groupDN]

			return !ok
		})
		slices.Sort(out)

		return out
	}

	inA, inB := groupsOf(a.DN(), a.Groups), groupsOf(b.DN(), b.Groups)

	pick := func(dns []string, other []string, wantInOther bool) []templates.CompareGroup {
		var out []templates.CompareGroup

		for _, dn := range dns {
			if slices.Contains(other, dn) != wantInOther {
				continue
			}

			group, ok := byDN[dn]
			if !ok {
				continue
			}

			out = append(out, templates.CompareGroupOf(group))
		}

		sort.SliceStable(out, func(i, j int) bool {
			return strings.ToLower(out[i].CN) < strings.ToLower(out[j].CN)
		})

		return out
	}

	return pick(inA, inB, false), pick(inA, inB, true), pick(inB, inA, false)
}

// nonEmpty returns the values that are not empty, or nil for none.
func nonEmpty(values []string) []string {
	var out []string

	for _, v := range values {
		if v != "" {
			out = append(out, v)
		}
	}

	return out
}
