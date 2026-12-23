// Package web — V2 /groups list + group detail handlers (spec §6.2).
package web

import (
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/gofiber/fiber/v3"

	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// buildGroupDrawerVM hydrates the group drawer view-model for a given group
// DN. Returns (vm, found). The result is safe to render in both
// drawer-fragment and full-page contexts — the caller chooses the wrapper.
//
// Members are resolved from the viewer's directory snapshot dir against the
// group's Members DN list so the template can render them as tags with proper
// CN/DN. Members the viewer may not read are left out.
func (a *App) buildGroupDrawerVM(dir *ldap_cache.Manager, groupDN, viewerDN string) (templates.GroupDrawerVM, bool) {
	group, ok := lookupGroupByDN(dir, groupDN)
	if !ok {
		return templates.GroupDrawerVM{}, false
	}

	pinned := false
	if a.pinnedStore != nil && viewerDN != "" {
		pinned, _ = a.pinnedStore.IsPinned(viewerDN, groupDN)
	}

	fullGroup := populateMembersForGroup(dir, &group)
	ouName := immediateOU(groupDN)

	// The forms also offer the members and groups whose membership only a
	// memberOf records: adding them writes them to the member list.
	unlisted, listedUsers := map[string]bool{}, *fullGroup
	listedUsers.Members = slices.DeleteFunc(slices.Clone(fullGroup.Members), func(u ldap.User) bool {
		return markUnlisted(unlisted, u.DN(), dir.OnlyInMemberOf(u.DN(), groupDN))
	})

	// The page cuts a long list, and a marked user must not fall behind the cut.
	markedFirst(fullGroup.Members, unlisted, func(u ldap.User) string { return u.DN() })

	unassigned := filterUnassignedUsers(dir.FindUsers(true), &listedUsers)
	sortUsersByCN(unassigned)

	allGroups := dir.FindGroups()
	childGroups := resolveChildGroups(&fullGroup.Group, allGroups)
	sortGroupsByCN(childGroups)

	listedChildren := slices.DeleteFunc(slices.Clone(childGroups), func(g ldap.Group) bool {
		return markUnlisted(unlisted, g.DN(), dir.OnlyInMemberOf(g.DN(), groupDN))
	})
	addableChildren := filterAddableChildGroups(allGroups, &fullGroup.Group, listedChildren)
	sortGroupsByCN(addableChildren)

	unlistedParents := map[string]bool{}
	listedParents := slices.DeleteFunc(slices.Clone(fullGroup.ParentGroups), func(g ldap.Group) bool {
		return markUnlisted(unlistedParents, g.DN(), dir.OnlyInMemberOf(groupDN, g.DN()))
	})
	addableParents := filterAddableParentGroups(allGroups, &fullGroup.Group, listedParents)
	sortGroupsByCN(addableParents)

	return templates.GroupDrawerVM{
		Group:           fullGroup,
		Pinned:          pinned,
		OUName:          ouName,
		OUPivotHref:     buildGroupOUPivotHref(ouName),
		UnassignedUsers: unassigned,
		ChildGroups:     childGroups,
		Computers:       countComputers(dir, group.Members),
		Unlisted:        unlisted,
		UnlistedParents: unlistedParents,
		AddableChildren: addableChildren,
		AddableParents:  addableParents,
	}, true
}

// markUnlisted adds dn to set when unlisted is true, and returns unlisted.
func markUnlisted(set map[string]bool, dn string, unlisted bool) bool {
	if unlisted {
		set[dn] = true
	}

	return unlisted
}

// markedFirst moves the entries that are in unlisted to the front and keeps the
// order otherwise.
func markedFirst[T any](entries []T, unlisted map[string]bool, dn func(T) string) {
	slices.SortStableFunc(entries, func(a, b T) int {
		switch markA, markB := unlisted[dn(a)], unlisted[dn(b)]; {
		case markA == markB:
			return 0
		case markA:
			return -1
		default:
			return 1
		}
	})
}

// countComputers returns how many of the member DNs are computers.
func countComputers(dir *ldap_cache.Manager, memberDNs []string) int {
	count := 0

	for _, dn := range memberDNs {
		if _, ok := dir.Computers.FindByDN(dn); ok {
			count++
		}
	}

	return count
}

// resolveChildGroups returns the subset of `allGroups` whose DN appears
// in the target group's `member` attribute. AD and OpenLDAP both store
// nested-group edges in `member` (same attribute as user membership),
// so resolving "which members are groups" is just an intersection.
func resolveChildGroups(g *ldap.Group, allGroups []ldap.Group) []ldap.Group {
	if g == nil || len(g.Members) == 0 {
		return nil
	}

	byDN := make(map[string]*ldap.Group, len(allGroups))
	for i := range allGroups {
		byDN[allGroups[i].DN()] = &allGroups[i]
	}

	out := make([]ldap.Group, 0)

	for _, memberDN := range g.Members {
		if child, ok := byDN[memberDN]; ok {
			out = append(out, *child)
		}
	}

	return out
}

// filterAddableChildGroups returns groups that could become children of
// `self`: exclude self, existing children, and any group that is itself
// (transitively) a parent of self — making it a child would create a
// cycle. Cycle detection walks ParentGroups up to a sensible depth.
func filterAddableChildGroups(allGroups []ldap.Group, self *ldap.Group, currentChildren []ldap.Group) []ldap.Group {
	skip := make(map[string]struct{}, len(currentChildren)+1)
	skip[self.DN()] = struct{}{}

	for _, c := range currentChildren {
		skip[c.DN()] = struct{}{}
	}

	// Walk up: collect every ancestor DN so we never offer one as a
	// new child.
	for _, ancestorDN := range collectAncestorDNs(self, allGroups) {
		skip[ancestorDN] = struct{}{}
	}

	out := make([]ldap.Group, 0, len(allGroups))
	for _, g := range allGroups {
		if _, excluded := skip[g.DN()]; excluded {
			continue
		}

		out = append(out, g)
	}

	return out
}

// filterAddableParentGroups returns groups that could become parents of
// `self`: exclude self, existing parents, and any group that is
// (transitively) a descendant of self — adding it as a parent would
// create a cycle.
func filterAddableParentGroups(allGroups []ldap.Group, self *ldap.Group, currentParents []ldap.Group) []ldap.Group {
	skip := make(map[string]struct{}, len(currentParents)+1)
	skip[self.DN()] = struct{}{}

	for _, p := range currentParents {
		skip[p.DN()] = struct{}{}
	}

	for _, descendantDN := range collectDescendantDNs(self, allGroups) {
		skip[descendantDN] = struct{}{}
	}

	out := make([]ldap.Group, 0, len(allGroups))
	for _, g := range allGroups {
		if _, excluded := skip[g.DN()]; excluded {
			continue
		}

		out = append(out, g)
	}

	return out
}

// collectAncestorDNs walks the parent links (ldap_cache.MemberGroupLookup)
// transitively up to a depth cap to
// find every group that the target is (directly or indirectly) a member
// of. Used for cycle detection on add-child.
func collectAncestorDNs(self *ldap.Group, allGroups []ldap.Group) []string {
	byDN := make(map[string]*ldap.Group, len(allGroups))
	for i := range allGroups {
		byDN[allGroups[i].DN()] = &allGroups[i]
	}

	// One index serves the whole walk: a scan of every member list for each
	// ancestor would make a deep hierarchy expensive.
	lookup := ldap_cache.NewMemberGroupLookup(allGroups)
	visited := map[string]struct{}{self.DN(): {}}
	queue := lookup.GroupDNs(self.DN(), self.MemberOf)

	for depth := 0; depth < 32 && len(queue) > 0; depth++ {
		next := make([]string, 0)

		for _, dn := range queue {
			if _, seen := visited[dn]; seen {
				continue
			}

			visited[dn] = struct{}{}

			if parent, ok := byDN[dn]; ok {
				next = append(next, lookup.GroupDNs(dn, parent.MemberOf)...)
			}
		}

		queue = next
	}

	out := make([]string, 0, len(visited))
	for dn := range visited {
		if dn == self.DN() {
			continue
		}

		out = append(out, dn)
	}

	return out
}

// collectDescendantDNs walks `member` transitively down to find every
// group that is (directly or indirectly) a child of the target. Used
// for cycle detection on add-parent.
func collectDescendantDNs(self *ldap.Group, allGroups []ldap.Group) []string {
	byDN := make(map[string]*ldap.Group, len(allGroups))
	for i := range allGroups {
		byDN[allGroups[i].DN()] = &allGroups[i]
	}

	visited := map[string]struct{}{self.DN(): {}}
	queue := memberGroupDNs(self.Members, byDN)

	for depth := 0; depth < 32 && len(queue) > 0; depth++ {
		next := make([]string, 0)

		for _, dn := range queue {
			if _, seen := visited[dn]; seen {
				continue
			}

			visited[dn] = struct{}{}

			if g, ok := byDN[dn]; ok {
				next = append(next, memberGroupDNs(g.Members, byDN)...)
			}
		}

		queue = next
	}

	out := make([]string, 0, len(visited))
	for dn := range visited {
		if dn != self.DN() {
			out = append(out, dn)
		}
	}

	return out
}

// memberGroupDNs returns the members that are themselves groups in byDN,
// in their original order.
func memberGroupDNs(members []string, byDN map[string]*ldap.Group) []string {
	out := make([]string, 0)
	for _, m := range members {
		if _, isGroup := byDN[m]; isGroup {
			out = append(out, m)
		}
	}

	return out
}

// populateMembersForGroup resolves the group's Members DN list into a
// FullLDAPGroup with []ldap.User, and additionally resolves its parent
// groups into ParentGroups, both from the viewer's directory snapshot.
func populateMembersForGroup(dir *ldap_cache.Manager, group *ldap.Group) *ldap_cache.FullLDAPGroup {
	return ldap_cache.PopulateUsersForGroupFromData(group, dir.FindUsers(true), dir.FindGroups(), true)
}

// buildGroupOUPivotHref returns a `/groups?ou=…` pivot link. Empty string
// when the OU cannot be derived from the DN.
func buildGroupOUPivotHref(ou string) string {
	if ou == "" {
		return ""
	}

	v := url.Values{}
	v.Set("ou", ou)

	return "/groups?" + v.Encode()
}

// handleGroupsV2 renders the new /groups list page (spec §6.2).
func (a *App) handleGroupsV2(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	filters := groupFiltersFrom(c)
	ouFilter, memberDN := filters.ou, filters.member

	dir := viewerDirectoryFor(c)
	all := dir.FindGroups()

	ous := distinctImmediateOUsFromGroups(all)
	groups := filters.apply(all)

	currentView := pickView(c)

	// Skip the CN pre-sort when the table view will sort by its own
	// (sortKey, sortDir) below — avoids an unnecessary O(n log n) pass.
	if currentView != "table" {
		sortGroupsByCN(groups)
	}

	filterQS := templates.GroupsFilterQS(ouFilter, memberDN)

	if currentView == "graph" {
		members, computers := groupsListGraphMembers(dir, groups)
		data := dir.BuildListGraph(members, computers)
		vm := templates.GraphPageVM{Data: data, BackHref: "/groups", FocusLabel: "Groups", FilterQS: filterQS}

		return a.templateCache.RenderWithCache(c, templates.GraphPageV2(vm))
	}

	if currentView == "table" {
		sortKey := c.Query("sort", "cn")
		sortDir := normaliseSortDir(c.Query("dir", "asc"))
		sortGroupsTable(groups, sortKey, sortDir)

		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		return templates.GroupsListTableV2(groups, currentView, filterQS, sortKey, sortDir, a.takeFlash(c), a.paletteContextFor(dir, viewerDN)).
			Render(c.Context(), c.Response().BodyWriter())
	}

	memberCN := lookupUserCN(memberDN, dir)

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.GroupsListV2(
		groups, ouFilter, memberDN, memberCN, ous,
		a.takeFlash(c), a.paletteContextFor(dir, viewerDN),
		currentView, a.GetCSRFToken(c),
	).Render(c.Context(), c.Response().BodyWriter())
}

// groupsListGraphMembers resolves the members of groups, each DN once in
// first-seen order, into the users and computers the list graph shows.
// Members found in neither cache (nested groups, stale DNs) are skipped.
func groupsListGraphMembers(dir *ldap_cache.Manager, groups []ldap.Group) ([]ldap.User, []ldap.Computer) {
	members := make([]ldap.User, 0)
	computers := make([]ldap.Computer, 0)
	seenMember := make(map[string]struct{})

	for _, g := range groups {
		for _, mDN := range g.Members {
			if _, dup := seenMember[mDN]; dup {
				continue
			}

			seenMember[mDN] = struct{}{}

			if u, ok := dir.Users.FindByDN(mDN); ok {
				members = append(members, *u)
			} else if comp, ok := dir.Computers.FindByDN(mDN); ok {
				computers = append(computers, *comp)
			}
		}
	}

	return members, computers
}

// filterGroupsByMember narrows to groups that list the given user DN in
// their Members attribute. Empty memberDN is a no-op. Inverse of
// filterUsersByMemberOf; both look up the group list the same way.
func filterGroupsByMember(groups []ldap.Group, memberDN string) []ldap.Group {
	if memberDN == "" {
		return groups
	}

	out := make([]ldap.Group, 0, len(groups))
	for _, g := range groups {
		for _, m := range g.Members {
			if m == memberDN {
				out = append(out, g)

				break
			}
		}
	}

	return out
}

// lookupUserCN resolves a user DN to its CN via ldap_cache. Empty DN or
// cache miss both yield "".
func lookupUserCN(userDN string, cache *ldap_cache.Manager) string {
	if userDN == "" || cache == nil {
		return ""
	}

	for _, u := range cache.FindUsers(true) {
		if u.DN() == userDN {
			return u.CN()
		}
	}

	return ""
}

// handleGroupV2 renders either the drawer fragment (?fragment=drawer) or the
// full group detail page at /groups/:dn.
//
// Each handler dispatches to a different type-specific VM builder and template;
// unifying into a generic helper would force interface indirection that obscures
// the type contracts. Kept parallel by convention.
//
//nolint:dupl // Intentional structural parallel with handleUserV2 and handleComputerV2.
func (a *App) handleGroupV2(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	// Route is registered as /groups/* — matches the legacy pattern so
	// existing tests keep working. `c.Params("*")` yields the URL-encoded
	// DN exactly as the client sent it.
	groupDN, err := url.PathUnescape(c.Params("*"))
	if err != nil {
		c.Status(fiber.StatusBadRequest)
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		return templates.InvalidLink(c.Path(), isSignedIn(c)).Render(c.Context(), c.Response().BodyWriter())
	}

	dir := viewerDirectoryFor(c)
	vm, ok := a.buildGroupDrawerVM(dir, groupDN, viewerDN)
	if !ok {
		c.Status(fiber.StatusNotFound)
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		return templates.FourOhFour(c.Path(), isSignedIn(c)).Render(c.Context(), c.Response().BodyWriter())
	}

	vm.CSRFToken = a.GetCSRFToken(c)

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	if c.Query("fragment") == "drawer" && c.Get("HX-Request") == "true" {
		return templates.GroupDrawerFragment(vm).
			Render(c.Context(), c.Response().BodyWriter())
	}

	return templates.GroupFullV2(vm, a.paletteContextFor(dir, viewerDN)).
		Render(c.Context(), c.Response().BodyWriter())
}

// sortGroupsByCN sorts a slice of groups in place by CN, case-insensitive.
func sortGroupsByCN(groups []ldap.Group) {
	sort.SliceStable(groups, func(i, j int) bool {
		return strings.ToLower(groups[i].CN()) < strings.ToLower(groups[j].CN())
	})
}

// filterGroupsByOU returns groups whose immediate OU matches ou. When ou is
// empty the input is returned unchanged.
func filterGroupsByOU(groups []ldap.Group, ou string) []ldap.Group {
	if ou == "" {
		return groups
	}

	out := make([]ldap.Group, 0, len(groups))
	for _, g := range groups {
		if immediateOU(g.DN()) == ou {
			out = append(out, g)
		}
	}

	return out
}
