// Package web — V2 /computers list + computer detail handlers (spec §6.2).
package web

import (
	"net/url"
	"sort"
	"strings"

	"github.com/gofiber/fiber/v3"

	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// buildComputerDrawerVM hydrates the computer drawer view-model for a given
// computer DN. Returns (vm, found). The result is safe to render in both the
// drawer-fragment and full-page contexts — the caller chooses the wrapper.
func (a *App) buildComputerDrawerVM(dir *ldap_cache.Manager, computerDN, viewerDN string) (templates.ComputerDrawerVM, bool) {
	computer, ok := lookupComputerByDN(dir, computerDN)
	if !ok {
		return templates.ComputerDrawerVM{}, false
	}

	pinned := false
	if a.pinnedStore != nil && viewerDN != "" {
		pinned, _ = a.pinnedStore.IsPinned(viewerDN, computerDN)
	}

	ouName := immediateOU(computerDN)

	allGroups := dir.FindGroups()

	inGroup := make(map[string]struct{})
	for _, groupDN := range ldap_cache.MemberGroupDNs(computer.DN(), computer.Groups, allGroups) {
		inGroup[groupDN] = struct{}{}
	}

	var groups []ldap.Group

	unlisted := map[string]bool{}
	for _, g := range allGroups {
		if _, ok := inGroup[g.DN()]; ok {
			groups = append(groups, g)
			markUnlisted(unlisted, g.DN(), dir.OnlyInMemberOf(computerDN, g.DN()))
		}
	}

	return templates.ComputerDrawerVM{
		Computer:    computer,
		Groups:      groups,
		Unlisted:    unlisted,
		Pinned:      pinned,
		OUName:      ouName,
		OUPivotHref: buildComputerOUPivotHref(ouName),
		IsAD:        a.ldapConfig.IsActiveDirectory,
	}, true
}

// buildComputerOUPivotHref returns a `/computers?ou=…` pivot link. Empty
// string when the OU cannot be derived from the DN.
func buildComputerOUPivotHref(ou string) string {
	if ou == "" {
		return ""
	}

	v := url.Values{}
	v.Set("ou", ou)

	return "/computers?" + v.Encode()
}

// handleComputersV2 renders the new /computers list page (spec §6.2).
func (a *App) handleComputersV2(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	filters := computerFiltersFrom(c)
	ouFilter := filters.ou

	dir := viewerDirectoryFor(c)
	all := dir.FindComputers(true)
	computers := filters.apply(all)

	currentView := pickView(c)

	// Skip the CN pre-sort when the table view will sort by its own
	// (sortKey, sortDir) below — avoids an unnecessary O(n log n) pass.
	if currentView != "table" {
		sortComputersByCN(computers)
	}

	filterQS := templates.ComputersFilterQS(ouFilter)

	if currentView == "graph" {
		data := dir.BuildListGraph(nil, computers)
		vm := templates.GraphPageVM{Data: data, BackHref: "/computers", FocusLabel: "Computers", FilterQS: filterQS}

		return a.templateCache.RenderWithCache(c, templates.GraphPageV2(vm))
	}

	if currentView == "table" {
		sortKey := c.Query("sort", "cn")
		sortDir := normaliseSortDir(c.Query("dir", "asc"))
		sortComputersTable(computers, sortKey, sortDir)

		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		return templates.ComputersListTableV2(computers, currentView, filterQS, sortKey, sortDir, a.takeFlash(c),
			a.paletteContextFor(dir, viewerDN)).
			Render(c.Context(), c.Response().BodyWriter())
	}

	ous := distinctImmediateOUsFromComputers(all)

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.ComputersListV2(
		computers, ouFilter, ous,
		a.takeFlash(c), a.paletteContextFor(dir, viewerDN),
		currentView, a.GetCSRFToken(c),
	).Render(c.Context(), c.Response().BodyWriter())
}

// handleComputerV2 renders either the drawer fragment (?fragment=drawer) or
// the full computer detail page at /computers/:dn.
//
// Each handler dispatches to a different type-specific VM builder and template;
// unifying into a generic helper would force interface indirection that obscures
// the type contracts. Kept parallel by convention.
//
//nolint:dupl // Intentional structural parallel with handleUserV2 and handleGroupV2.
func (a *App) handleComputerV2(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	// Route is registered as /computers/* — matches the legacy pattern so
	// existing tests keep working. `c.Params("*")` yields the URL-encoded
	// DN exactly as the client sent it.
	computerDN, err := url.PathUnescape(c.Params("*"))
	if err != nil {
		c.Status(fiber.StatusBadRequest)
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		return templates.InvalidLink(c.Path(), isSignedIn(c)).Render(c.Context(), c.Response().BodyWriter())
	}

	dir := viewerDirectoryFor(c)
	vm, ok := a.buildComputerDrawerVM(dir, computerDN, viewerDN)
	if !ok {
		c.Status(fiber.StatusNotFound)
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		return templates.FourOhFour(c.Path(), isSignedIn(c)).Render(c.Context(), c.Response().BodyWriter())
	}

	vm.CSRFToken = a.GetCSRFToken(c)

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	if c.Query("fragment") == "drawer" && c.Get("HX-Request") == "true" {
		return templates.ComputerDrawerFragment(vm).
			Render(c.Context(), c.Response().BodyWriter())
	}

	return templates.ComputerFullV2(vm, a.paletteContextFor(dir, viewerDN)).
		Render(c.Context(), c.Response().BodyWriter())
}

// sortComputersByCN sorts a slice of computers in place by CN, case-insensitive.
func sortComputersByCN(computers []ldap.Computer) {
	sort.SliceStable(computers, func(i, j int) bool {
		return strings.ToLower(computers[i].CN()) < strings.ToLower(computers[j].CN())
	})
}

// filterComputersByOU returns computers whose immediate OU matches ou. When
// ou is empty the input is returned unchanged.
func filterComputersByOU(computers []ldap.Computer, ou string) []ldap.Computer {
	if ou == "" {
		return computers
	}

	out := make([]ldap.Computer, 0, len(computers))
	for _, cp := range computers {
		if immediateOU(cp.DN()) == ou {
			out = append(out, cp)
		}
	}

	return out
}
