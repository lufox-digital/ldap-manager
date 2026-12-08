// Package web — signed-in home page (spec §6.6).
package web

import (
	"github.com/gofiber/fiber/v3"

	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// handleHomeV2 renders the signed-in home page (spec §6.6).
func (a *App) handleHomeV2(c fiber.Ctx) error {
	// Prefer the DN already populated by RequireAuth into c.Locals —
	// re-reading the session after CSRF middleware can return a fresh
	// session on this code path and drop the "dn"/"username" keys.
	userDN := GetUserDN(c)
	username, _ := c.Locals("username").(string)
	if userDN == "" {
		sess, err := a.sessionStore.Get(c)
		if err != nil {
			return handle500(c, err)
		}
		userDN, _ = sess.Get("dn").(string)
		username, _ = sess.Get("username").(string)
		sess.Release()
	}
	if userDN == "" {
		return c.Redirect().Status(fiber.StatusSeeOther).To("/login")
	}

	dir := viewerDirectoryFor(c)
	pinned, _ := a.pinnedEntriesFor(dir, userDN)

	cn := username
	if u, ok := lookupUserByDN(dir, userDN); ok {
		cn = u.CN()
	}

	usersCount := len(dir.FindUsers(true))
	groupsCount := len(dir.FindGroups())
	computersCount := len(dir.FindComputers(true))

	vm := templates.HomeVM{
		UserCN:         cn,
		UserDN:         userDN,
		Pinned:         pinned,
		CSRFToken:      a.GetCSRFToken(c),
		Server:         a.ldapConfig.Server,
		BaseDN:         a.ldapConfig.BaseDN,
		IsAD:           a.ldapConfig.IsActiveDirectory,
		UsersCount:     usersCount,
		GroupsCount:    groupsCount,
		ComputersCount: computersCount,
		IsAdmin:        a.isAdmin(userDN),
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.HomeV2(vm).Render(c.Context(), c.Response().BodyWriter())
}

// pinnedEntriesFor hydrates DN strings from PinnedStore into PinnedEntry
// values via lookups in the viewer's directory snapshot. Missing targets,
// including entries the viewer may not read, are silently dropped.
func (a *App) pinnedEntriesFor(dir *ldap_cache.Manager, userDN string) ([]templates.PinnedEntry, error) {
	dns, err := a.pinnedStore.List(userDN)
	if err != nil {
		return nil, err
	}
	out := make([]templates.PinnedEntry, 0, len(dns))
	for _, dn := range dns {
		if u, ok := lookupUserByDN(dir, dn); ok {
			out = append(out, templates.PinnedEntry{Type: "user", DN: dn, CN: u.CN()})

			continue
		}
		if g, ok := lookupGroupByDN(dir, dn); ok {
			out = append(out, templates.PinnedEntry{Type: "group", DN: dn, CN: g.CN()})

			continue
		}
		if cp, ok := lookupComputerByDN(dir, dn); ok {
			out = append(out, templates.PinnedEntry{Type: "computer", DN: dn, CN: cp.CN()})

			continue
		}
	}

	return out, nil
}

// lookupUserByDN returns the user with the given DN from the viewer's
// directory snapshot, including disabled users so pinned items remain
// resolvable.
func lookupUserByDN(dir *ldap_cache.Manager, dn string) (ldap.User, bool) {
	for _, u := range dir.FindUsers(true) {
		if u.DN() == dn {
			return u, true
		}
	}

	return ldap.User{}, false
}

// lookupGroupByDN returns the group with the given DN from the viewer's
// directory snapshot.
func lookupGroupByDN(dir *ldap_cache.Manager, dn string) (ldap.Group, bool) {
	for _, g := range dir.FindGroups() {
		if g.DN() == dn {
			return g, true
		}
	}

	return ldap.Group{}, false
}

// lookupComputerByDN returns the computer with the given DN from the viewer's
// directory snapshot,
// including disabled computers for the same reason as lookupUserByDN.
func lookupComputerByDN(dir *ldap_cache.Manager, dn string) (ldap.Computer, bool) {
	for _, cp := range dir.FindComputers(true) {
		if cp.DN() == dn {
			return cp, true
		}
	}

	return ldap.Computer{}, false
}
