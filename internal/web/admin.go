package web

import (
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"
)

// isAdmin reports whether the given DN belongs to an administrator.
//
// A viewer is an admin when they carry AD's adminCount=1 marker, or when they
// are a member of the configured admin group. The group covers OpenLDAP, which
// has no adminCount, so a deployment there must set --admin-group to grant
// anyone access; without it, isAdmin is false for everyone on OpenLDAP.
//
// Membership counts when either side records it: the viewer's memberOf, or
// the admin group's member list. OpenLDAP fills memberOf only with the
// memberof overlay, so without it the group's member list is the only record.
//
// It reads the viewer from the background cache. When no service account is
// configured the cache is nil and there is no way to resolve membership, so
// the answer is false for everyone: the password-expiry roster is closed and
// an account that reads as privileged cannot be unlocked.
func (a *App) isAdmin(userDN string) bool {
	if a.ldapCache == nil {
		return false
	}

	user, err := a.ldapCache.FindUserByDN(userDN)
	if err != nil || user == nil {
		log.Debug().Str("userDN", userDN).Msg("admin check: viewer not found in cache")

		return false
	}

	return a.userIsAdmin(user) || a.adminGroupListsMember(userDN)
}

// adminGroupListsMember reports whether the configured admin group's member
// list, as cached, names userDN. DNs compare with ASCII case folding only, so
// a DN that matches only under Unicode folding (U+017F "ſ" for "s", the
// Kelvin sign for "k") does not count.
func (a *App) adminGroupListsMember(userDN string) bool {
	if a.adminGroupDN == "" {
		return false
	}

	member, _ := a.groupListsMember(a.adminGroupDN, userDN)

	return member
}

// cachedGroup finds the group in the service account's cache.
func (a *App) cachedGroup(groupDN string) (*ldap.Group, bool) {
	if a.ldapCache == nil || groupDN == "" {
		return nil, false
	}

	// The DN index answers the usual case without copying the group list;
	// the scan covers a configured DN whose case differs from the directory's.
	group, found := a.ldapCache.Groups.FindByDN(groupDN)
	if !found {
		group, found = a.ldapCache.Groups.Find(func(g ldap.Group) bool {
			return equalFoldASCII(g.DN(), groupDN)
		})
	}

	return group, found
}

// groupListsMember reports whether the cached member list of groupDN names
// userDN. known is false when the answer cannot be given: no service account
// cache, or no such group in it. The comparison is the one of
// adminGroupListsMember.
func (a *App) groupListsMember(groupDN, userDN string) (member, known bool) {
	group, found := a.cachedGroup(groupDN)
	if !found {
		return false, false
	}

	for _, m := range group.Members {
		if equalFoldASCII(m, userDN) {
			return true, true
		}
	}

	return false, true
}

// userIsAdmin is the pure admin decision for a resolved user: AD's adminCount
// marker, or membership of the configured admin group. Split from the cache
// lookup so the rule is testable without constructing a DN-addressable cache
// entry (User.DN is not settable outside the LDAP package).
func (a *App) userIsAdmin(user *ldap.User) bool {
	if user.AdminCount {
		return true
	}

	if a.adminGroupDN != "" && user.IsMemberOf(a.adminGroupDN) {
		return true
	}

	return false
}

// resolveAdminCheck returns the admin predicate: the injected one in tests,
// otherwise the real cache-backed isAdmin.
func (a *App) resolveAdminCheck() func(string) bool {
	if a.adminCheck != nil {
		return a.adminCheck
	}

	return a.isAdmin
}

// RequireAdmin gates a route to administrators. It must sit behind RequireAuth,
// which populates the viewer DN into c.Locals. A non-admin gets 403 rather than
// a redirect: they are authenticated, just not permitted.
func (a *App) RequireAdmin() fiber.Handler {
	return func(c fiber.Ctx) error {
		userDN := GetUserDN(c)
		if userDN == "" || !a.resolveAdminCheck()(userDN) {
			log.Warn().
				Str("userDN", userDN).
				Str("path", c.Path()).
				Msg("non-admin access attempt to an admin-only route")

			return sendError(c, fiber.StatusForbidden, "Access forbidden", "This page is for administrators only.")
		}

		return c.Next()
	}
}

// equalFoldASCII reports whether a and b are equal when ASCII letters are
// compared case-insensitively; every other byte must match exactly.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range len(a) {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}

		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}

		if ca != cb {
			return false
		}
	}

	return true
}
