package templates

import (
	"slices"

	ldap "github.com/netresearch/simple-ldap-go"
)

// anyUnlistedUser reports whether one of users is in unlisted.
func anyUnlistedUser(users []ldap.User, unlisted map[string]bool) bool {
	return slices.ContainsFunc(users, func(u ldap.User) bool { return unlisted[u.DN()] })
}

// anyUnlistedGroup reports whether one of groups is in unlisted.
func anyUnlistedGroup(groups []ldap.Group, unlisted map[string]bool) bool {
	return slices.ContainsFunc(groups, func(g ldap.Group) bool { return unlisted[g.DN()] })
}
