package web

import (
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

// The list filters below are the query parameters of the three list pages.
// The list handlers and the CSV export read them through the same types, so
// an export never holds a row the page would not list.

// userFilters are the filters of the users list.
type userFilters struct {
	showDisabled bool   // show-disabled=1: include disabled accounts
	ou           string // ou: immediate OU of the entry
	lastLogon    string // last-logon: 24h, 7d, 30d or never
	memberOf     string // memberOf: DN of a group whose member list names the user
}

func userFiltersFrom(c fiber.Ctx) userFilters {
	return userFilters{
		showDisabled: c.Query("show-disabled") == "1",
		ou:           c.Query("ou"),
		lastLogon:    c.Query("last-logon"),
		memberOf:     c.Query("memberOf"),
	}
}

// apply narrows users, the result of dir.FindUsers(f.showDisabled), to
// the rows the list shows.
func (f userFilters) apply(dir *ldap_cache.Manager, users []ldap.User) []ldap.User {
	users = filterUsersByOU(users, f.ou)
	users = filterUsersByLastLogon(users, f.lastLogon)

	return filterUsersByMemberOf(users, f.memberOf, dir)
}

// names lists the query parameters that are set, for the export log line.
func (f userFilters) names() []string {
	return setNames(
		namedFilter{"show-disabled", f.showDisabled},
		namedFilter{"ou", f.ou != ""},
		namedFilter{"last-logon", f.lastLogon != ""},
		namedFilter{"memberOf", f.memberOf != ""},
	)
}

// groupFilters are the filters of the groups list.
type groupFilters struct {
	ou     string // ou: immediate OU of the group
	member string // member: DN the group's member list must name
}

func groupFiltersFrom(c fiber.Ctx) groupFilters {
	return groupFilters{ou: c.Query("ou"), member: c.Query("member")}
}

// apply narrows groups, the result of dir.FindGroups(), to the rows the
// list shows.
func (f groupFilters) apply(groups []ldap.Group) []ldap.Group {
	return filterGroupsByMember(filterGroupsByOU(groups, f.ou), f.member)
}

func (f groupFilters) names() []string {
	return setNames(namedFilter{"ou", f.ou != ""}, namedFilter{"member", f.member != ""})
}

// computerFilters are the filters of the computers list, which always
// includes disabled computers.
type computerFilters struct {
	ou string // ou: immediate OU of the computer
}

func computerFiltersFrom(c fiber.Ctx) computerFilters {
	return computerFilters{ou: c.Query("ou")}
}

// apply narrows computers, the result of dir.FindComputers(true), to the
// rows the list shows.
func (f computerFilters) apply(computers []ldap.Computer) []ldap.Computer {
	return filterComputersByOU(computers, f.ou)
}

func (f computerFilters) names() []string {
	return setNames(namedFilter{"ou", f.ou != ""})
}

type namedFilter struct {
	name string
	set  bool
}

func setNames(filters ...namedFilter) []string {
	out := make([]string, 0, len(filters))
	for _, f := range filters {
		if f.set {
			out = append(out, f.name)
		}
	}

	return out
}
