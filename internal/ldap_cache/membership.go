package ldap_cache

import (
	"slices"

	ldap "github.com/netresearch/simple-ldap-go"
)

// The one rule for a direct membership: an entry is a member of a group when
// the group's member list names the entry, or the entry's own memberOf names the
// group. Both records count because each can miss what the other holds: OpenLDAP
// fills memberOf only with the memberof overlay, and a member list can be hidden
// from the reading bind. Nested groups are not followed.
//
// NewSnapshot applies the rule once, so every reader of a snapshot gets the same
// answer from either record. The caches that Refresh fills keep the records as the
// directory returned them, because decisions about access read those.

// memberRecords gives access to the memberOf values of the entries of one kind.
type memberRecords struct {
	count int
	entry func(i int) (dn string, memberOf *[]string)
}

// completeMemberships writes every membership that one of the two records
// holds into the other one as well, each once, and names every entry by its own DN.
// A DN that is no entry of the snapshot stays where it is. It takes time linear in the
// number of entries and memberships.
//
// It returns the memberships that no member list named, because the directory
// refuses to remove those: see Manager.OnlyInMemberOf.
func completeMemberships(users []ldap.User, groups []ldap.Group, computers []ldap.Computer) map[membership]struct{} {
	kinds := []memberRecords{
		{len(users), func(i int) (string, *[]string) { return users[i].DN(), &users[i].Groups }},
		{len(computers), func(i int) (string, *[]string) { return computers[i].DN(), &computers[i].Groups }},
		{len(groups), func(i int) (string, *[]string) { return groups[i].DN(), &groups[i].MemberOf }},
	}

	names := make(map[string]string, len(users)+len(groups)+len(computers))

	for _, kind := range kinds {
		for i := range kind.count {
			dn, _ := kind.entry(i)
			names[foldDN(dn)] = dn
		}
	}

	groupByDN := make(map[string]*ldap.Group, len(groups))
	for i := range groups {
		groups[i].Members = ownDNs(groups[i].Members, names)
		groupByDN[groups[i].DN()] = &groups[i]
	}

	// listed holds, for each member, the groups whose list names it.
	listed := memberGroupIndex(groups)
	unlisted := make(map[membership]struct{})

	// claimed holds, for each DN, the groups that its records name. Active
	// Directory returns a computer among the users too: the second loop gives both
	// records what either of them names.
	claimed := make(map[string][]string, len(names))

	for _, kind := range kinds {
		for i := range kind.count {
			dn, memberOf := kind.entry(i)
			own := ownDNs(*memberOf, names)
			claimed[dn] = unionDNs(claimed[dn], own)

			before := len(listed[dn])
			listed[dn] = addToLists(dn, own, listed[dn], groupByDN)

			for _, groupDN := range listed[dn][before:] {
				unlisted[membershipOf(dn, groupDN)] = struct{}{}
			}
		}
	}

	for _, kind := range kinds {
		for i := range kind.count {
			dn, memberOf := kind.entry(i)
			*memberOf = unionDNs(claimed[dn], listed[dn])
		}
	}

	return unlisted
}

// membership is one direct membership, by the folded DNs of its two entries.
type membership struct{ member, group string }

func membershipOf(memberDN, groupDN string) membership {
	return membership{member: foldDN(memberDN), group: foldDN(groupDN)}
}

// OnlyInMemberOf reports whether only the member's own memberOf records the
// membership, while the group's member list, as far as the reading bind sees it,
// does not name the member. That is the case when the memberof overlay of OpenLDAP
// was switched off and left old values behind, and when the list is hidden. A
// removal changes the list and has nothing to remove there; an addition writes the
// member to it. Only a snapshot knows this: it is false in every other cache.
func (m *Manager) OnlyInMemberOf(memberDN, groupDN string) bool {
	m.unlistedMu.RLock()
	defer m.unlistedMu.RUnlock()

	_, unlisted := m.unlisted[membershipOf(memberDN, groupDN)]

	return unlisted
}

// forgetUnlisted notes that the member list of the group names the member now,
// or that the membership is gone.
func (m *Manager) forgetUnlisted(memberDN, groupDN string) {
	m.unlistedMu.Lock()
	defer m.unlistedMu.Unlock()

	delete(m.unlisted, membershipOf(memberDN, groupDN))
}

// addToLists adds dn to the member list of each group of memberOf that does not
// name it yet. listed holds the groups whose list does; it is returned with the
// added ones. A group that is not in groupByDN has no list to add to.
func addToLists(dn string, memberOf, listed []string, groupByDN map[string]*ldap.Group) []string {
	inLists := make(map[string]struct{}, len(listed))
	for _, groupDN := range listed {
		inLists[groupDN] = struct{}{}
	}

	for _, groupDN := range memberOf {
		group, visible := groupByDN[groupDN]
		if _, known := inLists[groupDN]; known || !visible {
			continue
		}

		group.Members = append(group.Members, dn)
		listed = append(listed, groupDN)
	}

	return listed
}

// ownDNs returns list with each DN in the spelling that names holds for it, each
// once and in the order of list. A DN that names does not hold keeps its spelling.
// It builds a new slice: the directory client may keep the one it returned.
func ownDNs(list []string, names map[string]string) []string {
	if len(list) == 0 {
		return nil
	}

	out := make([]string, 0, len(list))
	seen := make(map[string]struct{}, len(list))

	for _, dn := range list {
		key := foldDN(dn)
		if _, dup := seen[key]; dup {
			continue
		}

		seen[key] = struct{}{}

		if own, known := names[key]; known {
			dn = own
		}

		out = append(out, dn)
	}

	return out
}

// sameDN reports whether a and b are equal when foldDN folds them. It does not
// allocate, because a change compares every membership of the cache.
func sameDN(a, b string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range len(a) {
		if foldByte(a[i]) != foldByte(b[i]) {
			return false
		}
	}

	return true
}

// foldByte is b in lower case when it is an ASCII letter.
func foldByte(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}

	return b
}

// hasDN reports whether list names dn, compared as in sameDN.
func hasDN(list []string, dn string) bool {
	return slices.ContainsFunc(list, func(v string) bool { return sameDN(v, dn) })
}

// foldDN is dn with its ASCII letters in lower case, as the admin check compares
// DNs: a DN that is equal only under Unicode folding is another one.
func foldDN(dn string) string {
	for i := range len(dn) {
		if 'A' <= dn[i] && dn[i] <= 'Z' {
			folded := []byte(dn)
			for ; i < len(folded); i++ {
				folded[i] = foldByte(folded[i])
			}

			return string(folded)
		}
	}

	return dn
}
