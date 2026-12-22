package web

// The server-side check that a membership write does not make a group a member
// of itself, directly or through other groups.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// membershipCheckTimeout bounds the reads of one cycle check.
const membershipCheckTimeout = 10 * time.Second

var (
	// errMembershipCycle refuses a write that would close a cycle.
	errMembershipCycle = errors.New("the membership would make a group a member of itself")
	// errMembershipUnchecked refuses a write whose check could not be completed.
	errMembershipUnchecked = errors.New("the group hierarchy could not be read")
)

// membershipClient is the part of the signed-in user's own LDAP client that a
// membership write needs. *ldap.LDAP satisfies it.
type membershipClient interface {
	entrySearcher
	AddUserToGroup(dn, groupDN string) error
}

// addGroupMember adds memberDN to the group groupDN unless that closes a
// cycle. Every membership write goes through here or through a groupLineage:
// a request can name a group where the form offers users.
func (a *App) addGroupMember(ctx context.Context, client membershipClient, memberDN, groupDN string) error {
	lineage, err := a.readGroupLineage(ctx, client, groupDN)
	if err != nil {
		return err
	}

	return lineage.add(ctx, client, memberDN)
}

// groupLineage is a group and every group it is a member of, directly or
// through other groups. Adding one of them to the group closes a cycle. Adding
// members to the group does not change its lineage, so a bulk add reads it once.
type groupLineage struct {
	groupDN string
	dns     []string
}

// readGroupLineage reads the lineage of groupDN from the directory, never from
// a snapshot, which can be older than the last change.
//
// client must be bound as the signed-in user, never as the service account:
// a refusal based on memberships that the user cannot read would disclose
// them (GHSA-7g54-p9f7-pr2c). A cycle through a group or membership that the
// user's bind cannot read is therefore not detected, and neither is one through
// a group outside the base DN. The directory has no transaction around the
// check and the write, so two writes at the same time can still close a cycle
// together.
func (a *App) readGroupLineage(ctx context.Context, client membershipClient, groupDN string) (*groupLineage, error) {
	ctx, cancel := context.WithTimeout(ctx, membershipCheckTimeout)
	defer cancel()

	start, memberOf, err := readMemberOf(ctx, client, groupDN)
	if err != nil {
		return nil, err
	}

	lineage := &groupLineage{groupDN: groupDN, dns: []string{start}}
	if start != groupDN {
		lineage.dns = append(lineage.dns, groupDN)
	}

	seen := map[string]struct{}{dnKey(start): {}}
	queue := []string{start}
	enqueue := func(dns ...string) {
		for _, dn := range dns {
			if _, dup := seen[dnKey(dn)]; dup {
				continue
			}

			seen[dnKey(dn)] = struct{}{}
			lineage.dns = append(lineage.dns, dn)
			queue = append(queue, dn)
		}
	}

	enqueue(memberOf...)

	// Both sources count at every step, because each can miss a membership that
	// the other records: OpenLDAP fills memberOf only with the memberof overlay,
	// and a member list can be hidden from the bind.
	for len(queue) > 0 {
		dn := queue[0]
		queue = queue[1:]

		if dn != start {
			_, memberOf, err := readMemberOf(ctx, client, dn)
			if err != nil {
				return nil, err
			}

			enqueue(memberOf...)
		}

		parents, err := readParentGroups(ctx, client, a.ldapConfig.BaseDN, dn)
		if err != nil {
			return nil, err
		}

		enqueue(parents...)
	}

	return lineage, nil
}

// add writes the membership of memberDN in the group, unless memberDN is in
// the lineage.
func (l *groupLineage) add(ctx context.Context, client membershipClient, memberDN string) error {
	ctx, cancel := context.WithTimeout(ctx, membershipCheckTimeout)
	defer cancel()

	// The entry carries its DN in the directory's own spelling; the request
	// can spell it in a way that sameDN does not equate, such as an attribute
	// type written as its OID.
	member, _, err := readMemberOf(ctx, client, memberDN)
	if err != nil {
		return err
	}

	for _, dn := range l.dns {
		if sameDN(dn, member) || sameDN(dn, memberDN) {
			return errMembershipCycle
		}
	}

	return client.AddUserToGroup(memberDN, l.groupDN)
}

// readMemberOf reads the entry dn and returns its DN as the directory spells
// it, with its memberOf values. An entry that the bind cannot see gives dn as
// it was asked for and no values: the directory decides about the write.
func readMemberOf(ctx context.Context, client entrySearcher, dn string) (canonical string, memberOf []string, err error) {
	if err := validateEntryDN(dn); err != nil {
		return "", nil, fmt.Errorf("%w: %w", errMembershipUnchecked, err)
	}

	req := goldap.NewSearchRequest(
		dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
		1, int(ownEntryReadTimeout/time.Second), false,
		"(objectClass=*)", []string{"memberOf"}, nil,
	)

	for entry, err := range client.SearchIter(ctx, req) {
		if err != nil {
			if goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject) ||
				goldap.IsErrorWithCode(err, goldap.LDAPResultInsufficientAccessRights) {
				return dn, nil, nil
			}

			return "", nil, fmt.Errorf("%w: entry %q: %w", errMembershipUnchecked, dn, err)
		}

		return entry.DN, entry.GetEqualFoldAttributeValues("memberOf"), nil
	}

	return dn, nil, nil
}

// readParentGroups returns the groups whose member list names dn.
func readParentGroups(ctx context.Context, client entrySearcher, baseDN, dn string) ([]string, error) {
	escaped := goldap.EscapeFilter(dn)
	req := goldap.NewSearchRequest(
		baseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, int(ownEntryReadTimeout/time.Second), false,
		"(|(member="+escaped+")(uniqueMember="+escaped+"))", []string{"1.1"}, nil,
	)

	var parents []string

	for entry, err := range client.SearchIter(ctx, req) {
		if err != nil {
			return nil, fmt.Errorf("%w: groups of %q: %w", errMembershipUnchecked, dn, err)
		}

		parents = append(parents, entry.DN)
	}

	return parents, nil
}

// dnKey is dn in one spelling for a set: parsed, written back and in lower
// case. Text that is no DN is its own key.
func dnKey(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil {
		return dn
	}

	return strings.ToLower(parsed.String())
}
