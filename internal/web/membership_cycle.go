package web

// The server-side check that a membership write does not make a group a member
// of itself, directly or through other groups.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// membershipCheckTimeout ends the searches of one cycle check. The dial and the
// bind of a search are not covered, as in every other write of the application.
const membershipCheckTimeout = 10 * time.Second

// membershipPageSize is the page size of the search for parent groups, the one
// the list searches of the library use.
const membershipPageSize = 1000

var (
	// errMembershipCycle refuses a write that would close a cycle.
	errMembershipCycle = errors.New("the membership would make a group a member of itself")
	// errMembershipUnchecked refuses a write whose check could not be completed.
	errMembershipUnchecked = errors.New("the group hierarchy could not be read")
)

// membershipClient is the part of the signed-in user's own LDAP client that a
// membership write needs. *ldap.LDAP satisfies it.
type membershipClient interface {
	directoryReader
	AddUserToGroup(dn, groupDN string) error
}

// membershipWriter adds members to groups for one request. Every membership
// write goes through it, also where the form offers users: a request can name a
// group there.
//
// It reads the hierarchy from the directory, never from a snapshot, which can
// be older than the last change, and reads each group once per request. The
// request's own writes cannot make that reading stale: they add parents only to
// the added member, and a group with that member above it is refused.
//
// client must be bound as the signed-in user, never as the service account:
// a refusal based on memberships that the user cannot read would disclose
// them (GHSA-7g54-p9f7-pr2c). A cycle through a group or membership that the
// user's bind cannot read is therefore not detected. The directory has no
// transaction around the check and the write, so two requests at the same time
// can still close a cycle together.
type membershipWriter struct {
	client  membershipClient
	baseDN  string
	isAD    bool
	parents map[string][]string // dnKey to the groups that list the entry
	member  map[string][]string // dnKey to the memberOf values read so far
}

func (a *App) newMembershipWriter(client membershipClient) *membershipWriter {
	return &membershipWriter{
		client:  client,
		baseDN:  a.ldapConfig.BaseDN,
		isAD:    a.ldapConfig.IsActiveDirectory,
		parents: make(map[string][]string),
		member:  make(map[string][]string),
	}
}

// add adds memberDN to the group groupDN unless that closes a cycle: memberDN
// is the group itself or a group that it is a member of, directly or through
// other groups.
func (w *membershipWriter) add(ctx context.Context, memberDN, groupDN string) error {
	ctx, cancel := context.WithTimeout(ctx, membershipCheckTimeout)
	defer cancel()

	// The entry carries its DN in the directory's own spelling; the request
	// can spell it in a way that sameDN does not equate, such as an attribute
	// type written as its OID.
	member, readable, err := w.readEntry(ctx, memberDN)
	if err != nil {
		return err
	}

	same := sameDN
	if !readable {
		same = sameDNValues
	}

	lineage, err := w.lineage(ctx, groupDN)
	if err != nil {
		return err
	}

	for _, dn := range lineage {
		if same(dn, member) {
			return errMembershipCycle
		}
	}

	return w.client.AddUserToGroup(memberDN, groupDN)
}

// lineage returns the group and every group it is a member of, directly or
// through other groups.
func (w *membershipWriter) lineage(ctx context.Context, groupDN string) ([]string, error) {
	start, _, err := w.readEntry(ctx, groupDN)
	if err != nil {
		return nil, err
	}

	dns := []string{start}
	seen := map[string]struct{}{dnKey(start): {}}

	for i := 0; i < len(dns); i++ {
		above, err := w.groupsAbove(ctx, dns[i])
		if err != nil {
			return nil, err
		}

		for _, dn := range above {
			if _, dup := seen[dnKey(dn)]; !dup {
				seen[dnKey(dn)] = struct{}{}
				dns = append(dns, dn)
			}
		}
	}

	return dns, nil
}

// groupsAbove returns the groups that dn is a direct member of: its memberOf
// values and the groups whose member list names it. Both count, because each
// can miss a membership that the other records: OpenLDAP fills memberOf only
// with the memberof overlay, and a member list can be hidden from the bind.
func (w *membershipWriter) groupsAbove(ctx context.Context, dn string) ([]string, error) {
	key := dnKey(dn)

	if _, known := w.member[key]; !known {
		if _, _, err := w.readEntry(ctx, dn); err != nil {
			return nil, err
		}
	}

	if _, known := w.parents[key]; !known {
		if err := w.readParents(ctx, dn); err != nil {
			return nil, err
		}
	}

	return slices.Concat(w.member[key], w.parents[key]), nil
}

// readEntry reads the entry dn, keeps its memberOf values and returns its DN as
// the directory spells it. An entry that the bind cannot see, or that another
// server holds, gives dn as it was asked for and readable false: the directory
// decides about the write.
func (w *membershipWriter) readEntry(ctx context.Context, dn string) (canonical string, readable bool, err error) {
	if err := validateEntryDN(dn); err != nil {
		return "", false, fmt.Errorf("%w: %w", errMembershipUnchecked, err)
	}

	req := goldap.NewSearchRequest(
		dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
		1, int(ownEntryReadTimeout/time.Second), false,
		"(objectClass=*)", []string{"memberOf"}, nil,
	)

	for entry, err := range w.client.SearchIter(ctx, req) {
		if err != nil {
			if goldap.IsErrorAnyOf(err, goldap.LDAPResultNoSuchObject,
				goldap.LDAPResultInsufficientAccessRights, goldap.LDAPResultReferral) {
				break
			}

			return "", false, fmt.Errorf("%w: entry %q: %w", errMembershipUnchecked, dn, err)
		}

		w.member[dnKey(entry.DN)] = entry.GetEqualFoldAttributeValues("memberOf")

		return entry.DN, true, nil
	}

	w.member[dnKey(dn)] = nil

	return dn, false, nil
}

// readParents reads the groups whose member list names dn, with their memberOf
// values. Active Directory groups use member alone, and a filter on
// uniqueMember, which is not indexed there, would scan the whole base.
func (w *membershipWriter) readParents(ctx context.Context, dn string) error {
	escaped := goldap.EscapeFilter(dn)

	filter := "(|(member=" + escaped + ")(uniqueMember=" + escaped + "))"
	if w.isAD {
		filter = "(member=" + escaped + ")"
	}

	req := goldap.NewSearchRequest(
		w.baseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, int(ownEntryReadTimeout/time.Second), false,
		filter, []string{"memberOf"}, nil,
	)

	var parents []string

	for entry, err := range w.client.SearchPagedIter(ctx, req, membershipPageSize) {
		if err != nil {
			return fmt.Errorf("%w: groups of %q: %w", errMembershipUnchecked, dn, err)
		}

		parents = append(parents, entry.DN)
		w.member[dnKey(entry.DN)] = entry.GetEqualFoldAttributeValues("memberOf")
	}

	w.parents[dnKey(dn)] = parents

	return nil
}

// isMembershipRefusal reports whether err is a refusal of the cycle check and
// not an answer of the directory to the write.
func isMembershipRefusal(err error) bool {
	return errors.Is(err, errMembershipCycle) || errors.Is(err, errMembershipUnchecked)
}

// sameDNValues is sameDN without the attribute types. It compares a DN that
// only the request spells, whose types can be written as OIDs or aliases.
func sameDNValues(a, b string) bool {
	pa, errA := goldap.ParseDN(a)
	pb, errB := goldap.ParseDN(b)

	if errA != nil || errB != nil || len(pa.RDNs) != len(pb.RDNs) {
		return false
	}

	for _, dn := range []*goldap.DN{pa, pb} {
		for _, rdn := range dn.RDNs {
			for _, attr := range rdn.Attributes {
				attr.Type = "x"
			}
		}
	}

	return pa.EqualFold(pb)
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
