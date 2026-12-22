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
// be older than the last change, and reads each entry once per request. The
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
	entries map[string]memberEntry // by the DN asked for, and by the entry's own
	parents map[string][]string    // by memberEntry.dn: the groups that list it
}

// memberEntry is what the bind reads of an entry. dn is the directory's own
// spelling when the entry is readable, else the one asked for.
type memberEntry struct {
	dn       string
	readable bool
	memberOf []string
}

// same reports whether e and other are one entry. The directory returns one
// spelling for each entry, so two readable ones compare exactly. A name that the
// bind cannot read is compared by dnKey.
func (e memberEntry) same(other memberEntry) bool {
	if e.readable && other.readable {
		return e.dn == other.dn
	}

	return dnKey(e.dn) == dnKey(other.dn)
}

func (a *App) newMembershipWriter(client membershipClient) *membershipWriter {
	return &membershipWriter{
		client:  client,
		baseDN:  a.ldapConfig.BaseDN,
		isAD:    a.ldapConfig.IsActiveDirectory,
		entries: make(map[string]memberEntry),
		parents: make(map[string][]string),
	}
}

// add adds memberDN to the group groupDN unless that closes a cycle: memberDN
// is the group itself or a group that it is a member of, directly or through
// other groups.
func (w *membershipWriter) add(ctx context.Context, memberDN, groupDN string) error {
	ctx, cancel := context.WithTimeout(ctx, membershipCheckTimeout)
	defer cancel()

	member, err := w.readEntry(ctx, memberDN)
	if err != nil {
		return err
	}

	lineage, err := w.lineage(ctx, groupDN)
	if err != nil {
		return err
	}

	if slices.ContainsFunc(lineage, member.same) {
		return errMembershipCycle
	}

	return w.client.AddUserToGroup(memberDN, groupDN)
}

// lineage returns the group and every group it is a member of, directly or
// through other groups.
func (w *membershipWriter) lineage(ctx context.Context, groupDN string) ([]memberEntry, error) {
	var lineage []memberEntry

	seen := make(map[string]struct{})
	queue := []string{groupDN}

	for len(queue) > 0 {
		dn := queue[0]
		queue = queue[1:]

		entry, err := w.readEntry(ctx, dn)
		if err != nil {
			return nil, err
		}

		if _, dup := seen[entry.dn]; dup {
			continue
		}

		seen[entry.dn] = struct{}{}
		lineage = append(lineage, entry)

		// Both sources count, because each can miss a membership that the other
		// records: OpenLDAP fills memberOf only with the memberof overlay, and a
		// member list can be hidden from the bind.
		parents, err := w.readParents(ctx, entry)
		if err != nil {
			return nil, err
		}

		queue = slices.Concat(queue, entry.memberOf, parents)
	}

	return lineage, nil
}

// readEntry reads the entry dn. An entry that the bind cannot see, or that
// another server holds, is known only by the DN asked for: the directory
// decides about the write.
func (w *membershipWriter) readEntry(ctx context.Context, dn string) (memberEntry, error) {
	if entry, known := w.entries[dn]; known {
		return entry, nil
	}

	if err := validateEntryDN(dn); err != nil {
		return memberEntry{}, fmt.Errorf("%w: %w", errMembershipUnchecked, err)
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

			return memberEntry{}, fmt.Errorf("%w: entry %q: %w", errMembershipUnchecked, dn, err)
		}

		kept := w.keep(entry)
		w.entries[dn] = kept

		return kept, nil
	}

	unread := memberEntry{dn: dn}
	w.entries[dn] = unread

	return unread, nil
}

// keep stores a readable entry under its own DN.
func (w *membershipWriter) keep(entry *goldap.Entry) memberEntry {
	kept := memberEntry{dn: entry.DN, readable: true, memberOf: entry.GetEqualFoldAttributeValues("memberOf")}
	w.entries[entry.DN] = kept

	return kept
}

// readParents returns the groups whose member list names entry, with their memberOf
// values. Active Directory groups use member alone, and a filter on
// uniqueMember, which is not indexed there, would scan the whole base.
func (w *membershipWriter) readParents(ctx context.Context, entry memberEntry) ([]string, error) {
	if parents, known := w.parents[entry.dn]; known {
		return parents, nil
	}

	escaped := goldap.EscapeFilter(entry.dn)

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

	for parent, err := range w.client.SearchPagedIter(ctx, req, membershipPageSize) {
		if err != nil {
			return nil, fmt.Errorf("%w: groups of %q: %w", errMembershipUnchecked, entry.dn, err)
		}

		parents = append(parents, parent.DN)
		w.keep(parent)
	}

	w.parents[entry.dn] = parents

	return parents, nil
}

// Texts for the user about a refusal of the cycle check.
const (
	membershipCycleText     = "A group cannot be a member of itself, directly or through other groups."
	membershipUncheckedText = "The group hierarchy could not be read, so a membership cycle cannot be ruled out."
)

// isMembershipRefusal reports whether err is a refusal of the cycle check and
// not an answer of the directory to the write.
func isMembershipRefusal(err error) bool {
	return errors.Is(err, errMembershipCycle) || errors.Is(err, errMembershipUnchecked)
}

// membershipRefusalText words the refusals of a bulk add that added so many
// entries. refused can join several errors.
func membershipRefusalText(added int, refused error) string {
	text := "Not every entry was added."
	if added == 0 {
		text = "Nothing was added."
	}

	if errors.Is(refused, errMembershipCycle) {
		text += " " + membershipCycleText
	}

	if errors.Is(refused, errMembershipUnchecked) {
		text += " " + membershipUncheckedText
	}

	return text
}

// isDNSpace reports whether r is a space that a directory folds in a name.
func isDNSpace(r rune) bool { return r == ' ' || r == '\u00a0' }

// dnTypeNames maps the other names of the attribute types that DNs use
// (RFC 4514 section 3, RFC 4519) to the short one.
var dnTypeNames = map[string]string{
	"2.5.4.3": "cn", "commonname": "cn",
	"2.5.4.6": "c", "countryname": "c",
	"2.5.4.7": "l", "localityname": "l",
	"2.5.4.8": "st", "stateorprovincename": "st",
	"2.5.4.9": "street", "streetaddress": "street",
	"2.5.4.10": "o", "organizationname": "o",
	"2.5.4.11": "ou", "organizationalunitname": "ou",
	"0.9.2342.19200300.100.1.1": "uid", "userid": "uid",
	"0.9.2342.19200300.100.1.25": "dc", "domaincomponent": "dc",
}

// dnKey is dn in one spelling, for a name that the bind cannot read and so
// cannot ask the directory about: attribute types of dnTypeNames by their short
// name, values without regard to case and to leading, trailing and repeated
// spaces, and the parts of a multi-valued RDN in one order. It approximates the
// matching of a directory, which knows more spellings, for example composed and
// decomposed letters. Text that is no DN is its own key.
func dnKey(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil {
		return dn
	}

	rdns := make([]string, 0, len(parsed.RDNs))

	for _, rdn := range parsed.RDNs {
		parts := make([]string, 0, len(rdn.Attributes))

		for _, attr := range rdn.Attributes {
			name := strings.ToLower(strings.TrimSpace(attr.Type))
			if short, known := dnTypeNames[name]; known {
				name = short
			}

			// %q keeps a separator inside a value apart from a real one.
			parts = append(parts, fmt.Sprintf("%s=%q", name, strings.ToLower(strings.Join(strings.FieldsFunc(attr.Value, isDNSpace), " "))))
		}

		slices.Sort(parts)
		rdns = append(rdns, strings.Join(parts, "+"))
	}

	return strings.Join(rdns, ",")
}
