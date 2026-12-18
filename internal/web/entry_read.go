package web

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"
	"unicode"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
)

// ownEntryReadTimeout bounds one read of a single entry. The read ends when
// the time is up, also while the directory has not answered.
const ownEntryReadTimeout = 5 * time.Second

// errEntryNotVisible means the directory returned no entry for the DN: it does
// not exist, or the bind that asked may not read it. The two look the same to
// the client, so callers must not tell them apart for the user.
var errEntryNotVisible = errors.New("entry not found or not readable with this bind")

// entrySearcher is the part of an LDAP client that readOwnEntry needs.
// *ldap.LDAP satisfies it.
type entrySearcher interface {
	SearchIter(ctx context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error]
}

// validateEntryDN refuses an empty, oversized or control-character DN and one
// that does not parse. ldap.ValidateDN would also refuse a valid DN such as
// "cn=Smith\,,ou=people" (an escaped comma before the separator).
func validateEntryDN(dn string) error {
	if dn == "" || len(dn) > ldap.MaxDNLength {
		return errors.New("DN is empty or too long")
	}

	if strings.IndexFunc(dn, unicode.IsControl) >= 0 {
		return errors.New("DN contains control characters")
	}

	if _, err := goldap.ParseDN(dn); err != nil {
		return fmt.Errorf("DN does not parse: %w", err)
	}

	return nil
}

// readOwnEntry reads the one entry dn with the attributes attrs, using the bind
// of client. Pass a client bound with the signed-in user's own credentials,
// never the service account's: the answer is then limited to what the
// directory lets that user read, and an attribute the user may not read is
// missing from the entry, not an error.
//
// The request has base scope, asks for one entry, and carries the server-side
// time limit of ownEntryReadTimeout; the call ends at that time or when ctx
// ends. The entry that comes back must have the DN that was asked for, so a
// server that answers with another entry (an alias, a referral target) is
// refused. A DN that does not exist or is hidden gives errEntryNotVisible.
//
// Operational attributes and constructed ones such as
// msDS-User-Account-Control-Computed are returned only when named in attrs.
func readOwnEntry(ctx context.Context, client entrySearcher, dn string, attrs []string) (*goldap.Entry, error) {
	if err := validateEntryDN(dn); err != nil {
		return nil, fmt.Errorf("read entry: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, ownEntryReadTimeout)
	defer cancel()

	req := goldap.NewSearchRequest(
		dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
		1, int(ownEntryReadTimeout/time.Second), false,
		"(objectClass=*)", attrs, nil,
	)

	var found *goldap.Entry

	for entry, err := range client.SearchIter(ctx, req) {
		if err != nil {
			if goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject) {
				return nil, errEntryNotVisible
			}

			return nil, fmt.Errorf("read entry: %w", err)
		}

		if found != nil {
			return nil, errors.New("read entry: base search returned more than one entry")
		}

		found = entry
	}

	if found == nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("read entry: %w", err)
		}

		return nil, errEntryNotVisible
	}

	if !sameDN(found.DN, dn) {
		return nil, fmt.Errorf("read entry: asked for %q, the directory answered with %q", dn, found.DN)
	}

	return found, nil
}

// sameDN reports whether a and b name the same entry. DNs compare
// case-insensitively and ignore spacing around separators. Text that is no DN
// never matches.
func sameDN(a, b string) bool {
	pa, err := goldap.ParseDN(a)
	if err != nil {
		return false
	}

	pb, err := goldap.ParseDN(b)
	if err != nil {
		return false
	}

	return pa.EqualFold(pb)
}

// dnUnderBase reports whether dn is base or lies below it.
func dnUnderBase(dn, base string) bool {
	pd, err := goldap.ParseDN(dn)
	if err != nil {
		return false
	}

	pb, err := goldap.ParseDN(base)
	if err != nil {
		return false
	}

	return pb.EqualFold(pd) || pb.AncestorOfFold(pd)
}
