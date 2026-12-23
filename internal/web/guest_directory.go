package web

// The directory as an anonymous LDAP bind sees it, cut down to the scope the
// operator opened (LDAP_ANONYMOUS_*).

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/options"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

const (
	// guestDirectoryTTL is how long one reading serves all visitors, and
	// guestDirectoryFailureTTL how long a failed one does. Visitors cannot
	// cause more directory reads than that.
	guestDirectoryTTL        = 30 * time.Second
	guestDirectoryFailureTTL = 5 * time.Second
	// guestDirectoryTimeout bounds one reading, connect and bind included.
	guestDirectoryTimeout = 10 * time.Second
	// guestDirectoryPageSize is the page size of the search.
	guestDirectoryPageSize = 500
	// guestDirectoryCap is the most entries one reading keeps.
	guestDirectoryCap = 10000
)

// guestEntry is one entry as visitors may see it. It has no DN: a DN spells out
// attribute values, which the operator may not have opened.
type guestEntry struct {
	id         string
	attributes []templates.DirectoryAttribute // in the configured order, only those with a value
}

// guestSnapshot is one reading of the directory.
type guestSnapshot struct {
	entries   []guestEntry
	truncated bool
	outside   int // entries dropped because their DN is not below the base
}

// guestDirectory reads the directory with an anonymous bind and keeps the
// result apart from every other cache. It holds the address of the server and
// no account, client or cache of the application, so it cannot fall back to
// one.
//
// The scope is applied while the answer is read: an entry outside the base and
// an attribute outside the list never enter the snapshot, and everything that
// visitors get is made from the snapshot.
type guestDirectory struct {
	server     string
	tlsConfig  *tls.Config
	baseDN     string
	attributes []string
	key        []byte // for the ids of entries, random per process
	pageSize   uint32

	// read replaces readAnonymously in tests.
	read func(ctx context.Context) (*guestSnapshot, error)

	mu       sync.Mutex
	snapshot *guestSnapshot
	err      error
	expires  time.Time
}

// newGuestDirectory returns nil when anonymous browsing is off. An attribute
// that holds a secret is refused: no configuration opens it.
func newGuestDirectory(server string, tlsConfig *tls.Config, scope options.AnonymousBrowsing) (*guestDirectory, error) {
	if !scope.Enabled {
		return nil, nil //nolint:nilnil // nil is the documented "off"
	}

	if i := slices.IndexFunc(scope.Attributes, isSensitiveAttribute); i >= 0 {
		return nil, fmt.Errorf("anonymous browsing: the attribute %q holds a secret and cannot be shown", scope.Attributes[i])
	}

	key := make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("anonymous browsing: no random source: %w", err)
	}

	return &guestDirectory{
		server: server, tlsConfig: tlsConfig, baseDN: scope.BaseDN, attributes: scope.Attributes, key: key,
		pageSize: guestDirectoryPageSize,
	}, nil
}

// load returns the current snapshot, reading the directory when it is missing
// or expired. Requests that arrive together share one reading, also a failed
// one, and a failure is logged once per reading. A reading without entries is a
// failure: a directory hides what a bind may not read without an error.
func (g *guestDirectory) load() (*guestSnapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if time.Now().Before(g.expires) {
		return g.snapshot, g.err
	}

	read := g.read
	if read == nil {
		read = g.readAnonymously
	}

	ctx, cancel := context.WithTimeout(context.Background(), guestDirectoryTimeout)
	defer cancel()

	g.snapshot, g.err = read(ctx)
	if g.err == nil && len(g.snapshot.entries) == 0 {
		g.err = errGuestEmpty
		if g.snapshot.outside > 0 {
			g.err = errGuestOutside
		}
	}

	ttl := guestDirectoryTTL
	if g.err != nil {
		log.Warn().Err(g.err).Msg("anonymous browsing is unavailable")

		g.snapshot, ttl = nil, guestDirectoryFailureTTL
	}

	g.expires = time.Now().Add(ttl)

	return g.snapshot, g.err
}

// readAnonymously opens a connection of its own, binds with neither a name nor
// a password (RFC 4513 section 5.1.1) and reads the scope.
func (g *guestDirectory) readAnonymously(ctx context.Context) (*guestSnapshot, error) {
	opts := []goldap.DialOpt{goldap.DialWithDialer(&net.Dialer{Timeout: guestDirectoryTimeout})}
	if g.tlsConfig != nil {
		opts = append(opts, goldap.DialWithTLSConfig(g.tlsConfig))
	}

	conn, err := goldap.DialURL(g.server, opts...)
	if err != nil {
		return nil, fmt.Errorf("anonymous browsing: connect: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// The bind and the searches take no context: closing the connection ends
	// them at the deadline.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := conn.UnauthenticatedBind(""); err != nil {
		return nil, fmt.Errorf("anonymous browsing: bind: %w", err)
	}

	req := goldap.NewSearchRequest(
		g.baseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, int(guestDirectoryTimeout/time.Second), false,
		"(objectClass=*)", g.attributes, nil,
	)
	paging := goldap.NewControlPaging(g.pageSize)
	req.Controls = []goldap.Control{paging}

	snapshot := &guestSnapshot{}

	for {
		page, err := conn.Search(req)
		if page != nil {
			g.collect(snapshot, page.Entries)
		}

		if goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded) {
			snapshot.truncated = true

			break
		}

		if err != nil {
			return nil, fmt.Errorf("anonymous browsing: search: %w", err)
		}

		next, _ := goldap.FindControl(page.Controls, goldap.ControlTypePaging).(*goldap.ControlPaging)
		if next == nil || len(next.Cookie) == 0 || snapshot.truncated {
			break
		}

		paging.SetCookie(next.Cookie)
	}

	slices.SortStableFunc(snapshot.entries, func(a, b guestEntry) int {
		return strings.Compare(strings.ToLower(a.label()), strings.ToLower(b.label()))
	})

	return snapshot, nil
}

// collect adds the entries that have something to show.
func (g *guestDirectory) collect(snapshot *guestSnapshot, entries []*goldap.Entry) {
	for _, entry := range entries {
		if !dnUnderBase(entry.DN, g.baseDN) {
			snapshot.outside++

			continue
		}

		seen := g.visible(entry)
		if len(seen) == 0 {
			continue
		}

		if len(snapshot.entries) >= guestDirectoryCap {
			snapshot.truncated = true

			return
		}

		snapshot.entries = append(snapshot.entries, guestEntry{id: g.idOf(entry.DN), attributes: seen})
	}
}

// visible returns the opened attributes of entry that hold a value. A server
// may answer with more than was asked for, or with an option on the name
// ("cn;lang-de"); the name without options decides.
func (g *guestDirectory) visible(entry *goldap.Entry) []templates.DirectoryAttribute {
	var out []templates.DirectoryAttribute

	for _, name := range g.attributes {
		merged := &goldap.EntryAttribute{Name: name}
		ranged := false

		for _, attr := range entry.Attributes {
			if base, _, _ := strings.Cut(attr.Name, ";"); strings.EqualFold(base, name) {
				merged.ByteValues = append(merged.ByteValues, attr.ByteValues...)

				_, partial := rangedName(attr.Name)
				ranged = ranged || partial
			}
		}

		if len(merged.ByteValues) == 0 {
			continue
		}

		shown := directoryAttribute(merged)
		if ranged { // the number of values left is not known
			shown.More, shown.MoreUnknown = 0, true
		}

		out = append(out, shown)
	}

	return out
}

// idOf names an entry in an address without giving its DN away. The key is
// random, so a visitor cannot confirm a guessed DN either.
func (g *guestDirectory) idOf(dn string) string {
	mac := hmac.New(sha256.New, g.key)
	mac.Write([]byte(strings.ToLower(dn)))

	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// label is the first text value of the entry that is not blank: the name in
// lists and titles.
func (e guestEntry) label() string {
	for _, attr := range e.attributes {
		for _, value := range attr.Values {
			if strings.TrimSpace(value.Text) != "" {
				return value.Text
			}
		}
	}

	return "Unnamed entry"
}

// matches reports whether a text value of the entry contains needle, which is
// in lower case. Only what visitors may see is searched, so a search tells
// nothing about the rest.
func (e guestEntry) matches(needle string) bool {
	for _, attr := range e.attributes {
		for _, value := range attr.Values {
			if strings.Contains(strings.ToLower(value.Text), needle) {
				return true
			}
		}
	}

	return false
}

// find returns the entry with id.
func (s *guestSnapshot) find(id string) (guestEntry, bool) {
	i := slices.IndexFunc(s.entries, func(e guestEntry) bool { return e.id == id })
	if i < 0 {
		return guestEntry{}, false
	}

	return s.entries[i], true
}

// search returns the entries that match text; an empty text matches all.
func (s *guestSnapshot) search(text string) []guestEntry {
	needle := strings.ToLower(strings.TrimSpace(text))
	if needle == "" {
		return s.entries
	}

	var out []guestEntry

	for _, entry := range s.entries {
		if entry.matches(needle) {
			out = append(out, entry)
		}
	}

	return out
}

// errGuestEmpty means that the anonymous bind was accepted and shows nothing.
var errGuestEmpty = errors.New("anonymous browsing: the directory shows no entry to an anonymous bind")

// errGuestOutside means that every entry came back with a DN that does not
// compare as below the configured base. The server resolves spellings of the
// base, such as another name of an attribute type, that the comparison does not.
var errGuestOutside = errors.New("anonymous browsing: the directory names its entries outside the configured base DN; " +
	"write the base DN as the directory returns it")
