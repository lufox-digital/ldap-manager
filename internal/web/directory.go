package web

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

const (
	// directoryPageSize is the page size of the paged search that lists the
	// children of an entry.
	directoryPageSize = 100
	// directoryChildCap is the most children one expansion lists. A container
	// with more entries shows the first directoryChildCap and says so.
	directoryChildCap = 500
	// directorySlotPrefix keys the directory's read slot apart from the account
	// security section's, which shares the slot map.
	directorySlotPrefix = "directory:"
	// directoryNoStore keeps entries, which hold personal data, out of caches.
	directoryNoStore = "no-store"
	// directoryValueCap is how many values of one attribute the entry view
	// shows; a large group lists its members in one attribute.
	directoryValueCap = 200
	// directoryTimeout bounds one request of the directory browser, dial and
	// bind included.
	directoryTimeout = 8 * time.Second
	// statusClientClosedRequest answers a request whose client has left.
	statusClientClosedRequest = 499

	directoryKindContainer = "container"
	directoryKindUser      = "user"
	directoryKindGroup     = "group"
	directoryKindComputer  = "computer"
	directoryKindOther     = "other"
)

// directoryChildAttrs are the attributes read for each child: the classes for
// the icon and hasSubordinates (OpenLDAP and others; Active Directory does not
// have it) to tell a leaf from a container.
var directoryChildAttrs = []string{"objectClass", "hasSubordinates"}

// directoryEntryAttrs asks for the user attributes and the operational ones.
// An attribute the bind may not read is missing from the answer.
var directoryEntryAttrs = []string{"*", "+"}

// directoryRangedAttrs are asked for with their first range only on Active
// Directory, which otherwise returns the attribute in ranges of 1500 values
// and makes the library fetch every further range before the entry arrives:
// a group of 50,000 members would cost 34 more reads for a view that shows 200.
// The library passes an attribute that the request names with a range through
// unchanged.
var directoryRangedAttrs = []string{"member"}

// directoryEntryAttrsFor is the attribute list of the entry read.
func directoryEntryAttrsFor(isActiveDirectory bool) []string {
	attrs := slices.Clone(directoryEntryAttrs)

	if isActiveDirectory {
		for _, name := range directoryRangedAttrs {
			attrs = append(attrs, name+";range=0-"+strconv.Itoa(directoryValueCap-1))
		}
	}

	return attrs
}

// rangedName splits "member;range=0-199" into its name and whether the range
// ends before the last value ("0-*" is complete). A name without a range
// option comes back as it is, complete.
func rangedName(name string) (base string, partial bool) {
	base, options, found := strings.Cut(name, ";")
	if !found {
		return name, false
	}

	for option := range strings.SplitSeq(options, ";") {
		key, value, ok := strings.Cut(option, "=")
		if ok && strings.EqualFold(key, "range") {
			_, high, _ := strings.Cut(value, "-")

			return base, high != "*"
		}
	}

	return name, false
}

// directorySensitive lists attributes whose values are never shown, even
// when the bind may read them (lower case).
var directorySensitive = map[string]bool{
	"userpassword":                        true,
	"unicodepwd":                          true,
	"ntpassword":                          true,
	"sambantpassword":                     true,
	"sambalmpassword":                     true,
	"supplementalcredentials":             true,
	"msds-managedpassword":                true,
	"pwdhistory":                          true,
	"dbcspwd":                             true,
	"lmpwdhistory":                        true,
	"ntpwdhistory":                        true,
	"authpassword":                        true,
	"unixuserpassword":                    true,
	"userpkcs12":                          true,
	"ms-mcs-admpwd":                       true,
	"mslaps-password":                     true,
	"mslaps-encryptedpassword":            true,
	"mslaps-encryptedpasswordhistory":     true,
	"krbprincipalkey":                     true,
	"krbextradata":                        true,
	"krb5key":                             true,
	"msfve-recoverypassword":              true,
	"msfve-keypackage":                    true,
	"mstpm-ownerinformation":              true,
	"mstpm-ownerinformationtemp":          true,
	"mslaps-encrypteddsrmpassword":        true,
	"mslaps-encrypteddsrmpasswordhistory": true,
	"sambapasswordhistory":                true,
	"krbpwdhistory":                       true,
	"trustauthincoming":                   true,
	"trustauthoutgoing":                   true,
	"currentvalue":                        true,
	"priorvalue":                          true,
	"initialauthincoming":                 true,
	"initialauthoutgoing":                 true,
	"msds-executescriptpassword":          true,
	"mspki-credentialroamingtokens":       true,
	"mspkidpapimasterkeys":                true,
	"mspkiaccountcredentials":             true,
	"ipanthash":                           true,
	"ipatokenotpkey":                      true,
	"krbmkey":                             true,
}

// isSensitiveAttribute compares the name without its options, so that
// "userPassword;binary" is as hidden as "userPassword".
func isSensitiveAttribute(name string) bool {
	base, _, _ := strings.Cut(name, ";")

	return directorySensitive[strings.ToLower(base)]
}

var (
	errDirectoryTimeout  = errors.New("the directory did not answer in time")
	errDirectoryDN       = errors.New("not a DN below the directory base")
	errDirectoryRejected = errors.New("the directory rejected the sign-in")
	errDirectoryBusy     = errors.New("another read of the directory for this session is still running")
)

// directoryReader is the part of an LDAP client the browser needs. *ldap.LDAP
// satisfies it.
type directoryReader interface {
	entrySearcher
	SearchPagedIter(ctx context.Context, req *goldap.SearchRequest, pageSize uint32) iter.Seq2[*goldap.Entry, error]
}

// directoryDN validates the dn of a request: a parseable DN at or below the
// base this application reads. Empty means the base itself.
func (a *App) directoryDN(dn string) (string, error) {
	if dn == "" {
		return a.ldapConfig.BaseDN, nil
	}

	if err := validateEntryDN(dn); err != nil {
		return "", fmt.Errorf("%w: %w", errDirectoryDN, err)
	}

	if !dnUnderBase(dn, a.ldapConfig.BaseDN) {
		return "", errDirectoryDN
	}

	return dn, nil
}

// readDirectory runs work with the signed-in user's own bind, never the service
// account's, so the answer is limited to what the directory lets that user
// read. The work runs in its own goroutine, since the library's dial and bind
// do not follow a context; the request waits for it until directoryTimeout. A
// directory that rejects the credentials ends the session.
func readDirectory[T any](a *App, c fiber.Ctx, work func(ctx context.Context, r directoryReader) (T, error)) (T, error) {
	var zero T

	sess, err := a.sessionStore.Get(c)
	if err != nil {
		return zero, err
	}

	defer sess.Release()

	dn, _ := sess.Get("dn").(string)
	password, _ := sess.Get("password").(string)
	// Fiber reuses what the session returns; the worker outlives the request.
	sessionID := strings.Clone(sess.ID())

	if dn == "" || password == "" {
		return zero, fiber.NewError(fiber.StatusUnauthorized, "no sign-in")
	}

	timeout := directoryTimeout
	if a.directoryTimeout > 0 {
		timeout = a.directoryTimeout
	}

	ctx, cancel := context.WithTimeout(c.Context(), timeout)
	defer cancel()

	// A browser that aborts the request, for example because the user searched
	// for something else, needs no answer: the read ends and frees its slot.
	ctx, stopWatching := withClient(ctx, c.RequestCtx().Conn())
	defer stopWatching()

	// One read per session is in flight, as for the account security section:
	// the library's dial and bind do not follow ctx, so a read that gave up may
	// still hold its connection attempt, and further reads must not pile up.
	// The slot has its own key, so it does not hold up that section.
	releaseSlot, ok := a.acquireSecuritySlot(ctx, directorySlotKey(sessionID))
	if !ok {
		return zero, endedEarly(ctx, errDirectoryBusy)
	}

	done := make(chan directoryOutcome[T], 1)

	go func() {
		got := directoryRead(ctx, a, sessionID, dn, password, work)

		// The rejection is published before the slot is freed, so a request
		// that waits for the slot binds no more with the rejected password,
		// and one that already ended still gets the session closed.
		if got.rejected {
			a.noteRejectedSession(sessionID)
		}

		releaseSlot()

		done <- got
	}()

	select {
	case got := <-done:
		if got.rejected {
			return zero, a.endSessionOnRejectedCredentials(sess)
		}

		// Deadline and answer can become ready together, and the client has its
		// own timeout set to the time left: both read as a timeout.
		if ctx.Err() != nil || isTimeout(got.err) {
			return zero, endedEarly(ctx, errDirectoryTimeout)
		}

		return got.value, got.err
	case <-ctx.Done():
		return zero, endedEarly(ctx, errDirectoryTimeout)
	}
}

// directoryOutcome is what one read of the directory came to. rejected is set
// when the directory refused the credentials, at the bind or in a later call.
type directoryOutcome[T any] struct {
	value    T
	err      error
	rejected bool
}

// directoryRead binds as the user and runs work.
func directoryRead[T any](
	ctx context.Context, a *App, sessionID, dn, password string, work func(ctx context.Context, r directoryReader) (T, error),
) directoryOutcome[T] {
	// The slot may have been won after another read found the credentials
	// rejected: no bind then.
	if a.sessionRejected(sessionID) {
		return directoryOutcome[T]{err: errDirectoryRejected, rejected: true}
	}

	// A worker that starts after the deadline must not open a connection the
	// request no longer waits for.
	if err := ctx.Err(); err != nil {
		return directoryOutcome[T]{err: err}
	}

	reader, release, err := a.directoryReaderFor(ctx, dn, password)
	if err != nil {
		return directoryOutcome[T]{err: err, rejected: isRejectedCredentials(err)}
	}

	defer release()

	value, err := work(ctx, reader)

	return directoryOutcome[T]{value: value, err: err, rejected: err != nil && isRejectedCredentials(err)}
}

// directorySlotKey is the slot of a session's directory reads.
func directorySlotKey(sessionID string) string { return directorySlotPrefix + sessionID }

// isTimeout reports a deadline or network timeout error.
func isTimeout(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	// The server's own time limit is a timeout too.
	if resultCode(err) == int(goldap.LDAPResultTimeLimitExceeded) {
		return true
	}

	if ne, ok := errors.AsType[net.Error](err); ok {
		return ne.Timeout()
	}

	return false
}

// directoryReaderFor opens the user-bound client, or returns the injected one.
func (a *App) directoryReaderFor(ctx context.Context, dn, password string) (directoryReader, func(), error) {
	if a.directoryDial != nil {
		return a.directoryDial(ctx, dn, password)
	}

	deadline, _ := ctx.Deadline()
	opts := append(slices.Clone(a.ldapOpts), ldap.WithTimeout(max(time.Until(deadline), time.Millisecond), 0))

	client, err := ldap.New(a.ldapConfig, dn, password, opts...)
	if err != nil {
		return nil, nil, err
	}

	return client, func() { _ = client.Close() }, nil
}

// directoryFailure answers a request whose read failed for another reason than
// the entry being hidden.
func directoryFailure(c fiber.Ctx, err error) error {
	var fiberErr *fiber.Error
	if errors.As(err, &fiberErr) {
		return handle500(c, err)
	}

	// Nobody reads this answer; the status is the one nginx logs for it.
	if errors.Is(err, errClientGone) {
		log.Debug().Msg("directory browser: the client left before the answer")

		return c.SendStatus(statusClientClosedRequest)
	}

	log.Warn().Err(err).Msg("directory browser: read failed")

	if errors.Is(err, errDirectoryBusy) {
		return sendError(c, fiber.StatusServiceUnavailable, "The directory is busy",
			"Another read of the directory for your session is still running. Try again in a moment.")
	}

	if errors.Is(err, errDirectoryTimeout) {
		return sendError(c, fiber.StatusGatewayTimeout, "The directory did not answer", msgNoAnswer)
	}

	return sendError(c, fiber.StatusBadGateway, "The directory could not be read", "The directory refused or failed the read.")
}

// directoryBadDN answers a dn that is no DN below the base.
func directoryBadDN(c fiber.Ctx) error {
	return sendError(c, fiber.StatusBadRequest, "Not a directory entry",
		"The dn parameter must be a distinguished name at or below the directory base.")
}

// registerDirectoryPage adds the page of the browser to r, which must already
// require a session and load the viewer snapshot (the page renders from it).
func (a *App) registerDirectoryPage(r fiber.Router) {
	r.Get("/directory", a.handleDirectory)
}

// registerDirectoryFragments adds the fragment routes to r. They read
// through the viewer's own bind and never from the viewer snapshot, so their
// auth is the session only and a snapshot (re)load cannot hold them.
func (a *App) registerDirectoryFragments(r fiber.Router, auth ...fiber.Handler) {
	for path, h := range map[string]fiber.Handler{
		"/directory/children": a.handleDirectoryChildren,
		"/directory/entry":    a.handleDirectoryEntry,
		"/directory/search":   a.handleDirectorySearch,
	} {
		chain := append(toAny(auth), h)
		r.Get(path, chain[0], chain[1:]...)
	}
}

// handleDirectory answers GET /directory?dn=<DN>: the tree from the base and,
// with dn, the attributes of that entry.
func (a *App) handleDirectory(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	dn, err := a.directoryDN(strings.Clone(c.Query("dn")))
	if err != nil {
		return directoryBadDN(c)
	}

	vm := templates.DirectoryPageVM{Root: directoryRoot(a.ldapConfig.BaseDN)}

	if c.Query("dn") != "" {
		entry, err := readDirectory(a, c, func(ctx context.Context, r directoryReader) (templates.DirectoryEntryVM, error) {
			return buildDirectoryEntry(ctx, r, dn, a.ldapConfig.IsActiveDirectory, a.attributeLabels)
		})
		if err != nil {
			return directoryFailure(c, err)
		}

		vm.Selected = &entry
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	return templates.DirectoryPageV2(vm, a.paletteContextFor(viewerDirectoryFor(c), viewerDN)).
		Render(c.Context(), c.Response().BodyWriter())
}

// handleDirectoryChildren answers GET /directory/children?dn=<DN>: the entries
// one level below dn, as the list items of the tree.
func (a *App) handleDirectoryChildren(c fiber.Ctx) error {
	dn, err := a.directoryDN(strings.Clone(c.Query("dn")))
	if err != nil {
		return directoryBadDN(c)
	}

	vm, err := readDirectory(a, c, func(ctx context.Context, r directoryReader) (templates.DirectoryChildrenVM, error) {
		return listDirectoryChildren(ctx, r, a.ldapConfig.BaseDN, dn)
	})
	if err != nil {
		return directoryFailure(c, err)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	return templates.DirectoryChildren(vm).Render(c.Context(), c.Response().BodyWriter())
}

// handleDirectoryEntry answers GET /directory/entry?dn=<DN>: the attributes of
// one entry, as an HTML fragment.
func (a *App) handleDirectoryEntry(c fiber.Ctx) error {
	dn, err := a.directoryDN(strings.Clone(c.Query("dn")))
	if err != nil {
		return directoryBadDN(c)
	}

	vm, err := readDirectory(a, c, func(ctx context.Context, r directoryReader) (templates.DirectoryEntryVM, error) {
		return buildDirectoryEntry(ctx, r, dn, a.ldapConfig.IsActiveDirectory, a.attributeLabels)
	})
	if err != nil {
		return directoryFailure(c, err)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	return templates.DirectoryEntry(vm).Render(c.Context(), c.Response().BodyWriter())
}

// directoryRoot is the tree's first node: the base itself.
func directoryRoot(base string) templates.DirectoryNode {
	return templates.DirectoryNode{
		DN: base, Label: base, Kind: directoryKindContainer, Expandable: true, Level: 1, EntryURL: directoryEntryURL(base),
	}
}

func directoryEntryURL(dn string) string { return "/directory?dn=" + url.QueryEscape(dn) }

// resultCode is the LDAP result code of err, 0 when it carries none.
func resultCode(err error) int {
	if ldapErr, ok := errors.AsType[*goldap.Error](err); ok {
		return int(ldapErr.ResultCode)
	}

	return ldap.GetLDAPResultCode(err)
}

// hidden reports whether err means the entry does not exist or the bind may
// not see it: the directory answers the two alike on purpose.
func hidden(err error) bool {
	code := resultCode(err)

	return code == int(goldap.LDAPResultNoSuchObject) || code == int(goldap.LDAPResultInsufficientAccessRights)
}

// listDirectoryChildren reads the entries one level below parent, up to
// directoryChildCap, with the paged search. A parent the bind cannot see gives
// Unreadable; a server that stops at its own size limit gives the entries so
// far with Truncated.
func listDirectoryChildren(ctx context.Context, r directoryReader, base, parent string) (templates.DirectoryChildrenVM, error) {
	vm := templates.DirectoryChildrenVM{Parent: parent, Cap: directoryChildCap}

	req := goldap.NewSearchRequest(
		parent, goldap.ScopeSingleLevel, goldap.NeverDerefAliases,
		0, int(directoryTimeout/time.Second), false,
		"(objectClass=*)", directoryChildAttrs, nil,
	)

	level := directoryLevel(base, parent) + 1

	for entry, err := range r.SearchPagedIter(ctx, req, directoryPageSize) {
		if err != nil {
			switch {
			case hidden(err):
				vm.Unreadable = true
				vm.Nodes = nil
			case resultCode(err) == int(goldap.LDAPResultSizeLimitExceeded):
				vm.Truncated = true
			default:
				return vm, fmt.Errorf("list children: %w", err)
			}

			break
		}

		if len(vm.Nodes) >= directoryChildCap {
			vm.Truncated = true

			break
		}

		vm.Nodes = append(vm.Nodes, directoryNode(entry, level))
	}

	sort.SliceStable(vm.Nodes, func(i, j int) bool {
		a, b := vm.Nodes[i], vm.Nodes[j]
		if (a.Kind == directoryKindContainer) != (b.Kind == directoryKindContainer) {
			return a.Kind == directoryKindContainer
		}

		return strings.ToLower(a.Label) < strings.ToLower(b.Label)
	})

	return vm, nil
}

// directoryLevel is the depth of dn below base: 1 for the base itself.
func directoryLevel(base, dn string) int {
	pb, errB := goldap.ParseDN(base)
	pd, errD := goldap.ParseDN(dn)

	if errB != nil || errD != nil || len(pd.RDNs) < len(pb.RDNs) {
		return 1
	}

	return len(pd.RDNs) - len(pb.RDNs) + 1
}

func directoryNode(entry *goldap.Entry, level int) templates.DirectoryNode {
	kind := directoryKind(entry.GetAttributeValues("objectClass"))

	return templates.DirectoryNode{
		DN:         entry.DN,
		Label:      directoryLabel(entry.DN),
		Kind:       kind,
		Expandable: !strings.EqualFold(entry.GetAttributeValue("hasSubordinates"), "FALSE"),
		Level:      level,
		EntryURL:   directoryEntryURL(entry.DN),
	}
}

// directoryLabel is the leading RDN of dn ("ou=Users"), or dn itself when it
// does not parse.
func directoryLabel(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 {
		return dn
	}

	parts := make([]string, 0, len(parsed.RDNs[0].Attributes))
	for _, attr := range parsed.RDNs[0].Attributes {
		parts = append(parts, attr.Type+"="+attr.Value)
	}

	return strings.Join(parts, "+")
}

// directoryKind picks the icon of an entry from its object classes. A
// computer in Active Directory is also a user, so the order matters.
func directoryKind(classes []string) string {
	has := func(names ...string) bool {
		for _, class := range classes {
			if slices.Contains(names, strings.ToLower(class)) {
				return true
			}
		}

		return false
	}

	switch {
	case has("computer"):
		return directoryKindComputer
	case has("group", "groupofnames", "groupofuniquenames", "posixgroup", "groupofurls"):
		return directoryKindGroup
	case has("organizationalunit", "container", "domain", "domaindns", "organization", "builtindomain", "dcobject", "country", "locality"):
		return directoryKindContainer
	case has("person", "inetorgperson", "organizationalperson", "user", "posixaccount"):
		return directoryKindUser
	default:
		return directoryKindOther
	}
}

// buildDirectoryEntry reads the entry dn and turns it into rows. An entry the
// bind cannot see gives a view with Unreadable set, not an error. labels maps
// a lower-case attribute name to the label shown for it; the rows are ordered
// by the shown name.
func buildDirectoryEntry(
	ctx context.Context, r directoryReader, dn string, isActiveDirectory bool, labels map[string]string,
) (templates.DirectoryEntryVM, error) {
	vm := templates.DirectoryEntryVM{DN: dn, Label: directoryLabel(dn)}

	entry, err := readOwnEntry(ctx, r, dn, directoryEntryAttrsFor(isActiveDirectory))
	if err != nil {
		if errors.Is(err, errEntryNotVisible) || hidden(err) {
			vm.Unreadable = true

			return vm, nil
		}

		return vm, err
	}

	vm.DN = entry.DN
	vm.Classes = slices.Clone(entry.GetAttributeValues("objectClass"))

	slices.SortFunc(vm.Classes, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })

	seen := map[string]bool{}

	for _, attr := range entry.Attributes {
		if strings.EqualFold(attr.Name, "objectClass") {
			continue
		}

		// One row per attribute, even if a server returned two ranges of it.
		if name, _ := rangedName(attr.Name); name != attr.Name {
			if seen[strings.ToLower(name)] {
				continue
			}

			seen[strings.ToLower(name)] = true
		}

		row := directoryAttribute(attr)
		row.Label = labels[strings.ToLower(row.Name)]

		vm.Attributes = append(vm.Attributes, row)
	}

	sort.SliceStable(vm.Attributes, func(i, j int) bool {
		return strings.ToLower(vm.Attributes[i].DisplayName()) < strings.ToLower(vm.Attributes[j].DisplayName())
	})

	return vm, nil
}

// directoryAttribute turns one attribute into display values: text as it is,
// bytes that are no text as their size, a sensitive attribute as a note.
func directoryAttribute(attr *goldap.EntryAttribute) templates.DirectoryAttribute {
	name, partial := rangedName(attr.Name)
	out := templates.DirectoryAttribute{Name: name}

	if isSensitiveAttribute(attr.Name) {
		out.Values = []templates.DirectoryValue{{Hidden: true}}

		return out
	}

	// A range that ends before the last value says nothing about how many
	// values are left.
	out.MoreUnknown = partial

	for i, raw := range attr.ByteValues {
		if i >= directoryValueCap {
			if partial {
				out.MoreUnknown = true
			} else {
				out.More = len(attr.ByteValues) - directoryValueCap
			}

			break
		}

		if isDisplayText(raw) {
			out.Values = append(out.Values, templates.DirectoryValue{Text: string(raw)})
		} else {
			out.Values = append(out.Values, templates.DirectoryValue{Binary: true, Size: len(raw)})
		}
	}

	return out
}

// isDisplayText reports whether raw is valid UTF-8 without control characters
// other than line breaks and tabs.
func isDisplayText(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}

	for _, r := range string(raw) {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}

		// Bidirectional overrides and isolates reorder the text around them.
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}

	return true
}
