// internal/web/directory_search.go
package web

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

const (
	// directorySearchCap is the most matches one search lists.
	directorySearchCap = 100
	// directorySearchMin and directorySearchMax bound the search text in
	// characters: a shorter text matches nearly everything, a longer one is no
	// name anybody types.
	directorySearchMin = 2
	directorySearchMax = 64

	// directorySearchServerMargin is how much shorter than the time left on the
	// request the server's own time limit is.
	directorySearchServerMargin = time.Second

	// directorySearchBurst searches of one user may follow each other at once;
	// after that one is allowed per directorySearchInterval. Each search is a
	// subtree scan of up to directoryTimeout.
	directorySearchBurst    = 5
	directorySearchInterval = 5 * time.Second
)

var errDirectorySearchText = errors.New("directory search: text outside the allowed length or with control characters")

// directorySearchAttrs are the attributes the text is matched against: the
// ones that name an entry or a person. None of them is on the secret list, and
// the list is the only way a user influences the filter: the text is escaped
// into the values, never into the attribute names.
var directorySearchAttrs = []string{"cn", "uid", "sAMAccountName", "displayName", "mail", "ou"}

// directorySearchResultAttrs are the attributes read for a match: the classes
// for the icon. The entry itself is read, with the secret list applied, when
// the user opens it.
var directorySearchResultAttrs = []string{"objectClass"}

// isBidiControl reports a bidirectional override or isolate, which reorders
// the text around it.
func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// cleanDirectorySearchText trims text and refuses what is not a short plain
// string.
func cleanDirectorySearchText(text string) (string, error) {
	text = strings.TrimSpace(text)

	n := utf8.RuneCountInString(text)
	if !utf8.ValidString(text) || n < directorySearchMin || n > directorySearchMax {
		return "", errDirectorySearchText
	}

	for _, r := range text {
		if unicode.IsControl(r) || isBidiControl(r) {
			return "", errDirectorySearchText
		}
	}

	return text, nil
}

// directorySearchFilter is the filter for a text: a substring match on any of
// directorySearchAttrs. The text is escaped as a filter value, so "*", "(",
// ")", "\\" and NUL in it are literal characters and cannot add a clause.
func directorySearchFilter(text string) string {
	escaped := goldap.EscapeFilter(text)

	var b strings.Builder

	b.WriteString("(|")

	for _, attr := range directorySearchAttrs {
		b.WriteString("(" + attr + "=*" + escaped + "*)")
	}

	b.WriteString(")")

	return b.String()
}

// directorySearchServerLimit is the time limit, in whole seconds, that a search
// request carries: the time left on ctx less directorySearchServerMargin, at
// least one second. The server's clock and the network are not ours, so this
// asks the server to stop first without guaranteeing it; a search that ends on
// the deadline is a timeout.
func directorySearchServerLimit(ctx context.Context) int {
	left := directoryTimeout
	if deadline, ok := ctx.Deadline(); ok {
		left = time.Until(deadline)
	}

	return max(int((left-directorySearchServerMargin)/time.Second), 1)
}

// partialSearch reports a server stop on its time or administrative limit.
func partialSearch(err error) bool {
	code := resultCode(err)

	return code == int(goldap.LDAPResultTimeLimitExceeded) || code == int(goldap.LDAPResultAdminLimitExceeded)
}

// searchDirectory lists the entries below base whose name attributes contain
// text, up to directorySearchCap. A base the bind cannot see gives Unreadable.
//
// The one page asked for holds directorySearchCap+1 entries: the extra entry
// shows that more match and ends the read, with no second page to ask for. A
// stop on a size limit of the server is Truncated with the matches found until
// then, and a stop on a time or administrative limit is an error that tells the
// user to narrow the search.
func searchDirectory(ctx context.Context, r directoryReader, base, text string) (templates.DirectorySearchVM, error) {
	vm := templates.DirectorySearchVM{Base: base, Query: text, Cap: directorySearchCap}

	req := goldap.NewSearchRequest(
		base, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, directorySearchServerLimit(ctx), false,
		directorySearchFilter(text), directorySearchResultAttrs, nil,
	)

	for entry, err := range r.SearchPagedIter(ctx, req, directorySearchCap+1) {
		if err != nil {
			switch {
			case hidden(err):
				vm.Unreadable = true
				vm.Results = nil
			case resultCode(err) == int(goldap.LDAPResultSizeLimitExceeded):
				vm.Truncated = true
			default:
				return vm, fmt.Errorf("search: %w", err)
			}

			break
		}

		if len(vm.Results) >= directorySearchCap {
			vm.Truncated = true

			break
		}

		vm.Results = append(vm.Results, templates.DirectoryResult{
			DN:    entry.DN,
			Label: directoryLabel(entry.DN),
			Kind:  directoryKind(entry.GetAttributeValues("objectClass")),
			URL:   directoryEntryURL(entry.DN),
		})
	}

	sort.SliceStable(vm.Results, func(i, j int) bool {
		a, b := vm.Results[i], vm.Results[j]
		if la, lb := strings.ToLower(a.Label), strings.ToLower(b.Label); la != lb {
			return la < lb
		}

		return a.DN < b.DN
	})

	return vm, nil
}

// handleDirectorySearch answers GET /directory/search?dn=<DN>&q=<text>: the
// entries below dn that match the text, as an HTML fragment.
// directorySearchFailure answers a search that returned nothing because the
// directory ran out of time or stopped on a limit: the user can narrow the
// search. Every other failure reads as for the rest of the browser.
func directorySearchFailure(c fiber.Ctx, err error) error {
	const narrow = " Use a longer text or select a deeper entry to narrow the search."

	switch {
	case errors.Is(err, errDirectoryTimeout):
		return sendError(c, fiber.StatusGatewayTimeout, "The directory did not answer", msgNoAnswer+narrow)
	case partialSearch(err):
		log.Warn().Err(err).Msg("directory browser: search stopped on a server limit")

		return sendError(c, fiber.StatusBadGateway, "The directory stopped the search",
			"The directory stopped the search on a limit of its own."+narrow)
	default:
		return directoryFailure(c, err)
	}
}

// searchLimitKey is the key of a user in the search limit: all sessions of the
// user share it, however the DN is spelled in case, in spaces around its parts
// and in escapes. Text that is no DN is folded in case only.
func searchLimitKey(userDN string) string {
	parsed, err := goldap.ParseDN(userDN)
	if err != nil {
		return strings.ToLower(userDN)
	}

	// After the parse, so that an escaped letter is folded as well.
	for _, rdn := range parsed.RDNs {
		for _, attribute := range rdn.Attributes {
			attribute.Type, attribute.Value = strings.ToLower(attribute.Type), strings.ToLower(attribute.Value)
		}
	}

	return parsed.String()
}

func (a *App) handleDirectorySearch(c fiber.Ctx) error {
	base, err := a.directoryDN(strings.Clone(c.Query("dn")))
	if err != nil {
		return directoryBadDN(c)
	}

	text, err := cleanDirectorySearchText(strings.Clone(c.Query("q")))
	if err != nil {
		return sendError(c, fiber.StatusBadRequest, "Not a search text",
			fmt.Sprintf("Enter %d to %d characters without control characters.", directorySearchMin, directorySearchMax))
	}

	userDN := GetUserDN(c)
	if retryAfter, ok := a.searchLimiter.Allow(searchLimitKey(userDN)); !ok {
		log.Warn().Str("userDN", userDN).Msg("directory browser: search refused by the limit per user")

		return sendTooManyRequests(c, retryAfter, "searches")
	}

	vm, err := readDirectory(a, c, func(ctx context.Context, r directoryReader) (templates.DirectorySearchVM, error) {
		return searchDirectory(ctx, r, base, text)
	})
	if err != nil {
		return directorySearchFailure(c, err)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	return templates.DirectorySearchResults(vm).Render(c.Context(), c.Response().BodyWriter())
}
