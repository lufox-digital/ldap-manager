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

	// directorySearchServerLimit is the time limit the server gets: one second
	// less than the request deadline, so the server stops first and the matches
	// it has found arrive as a partial answer.
	directorySearchServerLimit = int((directoryTimeout - time.Second) / time.Second)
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

// partialSearch reports a server stop on its time or administrative limit.
func partialSearch(err error) bool {
	code := resultCode(err)

	return code == int(goldap.LDAPResultTimeLimitExceeded) || code == int(goldap.LDAPResultAdminLimitExceeded)
}

// searchDirectory lists the entries below base whose name attributes contain
// text, up to directorySearchCap. A base the bind cannot see gives Unreadable;
// a server that stops at its own size limit gives the matches so far with
// Truncated.
func searchDirectory(ctx context.Context, r directoryReader, base, text string) (templates.DirectorySearchVM, error) {
	vm := templates.DirectorySearchVM{Base: base, Query: text, Cap: directorySearchCap}

	req := goldap.NewSearchRequest(
		base, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, directorySearchServerLimit, false,
		directorySearchFilter(text), directorySearchResultAttrs, nil,
	)

	for entry, err := range r.SearchPagedIter(ctx, req, directoryPageSize) {
		if err != nil {
			switch {
			case hidden(err):
				vm.Unreadable = true
				vm.Results = nil
			case resultCode(err) == int(goldap.LDAPResultSizeLimitExceeded):
				vm.Truncated = true
			case partialSearch(err) && len(vm.Results) > 0:
				// The server stopped on a limit of its own after it had found
				// matches: they are listed, and more may exist.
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

	vm, err := readDirectory(a, c, func(ctx context.Context, r directoryReader) (templates.DirectorySearchVM, error) {
		return searchDirectory(ctx, r, base, text)
	})
	if err != nil {
		return directoryFailure(c, err)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	return templates.DirectorySearchResults(vm).Render(c.Context(), c.Response().BodyWriter())
}
