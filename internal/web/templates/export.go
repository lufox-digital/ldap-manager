package templates

import (
	"context"
	"strconv"
	"strings"
	"unicode"

	"github.com/a-h/templ"
	ldap "github.com/netresearch/simple-ldap-go"
)

type exportKey struct{}

// WithExport marks the request as one whose viewer may export the list
// pages. limit is the largest request body the server accepts; the list
// page hands it to the selection export, which must fit its POST into it.
func WithExport(ctx context.Context, limit int) context.Context {
	return context.WithValue(ctx, exportKey{}, limit)
}

// exportAllowed reports whether the list pages offer the CSV export.
func exportAllowed(ctx context.Context) bool {
	_, ok := ctx.Value(exportKey{}).(int)

	return ok
}

// exportLimitAttr is the request body limit for the data-bulk-export
// attribute the selection export reads.
func exportLimitAttr(ctx context.Context) string {
	limit, _ := ctx.Value(exportKey{}).(int)

	return strconv.Itoa(limit)
}

// selectionAllowed reports whether the list rows carry selection
// checkboxes: for the bulk write actions, for the selection export, or both.
func selectionAllowed(ctx context.Context) bool {
	return directoryWritesAllowed(ctx) || exportAllowed(ctx)
}

// ExportColumnOption is one column the export picker offers: the key the
// columns parameter takes and the label the CSV header shows.
type ExportColumnOption struct {
	Key   string
	Label string
}

// Columns every list export shares.
var (
	optName        = ExportColumnOption{"cn", "Name"}
	optDescription = ExportColumnOption{"description", "Description"}
	optEnabled     = ExportColumnOption{"enabled", "Enabled"}
	optLastLogon   = ExportColumnOption{"lastLogon", "Last logon"}
	optMemberOf    = ExportColumnOption{"memberOf", "Member of"}
	optDN          = ExportColumnOption{"dn", "DN"}
)

// The columns of each list export, in file order. internal/web writes
// them; a test there keeps both lists equal.
var (
	UserExportColumns = []ExportColumnOption{
		optName, {"username", "Username"}, {"displayName", "Display name"}, {"mail", "Email"},
		{"title", "Title"}, {"department", "Department"}, optDescription, optEnabled, optLastLogon,
		optMemberOf, optDN,
	}
	GroupExportColumns = []ExportColumnOption{
		optName, optDescription, {"memberCount", "Members"}, optMemberOf, optDN,
	}
	ComputerExportColumns = []ExportColumnOption{
		optName, {"accountName", "Account name"}, {"dNSHostName", "DNS host name"},
		{"operatingSystem", "Operating system"}, {"operatingSystemVersion", "OS version"},
		optDescription, optEnabled, optLastLogon, optMemberOf, optDN,
	}
)

// ldifLeavesOut names the columns of a list that LDIF does not write,
// for the picker's note: the derived ones and those no single attribute
// holds on every server.
func ldifLeavesOut(columns []ExportColumnOption) string {
	var labels []string

	for _, col := range columns {
		switch col.Key {
		case "username", "accountName", "enabled", "lastLogon", "memberCount":
			labels = append(labels, col.Label)
		}
	}

	return strings.Join(labels, ", ")
}

// exportFormats are the formats the export picker offers, CSV first as
// the default.
var exportFormats = []struct{ Value, Label string }{
	{"csv", "CSV"}, {"json", "JSON"}, {"ldif", "LDIF"},
}

// exportHref is the filter export URL of a list page: path plus the
// page's active filters.
func exportHref(path, filterQS string) templ.SafeURL {
	if filterQS == "" {
		return templ.SafeURL(path)
	}

	return templ.SafeURL(path + "?" + filterQS)
}

// matchesSearch applies the rule of the list pages' text filter
// (static/js/v2-search-filter.js): the trimmed, lower-cased query is
// contained in the lower-cased search text of the row. An empty query
// matches every row.
func matchesSearch(text, query string) bool {
	query = strings.ToLower(TrimSearchQuery(query))

	return query == "" || strings.Contains(strings.ToLower(text), query)
}

// TrimSearchQuery trims query the way the list page does, with
// JavaScript's String.prototype.trim. Its whitespace set differs from Go's
// strings.TrimSpace: it holds U+FEFF and not U+0085.
func TrimSearchQuery(query string) string {
	return strings.TrimFunc(query, isJSWhitespace)
}

// isJSWhitespace reports whether String.prototype.trim removes r: the
// ECMAScript WhiteSpace (tab, VT, FF, U+FEFF and the space separators,
// category Zs) and LineTerminator (LF, CR, U+2028, U+2029) code points.
func isJSWhitespace(r rune) bool {
	switch r {
	case '\t', '\v', '\f', '\uFEFF', '\n', '\r', '\u2028', '\u2029':
		return true
	}

	return unicode.Is(unicode.Zs, r)
}

// UserMatchesSearch reports whether the users list keeps u visible for the
// typed filter query.
func UserMatchesSearch(u ldap.User, query string) bool {
	return matchesSearch(userSearchText(u), query)
}

// GroupMatchesSearch reports whether the groups list keeps g visible for
// the typed filter query.
func GroupMatchesSearch(g ldap.Group, query string) bool {
	return matchesSearch(groupSearchText(g), query)
}

// ComputerMatchesSearch reports whether the computers list keeps cp
// visible for the typed filter query.
func ComputerMatchesSearch(cp ldap.Computer, query string) bool {
	return matchesSearch(computerSearchText(cp), query)
}
