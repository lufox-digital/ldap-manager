package web

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// colMemberOf heads the group-membership column of every export.
const colMemberOf = "Member of"

// colDN is the column of the entry's DN.
const colDN = "DN"

// exportOmittedHeader carries, on a selection export, how many of the
// selected DNs were left out because the viewer's directory snapshot holds
// no such entry of the exported type: the entry is gone, has another type,
// or the viewer may not read it.
const exportOmittedHeader = "X-Export-Omitted"

// exportColumn is one fixed column of a CSV export: its header and the
// values of an entry. A column with several values is written as one cell.
type exportColumn[T any] struct {
	Label  string
	Values func(T) []string
}

// listExport describes the CSV export of one list page.
type listExport[T any] struct {
	kind     string                                                     // "users": file name and log type
	filtered func(c fiber.Ctx, dir *ldap_cache.Manager) ([]T, []string) // rows of the list, names of the set filters
	search   func(T, string) bool                                       // the list's typed text filter
	byDN     func(dir *ldap_cache.Manager, dn string) (T, bool)         // selection lookup
	sort     func([]T)                                                  // row order of the list
	columns  func(dir *ldap_cache.Manager) []exportColumn[T]            // fixed columns
}

// registerExportRoutes wires the CSV export of the three list pages. GET
// exports the rows the list shows for its query parameters plus "q", the
// typed text filter; POST exports the selected target_dn values. Neither
// writes to the directory, so read-only mode keeps them, and both read only
// the viewer's own directory snapshot. The paths sit outside /users/*,
// /groups/* and /computers/*, where every path is a detail page.
func (a *App) registerExportRoutes(protected fiber.Router) {
	for path, handler := range map[string]fiber.Handler{
		"/export/users.csv":     a.handleUsersExport,
		"/export/groups.csv":    a.handleGroupsExport,
		"/export/computers.csv": a.handleComputersExport,
	} {
		protected.Get(path, a.requireExports, handler)
		protected.Post(path, a.requireExports, handler)
	}
}

// requireExports refuses the export routes when DISABLE_EXPORT is set, the
// way requireDirectoryWrites refuses writes in read-only mode.
func (a *App) requireExports(c fiber.Ctx) error {
	if a.exportDisabled {
		return sendError(c, fiber.StatusForbidden, "Export disabled", "CSV export is turned off on this server.")
	}

	return c.Next()
}

func (a *App) handleUsersExport(c fiber.Ctx) error {
	return runExport(a, c, listExport[ldap.User]{
		kind: "users",
		filtered: func(c fiber.Ctx, dir *ldap_cache.Manager) ([]ldap.User, []string) {
			f := userFiltersFrom(c)

			return f.apply(dir, dir.FindUsers(f.showDisabled)), f.names()
		},
		search:  templates.UserMatchesSearch,
		byDN:    exportUserByDN,
		sort:    sortUsersByCN,
		columns: userExportColumns,
	})
}

func (a *App) handleGroupsExport(c fiber.Ctx) error {
	return runExport(a, c, listExport[ldap.Group]{
		kind: "groups",
		filtered: func(c fiber.Ctx, dir *ldap_cache.Manager) ([]ldap.Group, []string) {
			f := groupFiltersFrom(c)

			return f.apply(dir.FindGroups()), f.names()
		},
		search:  templates.GroupMatchesSearch,
		byDN:    exportGroupByDN,
		sort:    sortGroupsByCN,
		columns: groupExportColumns,
	})
}

func (a *App) handleComputersExport(c fiber.Ctx) error {
	return runExport(a, c, listExport[ldap.Computer]{
		kind: "computers",
		filtered: func(c fiber.Ctx, dir *ldap_cache.Manager) ([]ldap.Computer, []string) {
			f := computerFiltersFrom(c)

			return f.apply(dir.FindComputers(true)), f.names()
		},
		search:  templates.ComputerMatchesSearch,
		byDN:    exportComputerByDN,
		sort:    sortComputersByCN,
		columns: computerExportColumns,
	})
}

// runExport answers an export request with a CSV file and writes one log
// line naming the viewer, the type, the row count and the filters used,
// never their values.
func runExport[T any](a *App, c fiber.Ctx, spec listExport[T]) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	dir := viewerDirectoryFor(c)

	var (
		rows    []T
		filters []string
		omitted int
	)

	if c.Method() == fiber.MethodPost {
		dns := collectTargetDNs(c)
		if len(dns) == 0 {
			return sendError(c, fiber.StatusBadRequest, "Nothing selected", "Select at least one entry to export.")
		}

		rows, omitted = selectByDN(dir, dns, spec.byDN)
		filters = []string{"selection"}
		c.Set(exportOmittedHeader, strconv.Itoa(omitted))
	} else {
		rows, filters = spec.filtered(c, dir)
		if q := c.Query("q"); templates.TrimSearchQuery(q) != "" {
			rows = slices.DeleteFunc(rows, func(row T) bool { return !spec.search(row, q) })
			filters = append(filters, "q")
		}
	}

	spec.sort(rows)

	var buf bytes.Buffer
	writeExportCSV(&buf, spec.columns(dir), rows)

	log.Info().
		Str("user", viewerDN).
		Str("type", spec.kind).
		Int("rows", len(rows)).
		Int("omitted", omitted).
		Strs("filters", filters).
		Msg("directory export")

	c.Attachment(spec.kind + ".csv")
	c.Set(fiber.HeaderContentType, "text/csv; charset=utf-8")

	return c.Send(buf.Bytes())
}

// exportUserByDN looks a selected DN up in the viewer's user index. Like
// FindUsers, it leaves out a DN the computer cache holds, because Active
// Directory lists computer accounts among the users.
func exportUserByDN(dir *ldap_cache.Manager, dn string) (ldap.User, bool) {
	if _, isComputer := dir.Computers.FindByDN(dn); isComputer {
		return ldap.User{}, false
	}

	u, ok := dir.Users.FindByDN(dn)
	if !ok {
		return ldap.User{}, false
	}

	return *u, true
}

// exportGroupByDN looks a selected DN up in the viewer's group index.
func exportGroupByDN(dir *ldap_cache.Manager, dn string) (ldap.Group, bool) {
	g, ok := dir.Groups.FindByDN(dn)
	if !ok {
		return ldap.Group{}, false
	}

	return *g, true
}

// exportComputerByDN looks a selected DN up in the viewer's computer index,
// disabled computers included.
func exportComputerByDN(dir *ldap_cache.Manager, dn string) (ldap.Computer, bool) {
	cp, ok := dir.Computers.FindByDN(dn)
	if !ok {
		return ldap.Computer{}, false
	}

	return *cp, true
}

// selectByDN resolves the selected DNs, each once, against the viewer's
// directory snapshot. It returns the entries found, in selection order, and
// how many distinct DNs found none.
func selectByDN[T any](dir *ldap_cache.Manager, dns []string, byDN func(*ldap_cache.Manager, string) (T, bool)) ([]T, int) {
	seen := make(map[string]struct{}, len(dns))
	rows := make([]T, 0, len(dns))
	omitted := 0

	for _, dn := range dns {
		if _, dup := seen[dn]; dup {
			continue
		}

		seen[dn] = struct{}{}

		if row, ok := byDN(dir, dn); ok {
			rows = append(rows, row)
		} else {
			omitted++
		}
	}

	return rows, omitted
}

// writeExportCSV writes the header and one record per row as CSV (RFC
// 4180) with a UTF-8 byte order mark, which Excel needs to read umlauts.
//
// encoding/csv is not used because it quotes a field only when it holds a
// comma, quote or line break. Excel in a locale whose list separator is ";"
// splits an unquoted field at a semicolon, so a value like "x;=cmd()" would
// start a new cell with a formula. Here every field is quoted, and text
// that starts like a formula, at the start of a field or after a ";"
// within it, is neutralised (see csvSafeCell).
func writeExportCSV[T any](buf *bytes.Buffer, columns []exportColumn[T], rows []T) {
	buf.WriteString("\uFEFF")

	record := make([]string, len(columns))
	for i, col := range columns {
		record[i] = csvSafeCell(col.Label)
	}

	writeCSVRecord(buf, record)

	for _, row := range rows {
		for i, col := range columns {
			record[i] = csvSafeCell(strings.Join(col.Values(row), "; "))
		}

		writeCSVRecord(buf, record)
	}
}

func writeCSVRecord(buf *bytes.Buffer, fields []string) {
	for i, field := range fields {
		if i > 0 {
			buf.WriteByte(',')
		}

		buf.WriteByte('"')
		buf.WriteString(strings.ReplaceAll(field, `"`, `""`))
		buf.WriteByte('"')
	}

	buf.WriteString("\r\n")
}

// csvSafeCell neutralises what a spreadsheet would read as a formula
// (OWASP, CSV injection): text starting with =, +, - or @ (also their
// full-width forms, which some spreadsheets fold), a tab or a line break.
// It puts an apostrophe, which makes the spreadsheet show the value as
// text, right before such a character at the start of the value and at
// every place where a reader that ignores the quotes starts a new cell.
// Spaces and double quotes before the formula character are skipped in
// both places: a quote in a value is written doubled, and a reader that
// ignores the quotes may drop it, so the apostrophe goes after them.
//
// Every field of the file is quoted. A spreadsheet that splits at ","
// keeps a quoted field whole, so a comma inside it never starts a cell.
// A spreadsheet whose list separator is ";" (Excel in a German locale)
// may read a comma-separated file ignoring the quotes. Such a reader has
// exactly two delimiters: ";" between cells and the line break (CR, LF)
// between rows, so text after either one can become a cell of its own.
// These are the only places the guard applies inside a value; it applies
// to every column, DNs included. A value holding ";" or a line break
// followed by a formula character is changed, a comma is never. A
// delimiter after another delimiter (the LF of CRLF, ";" then a line
// break) gets no apostrophe of its own: it only ends an empty cell.
func csvSafeCell(s string) string {
	var b strings.Builder

	cellStart := true
	for i, r := range s {
		if cellStart && r != ' ' && r != '"' && (i == 0 || !isQuoteBlindDelimiter(r)) {
			if isFormulaRune(r) {
				b.WriteByte('\'')
			}

			cellStart = false
		}

		b.WriteRune(r)

		if isQuoteBlindDelimiter(r) {
			cellStart = true
		}
	}

	return b.String()
}

// isQuoteBlindDelimiter reports whether r ends a cell for a ";" reader
// that ignores the quotes: ";" ends a cell, CR and LF end the row.
func isQuoteBlindDelimiter(r rune) bool {
	return r == ';' || r == '\r' || r == '\n'
}

// isFormulaRune reports whether a cell starting with r is read as a
// formula by a spreadsheet.
func isFormulaRune(r rune) bool {
	switch r {
	case '=', '+', '-', '@', '\t', '\r', '\n', '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20':
		return true
	}

	return false
}

// visibleGroupsOf returns a function listing the DNs of the groups an entry
// belongs to, by its memberOf values and the groups' member lists (see
// ldap_cache.MemberGroupDNs), keeping only groups in the viewer's snapshot.
// A memberOf value can name a group the viewer may not read; it is left out.
func visibleGroupsOf(dir *ldap_cache.Manager) func(dn string, memberOf []string) []string {
	groups := dir.FindGroups()
	lookup := ldap_cache.NewMemberGroupLookup(groups)

	visible := make(map[string]struct{}, len(groups))
	for i := range groups {
		visible[groups[i].DN()] = struct{}{}
	}

	return func(dn string, memberOf []string) []string {
		out := slices.DeleteFunc(lookup.GroupDNs(dn, memberOf), func(groupDN string) bool {
			_, ok := visible[groupDN]

			return !ok
		})
		slices.Sort(out)

		return out
	}
}

func userExportColumns(dir *ldap_cache.Manager) []exportColumn[ldap.User] {
	memberOf := visibleGroupsOf(dir)

	return []exportColumn[ldap.User]{
		{"Name", func(u ldap.User) []string { return []string{u.CN()} }},
		{"Username", func(u ldap.User) []string { return []string{u.SAMAccountName} }},
		{"Display name", func(u ldap.User) []string { return []string{u.DisplayName} }},
		{"Email", func(u ldap.User) []string { return []string{derefOrEmpty(u.Mail)} }},
		{"Title", func(u ldap.User) []string { return []string{u.Title} }},
		{"Department", func(u ldap.User) []string { return []string{u.Department} }},
		{"Description", func(u ldap.User) []string { return []string{u.Description} }},
		{"Enabled", func(u ldap.User) []string { return []string{yesNo(u.Enabled)} }},
		{"Last logon", func(u ldap.User) []string { return []string{exportTime(u.LastLogon)} }},
		{colMemberOf, func(u ldap.User) []string { return memberOf(u.DN(), u.Groups) }},
		{colDN, func(u ldap.User) []string { return []string{u.DN()} }},
	}
}

func groupExportColumns(dir *ldap_cache.Manager) []exportColumn[ldap.Group] {
	memberOf := visibleGroupsOf(dir)

	return []exportColumn[ldap.Group]{
		{"Name", func(g ldap.Group) []string { return []string{g.CN()} }},
		{"Description", func(g ldap.Group) []string { return []string{g.Description} }},
		// The count the list row shows. The member DNs themselves are not
		// exported: the list can name entries the viewer may not read.
		{"Members", func(g ldap.Group) []string { return []string{strconv.Itoa(len(g.Members))} }},
		{colMemberOf, func(g ldap.Group) []string { return memberOf(g.DN(), g.MemberOf) }},
		{colDN, func(g ldap.Group) []string { return []string{g.DN()} }},
	}
}

func computerExportColumns(dir *ldap_cache.Manager) []exportColumn[ldap.Computer] {
	memberOf := visibleGroupsOf(dir)

	return []exportColumn[ldap.Computer]{
		{"Name", func(cp ldap.Computer) []string { return []string{cp.CN()} }},
		{"Account name", func(cp ldap.Computer) []string { return []string{cp.SAMAccountName} }},
		{"DNS host name", func(cp ldap.Computer) []string { return []string{cp.DNSHostName} }},
		{"Operating system", func(cp ldap.Computer) []string { return []string{cp.OS} }},
		{"OS version", func(cp ldap.Computer) []string { return []string{cp.OSVersion} }},
		{"Description", func(cp ldap.Computer) []string { return []string{cp.Description} }},
		{"Enabled", func(cp ldap.Computer) []string { return []string{yesNo(cp.Enabled)} }},
		{"Last logon", func(cp ldap.Computer) []string { return []string{exportTime(cp.LastLogon)} }},
		{colMemberOf, func(cp ldap.Computer) []string { return memberOf(cp.DN(), cp.Groups) }},
		{colDN, func(cp ldap.Computer) []string { return []string{cp.DN()} }},
	}
}

func derefOrEmpty(p *string) string {
	if p == nil {
		return ""
	}

	return *p
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}

	return "no"
}

// exportTime formats a Unix-seconds timestamp as RFC 3339 in UTC, or "" for
// none.
func exportTime(unix int64) string {
	if unix <= 0 {
		return ""
	}

	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}
