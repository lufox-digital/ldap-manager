package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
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

// keyMemberOf and keyDN are the JSON keys of the colMemberOf and colDN
// columns. keyDN is also the "dn" line of an LDIF record. keyCN is the
// name column: LDIF keeps it, like the DN, whatever the choice, so that
// every record has an attribute.
const (
	keyMemberOf = "memberOf"
	keyDN       = "dn"
	keyCN       = "cn"
)

// exportOmittedHeader carries, on a selection export, how many of the
// selected DNs were left out because the viewer's directory snapshot holds
// no such entry of the exported type: the entry is gone, has another type,
// or the viewer may not read it.
const exportOmittedHeader = "X-Export-Omitted"

// exportSkippedHeader carries, on a selection export, how many entries
// were found but are not in the file: LDIF writes no record for an entry
// without a value in any exported attribute. CSV and JSON skip none.
const exportSkippedHeader = "X-Export-Skipped"

// exportFormat is the file format of an export, named by the extension of
// its route.
type exportFormat string

const (
	formatCSV  exportFormat = "csv"
	formatJSON exportFormat = "json"
	formatLDIF exportFormat = "ldif"
)

// exportFormats lists the formats every export route is registered for.
var exportFormats = []exportFormat{formatCSV, formatJSON, formatLDIF}

// Valid reports whether f is one of exportFormats.
func (f exportFormat) Valid() bool {
	return slices.Contains(exportFormats, f)
}

// contentType is the media type of the file, or "" for an unknown format.
func (f exportFormat) contentType() string {
	switch f {
	case formatCSV:
		return "text/csv; charset=utf-8"
	case formatJSON:
		return "application/json"
	case formatLDIF:
		return "text/x-ldif; charset=utf-8"
	default:
		return ""
	}
}

// exportColumn is one fixed column of an export. Label heads the CSV
// column, Key names the field in JSON and, for an Attr column, the LDAP
// attribute in LDIF. Values gives the entry's values; the CSV writes
// several as one cell, JSON writes a Multi column as an array. JSON, when
// set, gives the typed JSON value of a derived column (a bool, a number,
// or nil for none).
type exportColumn[T any] struct {
	Label  string
	Key    string
	Attr   bool
	Multi  bool
	Values func(T) []string
	JSON   func(T) any
}

// listExport describes the export of one list page.
type listExport[T any] struct {
	kind     string                                                     // "users": file name and log type
	filtered func(c fiber.Ctx, dir *ldap_cache.Manager) ([]T, []string) // rows of the list, names of the set filters
	search   func(T, string) bool                                       // the list's typed text filter
	byDN     func(dir *ldap_cache.Manager, dn string) (T, bool)         // selection lookup
	sort     func([]T)                                                  // row order of the list
	columns  func(dir *ldap_cache.Manager) []exportColumn[T]            // fixed columns
}

// registerExportRoutes wires the export of the three list pages, as CSV,
// JSON and LDIF. GET
// exports the rows the list shows for its query parameters plus "q", the
// typed text filter; POST exports the selected target_dn values. Neither
// writes to the directory, so read-only mode keeps them, and both read only
// the viewer's own directory snapshot. The paths sit outside /users/*,
// /groups/* and /computers/*, where every path is a detail page.
func (a *App) registerExportRoutes(protected fiber.Router) {
	for kind, handler := range map[string]func(exportFormat) fiber.Handler{
		"users":     a.handleUsersExport,
		"groups":    a.handleGroupsExport,
		"computers": a.handleComputersExport,
	} {
		for _, format := range exportFormats {
			path := "/export/" + kind + "." + string(format)
			protected.Get(path, a.requireExports, handler(format))
			protected.Post(path, a.requireExports, handler(format))
		}
	}
}

// requireExports refuses the export routes when DISABLE_EXPORT is set, the
// way requireDirectoryWrites refuses writes in read-only mode.
func (a *App) requireExports(c fiber.Ctx) error {
	if a.exportDisabled {
		return sendError(c, fiber.StatusForbidden, "Export disabled", "Export is turned off on this server.")
	}

	return c.Next()
}

func (a *App) handleUsersExport(format exportFormat) fiber.Handler {
	return func(c fiber.Ctx) error {
		return runExport(a, c, format, listExport[ldap.User]{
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
}

func (a *App) handleGroupsExport(format exportFormat) fiber.Handler {
	return func(c fiber.Ctx) error {
		return runExport(a, c, format, listExport[ldap.Group]{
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
}

func (a *App) handleComputersExport(format exportFormat) fiber.Handler {
	return func(c fiber.Ctx) error {
		return runExport(a, c, format, listExport[ldap.Computer]{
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
}

// runExport answers an export request with a file in the given format and
// writes one log line naming the viewer, the type, the format, the row
// count and the filters used, never their values.
func runExport[T any](a *App, c fiber.Ctx, format exportFormat, spec listExport[T]) error {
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

	if a.exportMax > 0 && len(rows) > a.exportMax {
		return refuseOversizedExport(c, a.exportMax, len(rows), format, viewerDN, spec.kind, filters)
	}

	columns, chosen, ok := chooseExportColumns(spec.columns(dir), exportColumnsParam(c), format)
	if !ok {
		return sendError(c, fiber.StatusBadRequest, "Unknown column",
			"The columns parameter names a column this export does not have.")
	}

	spec.sort(rows)

	var buf bytes.Buffer

	written := len(rows)

	switch format {
	case formatJSON:
		writeExportJSON(&buf, columns, rows)
	case formatLDIF:
		written = writeExportLDIF(&buf, columns, rows)
	default:
		writeExportCSV(&buf, columns, rows)
	}

	event := log.Info().Str("format", string(format))
	if chosen != nil {
		event = event.Strs("columns", chosen)
	}

	event.
		Str("user", viewerDN).
		Str("type", spec.kind).
		Int("rows", written).
		Int("omitted", omitted).
		Strs("filters", filters).
		Msg("directory export")

	if c.Method() == fiber.MethodPost {
		c.Set(exportSkippedHeader, strconv.Itoa(len(rows)-written))
	}

	c.Attachment(spec.kind + "." + string(format))
	c.Set(fiber.HeaderContentType, format.contentType())

	return c.Send(buf.Bytes())
}

// refuseOversizedExport answers an export of more entries than
// EXPORT_MAX_ENTRIES allows with 422 and logs the count. It never sends
// part of the file. 422 rather than 413: the app's 413 means the request
// body is too large, and a filter export has no body.
func refuseOversizedExport(c fiber.Ctx, maxEntries, entries int, format exportFormat,
	viewerDN, kind string, filters []string,
) error {
	log.Warn().
		Str("format", string(format)).
		Str("user", viewerDN).
		Str("type", kind).
		Int("rows", entries).
		Int("max", maxEntries).
		Strs("filters", filters).
		Msg("directory export refused: too many entries")

	return sendError(c, fiber.StatusUnprocessableEntity, "Too many entries",
		"This export holds "+strconv.Itoa(entries)+" entries; this server exports at most "+
			strconv.Itoa(maxEntries)+" at once. Narrow the filters or select fewer entries.")
}

// exportColumnsParam is the columns parameter: from the form body of a
// selection export, from the query string of a filter export.
func exportColumnsParam(c fiber.Ctx) string {
	if c.Method() == fiber.MethodPost {
		return c.FormValue("columns")
	}

	return c.Query("columns")
}

// chooseExportColumns keeps the columns whose keys the comma-separated
// param names, in the list's column order. An empty param keeps every
// column and returns no chosen keys. An LDIF export keeps the DN column
// in any case, since every record needs its "dn" line. ok is false when
// param names a key the list has no column for.
func chooseExportColumns[T any](
	all []exportColumn[T], param string, format exportFormat,
) (columns []exportColumn[T], chosen []string, ok bool) {
	if strings.TrimSpace(param) == "" {
		return all, nil, true
	}

	want := make(map[string]struct{})

	for key := range strings.SplitSeq(param, ",") {
		key = strings.TrimSpace(key)
		if !slices.ContainsFunc(all, func(col exportColumn[T]) bool { return col.Key == key }) {
			return nil, nil, false
		}

		want[key] = struct{}{}
	}

	for _, col := range all {
		if _, ok := want[col.Key]; ok {
			columns = append(columns, col)
			chosen = append(chosen, col.Key)
		} else if format == formatLDIF && (col.Key == keyDN || col.Key == keyCN) {
			columns = append(columns, col)
		}
	}

	return columns, chosen, true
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

// writeExportJSON writes the rows as a JSON array with one object per row,
// one object per line. Its keys are the column keys in column order: a
// Multi column is an array of strings, a column with a JSON function holds
// its typed value, any other column a string. The CSV formula guard does
// not apply: JSON carries the directory's values unchanged.
func writeExportJSON[T any](buf *bytes.Buffer, columns []exportColumn[T], rows []T) {
	if len(rows) == 0 {
		buf.WriteString("[]\n")

		return
	}

	buf.WriteString("[\n")

	for i, row := range rows {
		if i > 0 {
			buf.WriteString(",\n")
		}

		buf.WriteByte('{')

		for j, col := range columns {
			if j > 0 {
				buf.WriteByte(',')
			}

			writeJSONValue(buf, col.Key)
			buf.WriteByte(':')
			writeJSONValue(buf, jsonCell(col, row))
		}

		buf.WriteByte('}')
	}

	buf.WriteString("\n]\n")
}

// jsonCell is the JSON value of a column for a row: the typed value of a
// JSON function, an array for a Multi column (never null), else a string.
func jsonCell[T any](col exportColumn[T], row T) any {
	switch {
	case col.JSON != nil:
		return col.JSON(row)
	case col.Multi:
		values := col.Values(row)
		if values == nil {
			values = []string{}
		}

		return values
	default:
		return strings.Join(col.Values(row), "; ")
	}
}

// writeJSONValue writes v as JSON without escaping <, > and &, which only
// matters for JSON inside HTML. v is a string, a []string, a bool, an int
// or nil, which encoding/json cannot fail on.
func writeJSONValue(buf *bytes.Buffer, v any) {
	var b bytes.Buffer

	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	buf.Write(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
}

// writeExportLDIF writes the rows as LDIF content records (RFC 2849): a
// version line, then per row a blank line, the "dn" line and one line per
// value of each Attr column, under the column key as attribute name.
// Empty values and derived columns are left out, and so is an entry with
// no value in any exported attribute. It returns the records written.
// The file is a report of the exported attributes, not a dump of the
// entries: it holds no objectClass and no group member list.
func writeExportLDIF[T any](buf *bytes.Buffer, columns []exportColumn[T], rows []T) int {
	buf.WriteString("version: 1\n")

	var dnColumn func(T) []string

	for _, col := range columns {
		if col.Key == keyDN {
			dnColumn = col.Values
		}
	}

	var record bytes.Buffer

	written := 0

	for _, row := range rows {
		record.Reset()
		writeLDIFAttrs(&record, columns, row)

		// RFC 2849 requires at least one attribute per record. An entry
		// without a value in any exported attribute, which needs an empty
		// cn, gets no record; the caller logs the records written.
		if record.Len() == 0 {
			continue
		}

		buf.WriteByte('\n')

		if dnColumn != nil {
			writeLDIFAttrVal(buf, keyDN, strings.Join(dnColumn(row), ""))
		}

		buf.Write(record.Bytes())

		written++
	}

	return written
}

// writeLDIFAttrs writes the non-empty values of the Attr columns of a row.
func writeLDIFAttrs[T any](buf *bytes.Buffer, columns []exportColumn[T], row T) {
	for _, col := range columns {
		if !col.Attr {
			continue
		}

		for _, v := range col.Values(row) {
			if v != "" {
				writeLDIFAttrVal(buf, col.Key, v)
			}
		}
	}
}

// writeLDIFAttrVal writes one "name: value" line, or "name:: base64" when
// the value is not an RFC 2849 SAFE-STRING: it starts with a space, ":" or
// "<", or holds a byte outside printable ASCII (NUL, CR, LF, other control
// characters, DEL and every byte of a non-ASCII character). A value ending
// in a space is encoded too, as the RFC's note 8 asks. Lines are not
// folded, which the RFC allows.
func writeLDIFAttrVal(buf *bytes.Buffer, name, value string) {
	buf.WriteString(name)

	if ldifNeedsBase64(value) {
		buf.WriteString(":: ")
		buf.WriteString(base64.StdEncoding.EncodeToString([]byte(value)))
	} else {
		buf.WriteString(": ")
		buf.WriteString(value)
	}

	buf.WriteByte('\n')
}

func ldifNeedsBase64(value string) bool {
	if value == "" {
		return false
	}

	switch value[0] {
	case ' ', ':', '<':
		return true
	}

	if value[len(value)-1] == ' ' {
		return true
	}

	for i := range len(value) {
		if value[i] < 0x20 || value[i] > 0x7e {
			return true
		}
	}

	return false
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
		attrColumn("Name", "cn", func(u ldap.User) string { return u.CN() }),
		// sAMAccountName on Active Directory, uid or cn on other servers
		// (simple-ldap-go): no single attribute, so not one in LDIF.
		valueColumn("Username", "username", func(u ldap.User) string { return u.SAMAccountName }),
		attrColumn("Display name", "displayName", func(u ldap.User) string { return u.DisplayName }),
		attrColumn("Email", "mail", func(u ldap.User) string { return derefOrEmpty(u.Mail) }),
		attrColumn("Title", "title", func(u ldap.User) string { return u.Title }),
		attrColumn("Department", "department", func(u ldap.User) string { return u.Department }),
		attrColumn("Description", "description", func(u ldap.User) string { return u.Description }),
		enabledColumn(func(u ldap.User) bool { return u.Enabled }),
		lastLogonColumn(func(u ldap.User) int64 { return u.LastLogon }),
		memberOfColumn(func(u ldap.User) []string { return memberOf(u.DN(), u.Groups) }),
		dnColumn(func(u ldap.User) string { return u.DN() }),
	}
}

func groupExportColumns(dir *ldap_cache.Manager) []exportColumn[ldap.Group] {
	memberOf := visibleGroupsOf(dir)

	return []exportColumn[ldap.Group]{
		attrColumn("Name", "cn", func(g ldap.Group) string { return g.CN() }),
		attrColumn("Description", "description", func(g ldap.Group) string { return g.Description }),
		// The count the list row shows. The member DNs themselves are not
		// exported: the list can name entries the viewer may not read.
		{
			Label:  "Members",
			Key:    "memberCount",
			Values: func(g ldap.Group) []string { return []string{strconv.Itoa(len(g.Members))} },
			JSON:   func(g ldap.Group) any { return len(g.Members) },
		},
		memberOfColumn(func(g ldap.Group) []string { return memberOf(g.DN(), g.MemberOf) }),
		dnColumn(func(g ldap.Group) string { return g.DN() }),
	}
}

func computerExportColumns(dir *ldap_cache.Manager) []exportColumn[ldap.Computer] {
	memberOf := visibleGroupsOf(dir)

	return []exportColumn[ldap.Computer]{
		attrColumn("Name", "cn", func(cp ldap.Computer) string { return cp.CN() }),
		// sAMAccountName on Active Directory, cn on other servers.
		valueColumn("Account name", "accountName", func(cp ldap.Computer) string { return cp.SAMAccountName }),
		attrColumn("DNS host name", "dNSHostName", func(cp ldap.Computer) string { return cp.DNSHostName }),
		attrColumn("Operating system", "operatingSystem", func(cp ldap.Computer) string { return cp.OS }),
		attrColumn("OS version", "operatingSystemVersion", func(cp ldap.Computer) string { return cp.OSVersion }),
		attrColumn("Description", "description", func(cp ldap.Computer) string { return cp.Description }),
		enabledColumn(func(cp ldap.Computer) bool { return cp.Enabled }),
		lastLogonColumn(func(cp ldap.Computer) int64 { return cp.LastLogon }),
		memberOfColumn(func(cp ldap.Computer) []string { return memberOf(cp.DN(), cp.Groups) }),
		dnColumn(func(cp ldap.Computer) string { return cp.DN() }),
	}
}

// attrColumn is a single-valued column holding a directory attribute.
func attrColumn[T any](label, attr string, value func(T) string) exportColumn[T] {
	return exportColumn[T]{
		Label:  label,
		Key:    attr,
		Attr:   true,
		Values: func(row T) []string { return []string{value(row)} },
	}
}

// valueColumn is a single-valued column that no one LDAP attribute
// holds on every server, so LDIF leaves it out.
func valueColumn[T any](label, key string, value func(T) string) exportColumn[T] {
	return exportColumn[T]{
		Label:  label,
		Key:    key,
		Values: func(row T) []string { return []string{value(row)} },
	}
}

// enabledColumn is the derived account state: "yes" or "no", a bool in JSON.
func enabledColumn[T any](enabled func(T) bool) exportColumn[T] {
	return exportColumn[T]{
		Label:  "Enabled",
		Key:    "enabled",
		Values: func(row T) []string { return []string{yesNo(enabled(row))} },
		JSON:   func(row T) any { return enabled(row) },
	}
}

// lastLogonColumn is the derived last logon time, null in JSON for none.
func lastLogonColumn[T any](unix func(T) int64) exportColumn[T] {
	return exportColumn[T]{
		Label:  "Last logon",
		Key:    "lastLogon",
		Values: func(row T) []string { return []string{exportTime(unix(row))} },
		JSON: func(row T) any {
			if t := exportTime(unix(row)); t != "" {
				return t
			}

			return nil
		},
	}
}

// memberOfColumn lists the DNs of the visible groups an entry belongs to.
func memberOfColumn[T any](groups func(T) []string) exportColumn[T] {
	return exportColumn[T]{Label: colMemberOf, Key: keyMemberOf, Attr: true, Multi: true, Values: groups}
}

// dnColumn is the entry's DN; in LDIF it is the record's "dn" line.
func dnColumn[T any](dn func(T) string) exportColumn[T] {
	return exportColumn[T]{Label: colDN, Key: keyDN, Values: func(row T) []string { return []string{dn(row)} }}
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
