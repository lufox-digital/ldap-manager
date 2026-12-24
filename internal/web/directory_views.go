// internal/web/directory_views.go
package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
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
	"go.yaml.in/yaml/v3"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

const (
	// directoryViewCap is the most entries one view lists.
	directoryViewCap = 200
	// directoryViewCellCap is the most values one cell lists.
	directoryViewCellCap = 5
	// directoryViewsMax, directoryViewColumnsMax and directoryViewLabelMax
	// bound the file: the entries share the top navigation and the table the
	// page width.
	directoryViewsMax          = 12
	directoryViewColumnsMax    = 8
	directoryViewLabelMax      = 40
	directoryViewFilterMax     = 1024
	directoryViewDefaultFilter = "(objectClass=*)"
)

var (
	directoryViewIDPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	directoryViewAttrPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	// directoryFilterAttr finds the attribute names of a filter: each one
	// follows an opening parenthesis, before an operator or a matching rule.
	directoryFilterAttr = regexp.MustCompile(`\(\s*([A-Za-z0-9][A-Za-z0-9.-]*)`)

	// directoryViewIcons are the icons a view may name: the ones of the tree.
	directoryViewIcons = []string{directoryKindUser, directoryKindGroup, directoryKindComputer, directoryKindContainer}
)

// DirectoryView is one navigation entry of the operator: a name for the
// entries that match a filter below a base, shown as a table.
type DirectoryView struct {
	ID      string
	Label   string
	Icon    string
	BaseDN  string
	Filter  string
	Columns []templates.DirectoryViewColumn
}

// directoryViewFile is the YAML document: the list under directory_views and
// the map of attribute labels.
type directoryViewFile struct {
	Views           []directoryViewConfig `yaml:"directory_views"`
	AttributeLabels map[string]string     `yaml:"attribute_labels"`
}

// directoryConfig is the checked content of the file.
type directoryConfig struct {
	Views []DirectoryView
	// AttributeLabels maps a lower-case attribute name to the label the entry
	// view shows for it.
	AttributeLabels map[string]string
}

// directoryViewConfig is one entry as written in the file. The strict decoder
// refuses fields it does not know.
type directoryViewConfig struct {
	ID      string                `yaml:"id"`
	Label   string                `yaml:"label"`
	Icon    string                `yaml:"icon"`
	BaseDN  string                `yaml:"base_dn"`
	Filter  string                `yaml:"filter"`
	Columns []directoryViewColumn `yaml:"columns"`
}

// directoryViewColumn is a column written either as an attribute name or as a
// mapping with attribute and label.
type directoryViewColumn struct {
	Attribute string
	Label     string
}

func (c *directoryViewColumn) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		c.Attribute = node.Value

		return nil
	case yaml.MappingNode:
		seen := map[string]bool{}

		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]

			if seen[key.Value] {
				return fmt.Errorf("line %d: field %q is set twice", key.Line, key.Value)
			}

			seen[key.Value] = true

			// Decode resolves an alias to its text and refuses a list or a mapping.
			var target *string

			switch key.Value {
			case "attribute":
				target = &c.Attribute
			case "label":
				target = &c.Label
			default:
				return fmt.Errorf("line %d: unknown field %q (known: attribute, label)", key.Line, key.Value)
			}

			if err := value.Decode(target); err != nil {
				return fmt.Errorf("line %d: field %q must be text: %w", value.Line, key.Value, err)
			}
		}

		return nil
	default:
		return fmt.Errorf("line %d: a column is an attribute name or a mapping with attribute and label", node.Line)
	}
}

// validViewLabel reports a label of at least min and at most directoryViewLabelMax
// characters without control characters.
func validViewLabel(label string, minRunes int) bool {
	n := utf8.RuneCountInString(label)

	return n >= minRunes && n <= directoryViewLabelMax && utf8.ValidString(label) && strings.IndexFunc(label, unicode.IsControl) < 0
}

// directoryViewError names the entry and the field a file is refused for.
type directoryViewError struct {
	Entry string
	Field string
	Why   string
}

func (e *directoryViewError) Error() string {
	return fmt.Sprintf("%s, field %s: %s", e.Entry, e.Field, e.Why)
}

// loadDirectoryConfig reads and checks the file at path. baseDN is the
// directory base every view must lie in. An empty path means no views and no
// labels.
func loadDirectoryConfig(path, baseDN string) (directoryConfig, error) {
	if path == "" {
		return directoryConfig{}, nil
	}

	raw, err := os.ReadFile(path) // #nosec G304 -- path is operator configuration
	if err != nil {
		return directoryConfig{}, fmt.Errorf("directory views file: %w", err)
	}

	cfg, err := parseDirectoryConfig(raw, baseDN)
	if err != nil {
		return directoryConfig{}, fmt.Errorf("directory views file %s: %w", path, err)
	}

	return cfg, nil
}

// parseDirectoryConfig checks a document. A file may hold views, attribute
// labels or both.
func parseDirectoryConfig(raw []byte, baseDN string) (directoryConfig, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var file directoryViewFile
	if err := dec.Decode(&file); err != nil {
		return directoryConfig{}, fmt.Errorf("not a valid directory_views document: %w", err)
	}

	// The file is one document; a second one would escape the checks above.
	var next yaml.Node
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("a second YAML document follows; the file holds one")
		}

		return directoryConfig{}, fmt.Errorf("not a valid directory_views document: %w", err)
	}

	if len(file.Views) == 0 && len(file.AttributeLabels) == 0 {
		return directoryConfig{}, &directoryViewError{Entry: "the file", Field: "directory_views", Why: "lists no view and no attribute label"}
	}

	labels, err := checkAttributeLabels(file.AttributeLabels)
	if err != nil {
		return directoryConfig{}, err
	}

	views, err := checkDirectoryViews(file.Views, baseDN)
	if err != nil {
		return directoryConfig{}, err
	}

	return directoryConfig{Views: views, AttributeLabels: labels}, nil
}

// checkDirectoryViews checks the list under directory_views.
func checkDirectoryViews(list []directoryViewConfig, baseDN string) ([]DirectoryView, error) {
	if len(list) > directoryViewsMax {
		why := fmt.Sprintf("lists %d views, at most %d are allowed", len(list), directoryViewsMax)

		return nil, &directoryViewError{Entry: "the file", Field: "directory_views", Why: why}
	}

	seen := map[string]bool{}
	out := make([]DirectoryView, 0, len(list))

	for i, cfg := range list {
		entry := "entry " + strconv.Itoa(i+1)
		if cfg.ID != "" {
			entry += " (id " + strconv.Quote(cfg.ID) + ")"
		}

		view, err := checkDirectoryView(cfg, entry, baseDN)
		if err != nil {
			return nil, err
		}

		if seen[view.ID] {
			return nil, &directoryViewError{Entry: entry, Field: "id", Why: "is used by an earlier entry"}
		}

		seen[view.ID] = true

		out = append(out, view)
	}

	return out, nil
}

func checkDirectoryView(cfg directoryViewConfig, entry, baseDN string) (DirectoryView, error) {
	fail := func(field, why string) (DirectoryView, error) {
		return DirectoryView{}, &directoryViewError{Entry: entry, Field: field, Why: why}
	}

	if !directoryViewIDPattern.MatchString(cfg.ID) {
		return fail("id", "must be 1 to 32 characters of a-z, 0-9 and -, starting with a letter or digit")
	}

	label := strings.TrimSpace(cfg.Label)
	if !validViewLabel(label, 1) {
		return fail("label", fmt.Sprintf("must be 1 to %d characters without control characters", directoryViewLabelMax))
	}

	icon := cfg.Icon
	if icon == "" {
		icon = directoryKindContainer
	}

	if !slicesContains(directoryViewIcons, icon) {
		return fail("icon", "must be one of "+strings.Join(directoryViewIcons, ", "))
	}

	if err := validateEntryDN(cfg.BaseDN); err != nil {
		return fail("base_dn", err.Error())
	}

	if !dnUnderBase(cfg.BaseDN, baseDN) {
		return fail("base_dn", "must be "+baseDN+" or below it")
	}

	filter := strings.TrimSpace(cfg.Filter)
	if filter == "" {
		filter = directoryViewDefaultFilter
	}

	if err := checkDirectoryViewFilter(filter); err != nil {
		return fail("filter", err.Error())
	}

	columns, err := checkDirectoryViewColumns(cfg.Columns)
	if err != nil {
		return fail("columns", err.Error())
	}

	return DirectoryView{ID: cfg.ID, Label: label, Icon: icon, BaseDN: cfg.BaseDN, Filter: filter, Columns: columns}, nil
}

func slicesContains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}

	return false
}

// checkDirectoryViewFilter accepts a filter the directory can parse, up to
// directoryViewFilterMax characters, that names no attribute of the secret
// list. The filter is the operator's own, so this guards against a slip, not
// against the operator: a numeric OID for such an attribute is not caught.
func checkDirectoryViewFilter(filter string) error {
	if len(filter) > directoryViewFilterMax {
		return fmt.Errorf("is longer than %d characters", directoryViewFilterMax)
	}

	if strings.IndexFunc(filter, unicode.IsControl) >= 0 {
		return errors.New("contains control characters")
	}

	if _, err := goldap.CompileFilter(filter); err != nil {
		return fmt.Errorf("is not an LDAP filter: %w", err)
	}

	for _, m := range directoryFilterAttr.FindAllStringSubmatch(filter, -1) {
		if isSensitiveAttribute(m[1]) {
			return fmt.Errorf("names the secret attribute %q, which this application never shows or matches", m[1])
		}
	}

	return nil
}

func checkDirectoryViewColumns(cols []directoryViewColumn) ([]templates.DirectoryViewColumn, error) {
	if len(cols) == 0 {
		return []templates.DirectoryViewColumn{{Attribute: "cn", Label: "cn"}}, nil
	}

	if len(cols) > directoryViewColumnsMax {
		return nil, fmt.Errorf("lists %d columns, at most %d are allowed", len(cols), directoryViewColumnsMax)
	}

	seen := map[string]bool{}
	out := make([]templates.DirectoryViewColumn, 0, len(cols))

	for i, col := range cols {
		where := "column " + strconv.Itoa(i+1)

		if !directoryViewAttrPattern.MatchString(col.Attribute) {
			return nil, fmt.Errorf("%s: %q is not an attribute name (letters, digits and -, no options)", where, col.Attribute)
		}

		if isSensitiveAttribute(col.Attribute) {
			return nil, fmt.Errorf("%s: %q is a secret attribute, which this application never shows", where, col.Attribute)
		}

		key := strings.ToLower(col.Attribute)
		if seen[key] {
			return nil, fmt.Errorf("%s: %q is listed twice", where, col.Attribute)
		}

		seen[key] = true

		// A bare attribute name is its own label and keeps the attribute's
		// limit; only a label the operator wrote is held to the label limit.
		label := strings.TrimSpace(col.Label)
		if label == "" {
			label = col.Attribute
		} else if !validViewLabel(label, 0) {
			return nil, fmt.Errorf("%s: the label must be up to %d characters without control characters", where, directoryViewLabelMax)
		}

		out = append(out, templates.DirectoryViewColumn{Attribute: col.Attribute, Label: label})
	}

	return out, nil
}

// directoryViewNav lists the views for the top navigation.
func (a *App) directoryViewNav() []templates.NavView {
	nav := make([]templates.NavView, 0, len(a.directoryViews))
	for _, v := range a.directoryViews {
		nav = append(nav, templates.NavView{ID: v.ID, Label: v.Label})
	}

	return nav
}

func (a *App) directoryViewByID(id string) (DirectoryView, bool) {
	for _, v := range a.directoryViews {
		if v.ID == id {
			return v, true
		}
	}

	return DirectoryView{}, false
}

// registerDirectoryViews adds the pages of the views to r, which must already
// require a session and load the viewer snapshot (the page renders from it).
func (a *App) registerDirectoryViews(r fiber.Router) {
	r.Get("/directory/views/:id", a.handleDirectoryView)
}

// handleDirectoryView answers GET /directory/views/:id: the entries that match
// the view, read with the signed-in user's own bind like the browser's reads.
func (a *App) handleDirectoryView(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	view, ok := a.directoryViewByID(c.Params("id"))
	if !ok {
		return sendError(c, fiber.StatusNotFound, "Not a directory view", "No directory view has this name.")
	}

	vm, err := readDirectory(a, c, func(ctx context.Context, r directoryReader) (templates.DirectoryViewVM, error) {
		return runDirectoryView(ctx, r, view, a.ldapConfig.IsActiveDirectory)
	})
	if err != nil {
		return directoryFailure(c, err)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	return templates.DirectoryViewPage(vm, a.paletteContextFor(viewerDirectoryFor(c), viewerDN)).
		Render(c.Context(), c.Response().BodyWriter())
}

// directoryViewAttrs is the attribute list of a view read: the classes and the
// columns that are not on the secret list. On Active Directory a column that
// directoryRangedAttrs names is asked for with its first range only, as for the
// entry read: otherwise the library fetches every range of every row before it
// yields the row, and a view over large groups runs into the deadline.
func directoryViewAttrs(columns []templates.DirectoryViewColumn, isActiveDirectory bool) []string {
	attrs := []string{"objectClass"}

	for _, col := range columns {
		switch {
		case isSensitiveAttribute(col.Attribute):
		case isActiveDirectory && slices.ContainsFunc(directoryRangedAttrs, func(n string) bool { return strings.EqualFold(n, col.Attribute) }):
			attrs = append(attrs, col.Attribute+";range=0-"+strconv.Itoa(directoryViewCellCap))
		default:
			attrs = append(attrs, col.Attribute)
		}
	}

	return attrs
}

// runDirectoryView reads the entries of a view: up to directoryViewCap, with
// the columns the view names and nothing else but the classes.
//
// A failed range follow-up concerns one entry: the read goes on and the page
// says that it may be incomplete. Any other error before the first entry is the
// read's own: an entry the bind cannot see is Unreadable, a size limit is
// Truncated, anything else fails the read. After the first entry the rows read
// so far stay and the page says that it may be incomplete; only an error of the
// context or the connection fails the read then.
func runDirectoryView(
	ctx context.Context, r directoryReader, view DirectoryView, isActiveDirectory bool,
) (templates.DirectoryViewVM, error) {
	vm := templates.DirectoryViewVM{
		ID: view.ID, Label: view.Label, Kind: view.Icon, Base: view.BaseDN, Columns: view.Columns, Cap: directoryViewCap,
	}

	req := goldap.NewSearchRequest(
		view.BaseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, int(directoryTimeout/time.Second), false, view.Filter, directoryViewAttrs(view.Columns, isActiveDirectory), nil,
	)

	for entry, err := range r.SearchPagedIter(ctx, req, directoryPageSize) {
		if err != nil {
			done, failure := applyViewError(ctx, &vm, err)
			if failure != nil {
				return vm, fmt.Errorf("view %s: %w", view.ID, failure)
			}

			if done {
				break
			}

			continue
		}

		if len(vm.Rows) >= directoryViewCap {
			vm.Truncated = true

			break
		}

		vm.Rows = append(vm.Rows, templates.DirectoryViewRow{
			DN:    entry.DN,
			Label: directoryLabel(entry.DN),
			Kind:  directoryKind(entry.GetAttributeValues("objectClass")),
			URL:   directoryEntryURL(entry.DN),
			Cells: directoryViewCells(entry, view.Columns),
		})
	}

	sortViewRows(vm.Rows)

	return vm, nil
}

// sortViewRows orders rows by label, ignoring case, then by DN.
func sortViewRows(rows []templates.DirectoryViewRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if la, lb := strings.ToLower(a.Label), strings.ToLower(b.Label); la != lb {
			return la < lb
		}

		return a.DN < b.DN
	})
}

// applyViewError applies an error the iterator yielded. It reports whether the
// read ends, and the error that fails it, if any. An entry whose range
// follow-up failed is missing, and the read goes on. Before the first entry the
// error is the read's own; later it only marks the view incomplete, unless the
// read is gone.
func applyViewError(ctx context.Context, vm *templates.DirectoryViewVM, err error) (bool, error) {
	if _, oneEntry := errors.AsType[*ldap.AttributeRangeError](err); oneEntry {
		vm.Incomplete = true

		return false, nil
	}

	if len(vm.Rows) == 0 && !vm.Incomplete {
		if endsViewRead(vm, err) {
			return true, nil
		}

		return true, err
	}

	if readIsGone(ctx, err) {
		return true, err
	}

	vm.Incomplete = true

	return false, nil
}

// readIsGone reports an error that ends the read whatever came before: the
// context is over, or the connection is lost.
func readIsGone(ctx context.Context, err error) bool {
	// The server's own time limit is not on the list: it ends the search, and
	// the rows read before it stay.
	if resultCode(err) == int(goldap.LDAPResultTimeLimitExceeded) {
		return ctx.Err() != nil
	}

	return ctx.Err() != nil || isTimeout(err) || goldap.IsErrorWithCode(err, goldap.ErrorNetwork)
}

// endsViewRead records an error before the first entry as a state of the view:
// an entry the bind cannot see, or a size limit of the server. It reports false
// for any other error.
func endsViewRead(vm *templates.DirectoryViewVM, err error) bool {
	switch {
	case hidden(err):
		vm.Unreadable = true
		vm.Rows = nil
	case resultCode(err) == int(goldap.LDAPResultSizeLimitExceeded):
		vm.Truncated = true
	default:
		return false
	}

	return true
}

// directoryViewCells lists the display values of each column of an entry. A
// column on the secret list gets no value, whatever the file says.
func directoryViewCells(entry *goldap.Entry, columns []templates.DirectoryViewColumn) [][]templates.DirectoryViewItem {
	cells := make([][]templates.DirectoryViewItem, len(columns))

	for i, col := range columns {
		if isSensitiveAttribute(col.Attribute) {
			continue
		}

		// One cell, one limit: the values of all spellings of the attribute
		// are pooled before directoryViewValues cuts them.
		var values [][]byte

		partialCell := false

		for _, attr := range entry.Attributes {
			// The name without its options ("userCertificate;binary",
			// "cn;lang-de", "member;range=0-5") fills the column; only the
			// range option marks the values as cut.
			if name, _, _ := strings.Cut(attr.Name, ";"); strings.EqualFold(name, col.Attribute) {
				_, partial := rangedName(attr.Name)
				values = append(values, attr.ByteValues...)
				partialCell = partialCell || partial
			}
		}

		if len(values) > 0 || partialCell {
			cells[i] = directoryViewValues(values, partialCell)
		}
	}

	return cells
}

// directoryViewValues lists the first directoryViewCellCap values of one
// attribute for display and counts the rest. A partial attribute (the server
// returned a first range only) has more values than it holds, so the rest is
// "more" without a count.
func directoryViewValues(values [][]byte, partial bool) []templates.DirectoryViewItem {
	out := make([]templates.DirectoryViewItem, 0, min(len(values), directoryViewCellCap+1))

	for j, raw := range values {
		switch {
		case j >= directoryViewCellCap && partial:
			return append(out, templates.DirectoryViewItem{Text: "more", Note: true})
		case j >= directoryViewCellCap:
			return append(out, templates.DirectoryViewItem{Text: "+" + strconv.Itoa(len(values)-directoryViewCellCap) + " more", Note: true})
		case isDisplayText(raw):
			out = append(out, templates.DirectoryViewItem{Text: string(raw)})
		default:
			out = append(out, templates.DirectoryViewItem{Text: "binary, " + strconv.Itoa(len(raw)) + " bytes", Note: true})
		}
	}

	if partial && len(values) <= directoryViewCellCap {
		out = append(out, templates.DirectoryViewItem{Text: "more", Note: true})
	}

	return out
}
