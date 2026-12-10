package templates

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/a-h/templ"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

func renderA11y(t *testing.T, c templ.Component) string {
	t.Helper()
	var buf bytes.Buffer
	if err := c.Render(context.Background(), &buf); err != nil {
		t.Fatalf("render: %v", err)
	}
	return buf.String()
}

// rowDotHidden matches a list row's recency dot (the one with a title, unlike
// the legend dots) that is hidden from assistive technology.
var rowDotHidden = regexp.MustCompile(`<span class="list-row__dot"[^>]*title="[^"]*"[^>]*aria-hidden="true"`)

// TestTopnavAccessibleNames pins the fix for WCAG 2.5.3 (Label in Name):
// the logo link and the search button take their accessible names from
// their visible text, so neither carries an aria-label that hides it.
func TestTopnavAccessibleNames(t *testing.T) {
	html := renderA11y(t, HomeV2(HomeVM{UserCN: "Admin"}))

	for _, banned := range []string{`aria-label="Home"`, `aria-label="Open command palette"`} {
		if strings.Contains(html, banned) {
			t.Errorf("found %s; the visible text must be the accessible name", banned)
		}
	}
	if !strings.Contains(html, `<a class="topnav__logo" href="/">LDAP Manager</a>`) {
		t.Error("topnav logo link missing or changed")
	}
	// The shortcut hint is decoration for sighted users; the button exposes
	// the shortcut through aria-keyshortcuts instead.
	if got := strings.Count(html, `aria-keyshortcuts="Control+K Meta+K"`); got != 2 {
		t.Errorf("aria-keyshortcuts on %d buttons, want 2 (topnav and home search)", got)
	}
	if got := strings.Count(html, `<kbd aria-hidden="true" data-shortcut-hint>Ctrl K</kbd>`); got != 2 {
		t.Errorf("hidden shortcut hints = %d, want 2", got)
	}
	if strings.Contains(html, "⌘K") {
		t.Error("server-rendered hint must be platform-neutral (Ctrl K); v2-palette.js swaps in ⌘K on Apple platforms")
	}
}

// TestBaseDisablesHtmxIndicatorStyles pins the fix for the CSP error on
// every page: htmx's injected indicator <style> is switched off.
func TestBaseDisablesHtmxIndicatorStyles(t *testing.T) {
	html := renderA11y(t, HomeV2(HomeVM{UserCN: "Admin"}))
	if !strings.Contains(html, `<meta name="htmx-config" content='{"includeIndicatorStyles":false}'>`) {
		t.Error("htmx-config meta with includeIndicatorStyles=false missing from <head>")
	}
}

// TestPaletteComboboxMarkup pins the ARIA combobox pattern of the command
// palette: the input controls the listbox, and the status message lives
// outside the listbox so the listbox holds only options and groups.
func TestPaletteComboboxMarkup(t *testing.T) {
	html := renderA11y(t, paletteV2())

	for _, want := range []string{
		`role="combobox"`,
		`aria-controls="cmd-palette-results"`,
		`aria-expanded="false"`,
		`aria-autocomplete="list"`,
		`<ul id="cmd-palette-results" class="palette__results" role="listbox"`,
		`<p class="palette__empty" role="status" data-palette-status></p>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("palette markup lacks %s", want)
		}
	}
	listbox := regexp.MustCompile(`(?s)role="listbox"[^>]*>(.*?)</ul>`).FindStringSubmatch(html)
	if listbox == nil || strings.TrimSpace(listbox[1]) != "" {
		t.Errorf("listbox must render empty (JS fills it with options), got %q", listbox)
	}
}

// TestDetailHeadingLevels pins the heading level of the entry name: h1 on
// the full-page detail view (the page's main heading), h2 inside the list
// page's drawer, focusable by script so the drawer can take focus.
func TestDetailHeadingLevels(t *testing.T) {
	user := &ldap_cache.FullLDAPUser{User: ldap.User{SAMAccountName: "bob"}}
	vm := UserDrawerVM{User: user}

	full := renderA11y(t, UserFullV2(vm, nil))
	if !strings.Contains(full, `<h1 class="drawer__title">`) {
		t.Error("full-page user detail must render the name as h1")
	}

	drawer := renderA11y(t, UserDrawerFragment(vm))
	if !strings.Contains(drawer, `<h2 class="drawer__title" tabindex="-1">`) {
		t.Error("drawer must render the name as a focusable h2")
	}
	if strings.Contains(drawer, "<h1") {
		t.Error("drawer fragment must not contain an h1")
	}
}

// TestDrawerAsideIsNotLiveRegion pins the removal of aria-live from the
// list pages' drawer: a live region there reads the whole panel aloud on
// every swap; focus moves to the drawer heading instead.
func TestDrawerAsideIsNotLiveRegion(t *testing.T) {
	pages := map[string]templ.Component{
		"users":     UsersListV2(nil, false, "", "", "", "", nil, nil, nil, nil, "list", ""),
		"groups":    GroupsListV2(nil, "", "", "", nil, nil, nil, "list", ""),
		"computers": ComputersListV2(nil, "", nil, nil, nil, "list", ""),
	}
	for name, c := range pages {
		html := renderA11y(t, c)
		if !strings.Contains(html, `<aside class="drawer" id="drawer" aria-label="Detail">`) {
			t.Errorf("%s: drawer aside missing or still carries extra attributes", name)
		}
	}
}

// TestRecencyHasTextEquivalent pins WCAG 1.4.1 for the last-logon dot:
// every level has words, the row carries them as sr-only text, and the
// list page shows a legend.
func TestRecencyHasTextEquivalent(t *testing.T) {
	seen := map[string]bool{}
	for _, level := range []string{"fresh", "recent", "stale", "old", "never"} {
		label := recencyLabel(level)
		if label == "" || seen[label] {
			t.Errorf("recencyLabel(%q) = %q, want a distinct non-empty label", level, label)
		}
		seen[label] = true
		if recencyLegendText(level) == "" {
			t.Errorf("recencyLegendText(%q) is empty", level)
		}
	}

	u := ldap.User{SAMAccountName: "bob"}
	html := renderA11y(t, UsersListV2([]ldap.User{u}, false, "", "", "", "", nil, nil, nil, nil, "list", ""))
	if !strings.Contains(html, `<span class="sr-only">, Never logged in</span>`) {
		t.Error("user row lacks the sr-only recency text")
	}
	if !rowDotHidden.MatchString(html) {
		t.Error("user row dot is not aria-hidden, so its title repeats the sr-only text")
	}
	if !strings.Contains(html, `<ul class="recency-legend" aria-label="Last logon legend">`) {
		t.Error("users list lacks the recency legend")
	}

	cp := ldap.Computer{SAMAccountName: "ws01$"}
	html = renderA11y(t, ComputersListV2([]ldap.Computer{cp}, "", nil, nil, nil, "list", ""))
	if !strings.Contains(html, `<span class="sr-only">, Never logged in</span>`) {
		t.Error("computer row lacks the sr-only recency text")
	}
	if !rowDotHidden.MatchString(html) {
		t.Error("computer row dot is not aria-hidden, so its title repeats the sr-only text")
	}
	if !strings.Contains(html, `<ul class="recency-legend" aria-label="Last logon legend">`) {
		t.Error("computers list lacks the recency legend")
	}
}
