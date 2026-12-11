package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A disabled user or computer row must not fade its content with opacity
// or a filter. Either one blends every colour in the row with the page,
// the status markers included: at opacity 0.6 the recency dots, the
// padlock and the "disabled" badge fell to between 2:1 and 2.9:1 on the
// stock light page (WCAG 1.4.11 asks 3:1), and the muted texts below
// 4.5:1. The marker contrast checks in this package read the declared
// colours, so they hold only while no rule fades the row.
func TestDisabledRowsAreNotFaded(t *testing.T) {
	for _, path := range []string{
		filepath.Join("static", "app.css"),
		filepath.Join("static", "brand", "lufox", "brand.css"),
	} {
		disabledRules := checkDisabledRulesDoNotFade(t, path)

		if path == filepath.Join("static", "app.css") && disabledRules == 0 {
			t.Errorf("%s: no .list-row--disabled rule found; the disabled row needs its own look", path)
		}
	}
}

// checkDisabledRulesDoNotFade reports every .list-row--disabled rule in the
// stylesheet at path that sets opacity or filter, and returns how many
// .list-row--disabled rules it found.
func checkDisabledRulesDoNotFade(t *testing.T, path string) int {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	disabledRules := 0
	for _, r := range cssRules(string(raw)) {
		if !strings.Contains(strings.Join(r.selectors, ","), "list-row--disabled") {
			continue
		}
		disabledRules++

		for _, d := range r.decls {
			if d[0] == "opacity" || d[0] == "filter" {
				t.Errorf("%s: %s sets %s: %s", path, strings.Join(r.selectors, ", "), d[0], d[1])
			}
		}
	}

	return disabledRules
}
