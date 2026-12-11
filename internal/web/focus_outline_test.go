package web

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestAppCSSContrastFocusOutlines pins WCAG 1.4.11 for focus indicators:
// every outline in app.css drawn with a colour token reaches 3:1 against
// both page surfaces in both themes. Specific rules override the global
// focus ring, so each one has to pick a token that is visible on its own.
func TestAppCSSContrastFocusOutlines(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("static", "app.css"))
	if err != nil {
		t.Fatalf("read app.css: %v", err)
	}
	css := string(raw)
	light := parseTokens(css, "")
	dark := parseTokens(css, "dark")
	for k, v := range light {
		if _, ok := dark[k]; !ok {
			dark[k] = v
		}
	}

	outline := regexp.MustCompile(`outline(?:-color)?:\s*[^;]*var\((--[a-z-]+)\)`)
	matches := outline.FindAllStringSubmatch(css, -1)
	if len(matches) == 0 {
		t.Fatal("no outline declarations with a colour token found; the pattern no longer matches app.css")
	}
	for _, m := range matches {
		for theme, tokens := range map[string]map[string][3]int{"light": light, "dark": dark} {
			checkOutlineContrast(t, theme, m[0], m[1], tokens)
		}
	}
}

// checkOutlineContrast reports an outline whose colour token is missing in
// a theme or reaches less than 3:1 against either page surface.
func checkOutlineContrast(t *testing.T, theme, decl, token string, tokens map[string][3]int) {
	t.Helper()
	ring, ok := tokens[token]
	if !ok {
		t.Errorf("%s: outline token %s not found: %q", theme, token, decl)
		return
	}
	for _, bg := range []string{"--bg", "--bg-subtle"} {
		if r := contrast(ring, tokens[bg]); r < 3.0 {
			t.Errorf("%s: %q on %s = %.2f:1, want >= 3:1", theme, decl, bg, r)
		}
	}
}
