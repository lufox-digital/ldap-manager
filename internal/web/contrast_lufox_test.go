package web

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	reLufoxLightBlock = regexp.MustCompile(`(?s):root\[data-brand="lufox"\]\s*\{(.*?)\}`)
	reLufoxDarkBlock  = regexp.MustCompile(`(?s):root\[data-brand="lufox"\]\[data-theme="dark"\]\s*\{(.*?)\}`)
)

// TestAppCSSContrastLufoxPreset holds the Lufox preset (UI_BRAND=lufox) to
// the same contrast pairs as the stock look. The tokens are layered the
// way the cascade applies them: app.css :root, then app.css dark (dark
// only), then the preset's light block, which has the same specificity
// as app.css's dark block but comes later, then the preset's dark block.
func TestAppCSSContrastLufoxPreset(t *testing.T) {
	app, err := os.ReadFile(filepath.Join("static", "app.css"))
	if err != nil {
		t.Fatalf("read app.css: %v", err)
	}
	brand, err := os.ReadFile(filepath.Join("static", "brand", "lufox", "brand.css"))
	if err != nil {
		t.Fatalf("read brand.css: %v", err)
	}

	lufoxLight := tokensFromBlocks(string(brand), reLufoxLightBlock)
	lufoxDark := tokensFromBlocks(string(brand), reLufoxDarkBlock)
	if len(lufoxLight) == 0 || len(lufoxDark) == 0 {
		t.Fatal("brand.css has no token blocks; the selector pattern no longer matches")
	}

	light := merge(parseTokens(string(app), ""), lufoxLight)
	dark := merge(parseTokens(string(app), ""), parseTokens(string(app), "dark"), lufoxLight, lufoxDark)

	pairs := []struct {
		fg, bg string
		min    float64
	}{
		{"--fg", "--bg", 7.0},
		{"--fg-muted", "--bg", 7.0},
		{"--fg", "--bg-subtle", 7.0},
		{"--fg-muted", "--bg-subtle", 7.0},
		{"--accent-fg", "--accent", 7.0},
		{"--accent", "--bg", 7.0},
		{"--graph-edge", "--bg", 3.0},
		{"--graph-edge-focus", "--bg", 7.0},
		{"--graph-node-border", "--bg", 7.0},
		{"--border-control", "--bg", 3.0},
		{"--border-control", "--bg-subtle", 3.0},
		{"--focus-ring", "--bg", 3.0},
		{"--focus-ring", "--bg-subtle", 3.0},
		{"--graph-node-focus-ring", "--bg", 3.0},
		// The graph canvas is --bg-subtle.
		{"--graph-node-focus-ring", "--bg-subtle", 3.0},
		// Node icons are drawn in --fg on the node fill.
		{"--fg", "--graph-node-bg-user", 7.0},
		{"--fg", "--graph-node-bg-group", 7.0},
		{"--fg", "--graph-node-bg-computer", 7.0},
		{"--fg", "--graph-node-bg-ou", 7.0},
	}
	for theme, tokens := range map[string]map[string][3]int{"light": light, "dark": dark} {
		for _, p := range pairs {
			fg, ok1 := tokens[p.fg]
			bg, ok2 := tokens[p.bg]
			if !ok1 || !ok2 {
				t.Errorf("%s: token %s or %s missing", theme, p.fg, p.bg)
				continue
			}
			if r := contrast(fg, bg); r < p.min {
				t.Errorf("%s: %s on %s = %.2f:1, want >= %.1f:1", theme, p.fg, p.bg, r, p.min)
			}
		}
	}

	// Every focus outline in app.css, drawn with the preset's tokens.
	for _, m := range regexp.MustCompile(`outline(?:-color)?:\s*[^;]*var\((--[a-z-]+)\)`).FindAllStringSubmatch(string(app), -1) {
		for theme, tokens := range map[string]map[string][3]int{"light": light, "dark": dark} {
			checkOutlineContrast(t, "lufox "+theme, m[0], m[1], tokens)
		}
	}
}

// TestLufoxPresetStatusMarkers checks the hard-coded status marker colours
// the preset sets for its light page against that page (WCAG 1.4.11, 3:1).
func TestLufoxPresetStatusMarkers(t *testing.T) {
	brand, err := os.ReadFile(filepath.Join("static", "brand", "lufox", "brand.css"))
	if err != nil {
		t.Fatalf("read brand.css: %v", err)
	}
	bg := tokensFromBlocks(string(brand), reLufoxLightBlock)["--bg"]

	for name, re := range map[string]*regexp.Regexp{
		"fresh dot":    regexp.MustCompile(`\[data-theme="light"\] \.list-row__dot\[data-recency="fresh"\] \{\s*background: (#[0-9a-fA-F]{6});`),
		"admin shield": regexp.MustCompile(`\[data-theme="light"\] \.list-row__admin \{\s*color: (#[0-9a-fA-F]{6});`),
	} {
		m := re.FindStringSubmatch(string(brand))
		if m == nil {
			t.Errorf("%s: no light-page override in brand.css", name)
			continue
		}
		rgb, _ := parseHex(m[1])
		if r := contrast(rgb, bg); r < 3.0 {
			t.Errorf("%s %s on the light page = %.2f:1, want >= 3:1", name, m[1], r)
		}
	}
}

func tokensFromBlocks(css string, re *regexp.Regexp) map[string][3]int {
	out := map[string][3]int{}
	for _, m := range re.FindAllStringSubmatch(css, -1) {
		for _, line := range strings.Split(m[1], "\n") {
			if t := reTokenLine.FindStringSubmatch(line); len(t) == 3 {
				if rgb, ok := parseHex(t[2]); ok {
					out[t[1]] = rgb
				}
			}
		}
	}

	return out
}

func merge(layers ...map[string][3]int) map[string][3]int {
	out := map[string][3]int{}
	for _, l := range layers {
		for k, v := range l {
			out[k] = v
		}
	}

	return out
}
