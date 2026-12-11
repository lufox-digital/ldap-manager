package web

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

	// Every focus outline in app.css and brand.css, drawn with the preset's tokens.
	for _, m := range regexp.MustCompile(`outline(?:-color)?:\s*[^;]*var\((--[a-z-]+)\)`).FindAllStringSubmatch(string(app)+string(brand), -1) {
		for theme, tokens := range map[string]map[string][3]int{"light": light, "dark": dark} {
			checkOutlineContrast(t, "lufox "+theme, m[0], m[1], tokens)
		}
	}
}

// TestLufoxPresetStatusMarkers checks the hard-coded status marker colours
// the preset sets for its light page against that page (WCAG 1.4.11, 3:1).
func TestLufoxPresetStatusMarkers(t *testing.T) {
	app, err := os.ReadFile(filepath.Join("static", "app.css"))
	if err != nil {
		t.Fatalf("read app.css: %v", err)
	}
	brand, err := os.ReadFile(filepath.Join("static", "brand", "lufox", "brand.css"))
	if err != nil {
		t.Fatalf("read brand.css: %v", err)
	}
	light := tokensFromBlocks(string(brand), reLufoxLightBlock)
	bg := light["--bg"]

	// Dark theme: the markers on a hovered or focused row, whose tint app.css
	// sets as color-mix(in oklab, var(--accent) N%, var(--bg-subtle)).
	dark := merge(parseTokens(string(app), ""), parseTokens(string(app), "dark"), light,
		tokensFromBlocks(string(brand), reLufoxDarkBlock))
	hover := darkRowHover(t, string(app), dark)
	// Each marker: the preset's dark override if brand.css has one, else the
	// stock colour in app.css.
	for name, res := range map[string][2]*regexp.Regexp{
		"recent square": {
			regexp.MustCompile(`\[data-theme="dark"\] \.list-row__dot\[data-recency="recent"\] \{\s*background: (#[0-9a-fA-F]{6});`),
			regexp.MustCompile(`(?m)^\.list-row__dot\[data-recency="recent"\]\s*\{ background: (#[0-9a-fA-F]{6});`),
		},
		"fresh dot": {
			regexp.MustCompile(`\[data-theme="dark"\] \.list-row__dot\[data-recency="fresh"\] \{\s*background: (#[0-9a-fA-F]{6});`),
			regexp.MustCompile(`(?m)^\.list-row__dot\[data-recency="fresh"\]\s*\{ background: (#[0-9a-fA-F]{6});`),
		},
		"admin shield": {
			regexp.MustCompile(`\[data-theme="dark"\] \.list-row__admin \{\s*color: (#[0-9a-fA-F]{6});`),
			regexp.MustCompile(`(?s)\n\.list-row__admin \{[^}]*?[;{]\s*color: (#[0-9a-fA-F]{6});`),
		},
	} {
		m := res[0].FindStringSubmatch(string(brand))
		if m == nil {
			m = res[1].FindStringSubmatch(string(app))
		}
		if m == nil {
			t.Errorf("%s: colour not found in brand.css or app.css", name)
			continue
		}
		rgb, _ := parseHex(m[1])
		if r := contrast(rgb, hover); r < 3.0 {
			t.Errorf("%s %s on a hovered dark row = %.2f:1, want >= 3:1", name, m[1], r)
		}
	}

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

// darkRowHover computes the dark theme's hovered list row colour from the
// app.css rule that sets it, color-mix(in oklab, var(A) N%, var(B)), with the
// given tokens.
func darkRowHover(t *testing.T, app string, tokens map[string][3]int) [3]int {
	t.Helper()
	m := regexp.MustCompile(`:root\[data-theme="dark"\] \.list-row__link:hover,[^{]*\{\s*background: color-mix\(in oklab, var\((--[a-z-]+)\) (\d+)%, var\((--[a-z-]+)\)\);`).FindStringSubmatch(app)
	if m == nil {
		t.Fatal("app.css: dark row hover rule not found; the pattern no longer matches")
	}
	pct, _ := strconv.Atoi(m[2])
	a, okA := tokens[m[1]]
	b, okB := tokens[m[3]]
	if !okA || !okB {
		t.Fatalf("dark row hover: token %s or %s has no value", m[1], m[3])
	}

	return mixOKLab(a, b, float64(pct)/100)
}

// TestOKLabRoundTrip pins the OKLab matrices: a colour converted there and
// back must come out unchanged.
func TestOKLabRoundTrip(t *testing.T) {
	for _, c := range [][3]int{{255, 255, 255}, {0, 0, 0}, {37, 99, 235}, {31, 34, 40}, {217, 119, 6}} {
		if got := fromOKLab(toOKLab(c)); got != c {
			t.Errorf("round trip of %v = %v", c, got)
		}
	}
	// A fixed reference value pins the coefficients themselves: sRGB red
	// is (0.62796, 0.22486, 0.12585) in Ottosson's definition.
	want := [3]float64{0.62796, 0.22486, 0.12585}
	for i, v := range toOKLab([3]int{255, 0, 0}) {
		if math.Abs(v-want[i]) > 1e-4 {
			t.Errorf("toOKLab(red)[%d] = %.5f, want %.5f", i, v, want[i])
		}
	}
}

// mixOKLab mixes share of a into b in the OKLab space, as CSS
// color-mix(in oklab, a share, b) does, and returns sRGB 0-255.
func mixOKLab(a, b [3]int, share float64) [3]int {
	la, lb := toOKLab(a), toOKLab(b)
	var m [3]float64
	for i := range m {
		m[i] = la[i]*share + lb[i]*(1-share)
	}

	return fromOKLab(m)
}

func srgbToLinear(c int) float64 {
	v := float64(c) / 255
	if v <= 0.04045 {
		return v / 12.92
	}

	return math.Pow((v+0.055)/1.055, 2.4)
}

func linearToSRGB(v float64) int {
	if v <= 0.0031308 {
		v *= 12.92
	} else {
		v = 1.055*math.Pow(v, 1/2.4) - 0.055
	}

	return int(math.Round(math.Max(0, math.Min(1, v)) * 255))
}

// toOKLab and fromOKLab use the matrices from Björn Ottosson's OKLab
// definition (https://bottosson.github.io/posts/oklab/).
func toOKLab(c [3]int) [3]float64 {
	r, g, b := srgbToLinear(c[0]), srgbToLinear(c[1]), srgbToLinear(c[2])
	l := math.Cbrt(0.4122214708*r + 0.5363325363*g + 0.0514459929*b)
	m := math.Cbrt(0.2119034982*r + 0.6806995451*g + 0.1073969566*b)
	s := math.Cbrt(0.0883024619*r + 0.2817188376*g + 0.6299787005*b)

	return [3]float64{
		0.2104542553*l + 0.7936177850*m - 0.0040720468*s,
		1.9779984951*l - 2.4285922050*m + 0.4505937099*s,
		0.0259040371*l + 0.7827717662*m - 0.8086757660*s,
	}
}

func fromOKLab(c [3]float64) [3]int {
	l := c[0] + 0.3963377774*c[1] + 0.2158037573*c[2]
	m := c[0] - 0.1055613458*c[1] - 0.0638541728*c[2]
	s := c[0] - 0.0894841775*c[1] - 1.2914855480*c[2]
	l, m, s = l*l*l, m*m*m, s*s*s

	return [3]int{
		linearToSRGB(4.0767416621*l - 3.3077115913*m + 0.2309699292*s),
		linearToSRGB(-1.2684380046*l + 2.6097574011*m - 0.3413193965*s),
		linearToSRGB(-0.0041960863*l - 0.7034186147*m + 1.7076147010*s),
	}
}
