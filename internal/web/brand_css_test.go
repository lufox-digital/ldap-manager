package web

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	cssDarkRoot  = `:root[data-theme="dark"]`
	cssLufoxRoot = `:root[data-brand="lufox"]`
)

var (
	reCSSComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reCSSSpace   = regexp.MustCompile(`\s+`)
	rePseudoEnd  = regexp.MustCompile(`::?(before|after)$`)
	reCorner     = regexp.MustCompile(`^border-(top|bottom)-(left|right)-radius$`)
)

type cssRule struct {
	selectors []string
	decls     [][2]string
}

// cssRules splits a stylesheet into style rules, descending into @media
// blocks and skipping other at-rules (@font-face, @keyframes, ...).
func cssRules(src string) []cssRule {
	var out []cssRule
	var walk func(s string)
	walk = func(s string) {
		for i := 0; ; {
			open := strings.IndexByte(s[i:], '{')
			if open < 0 {
				return
			}
			open += i
			sel := strings.TrimSpace(s[i:open])
			end := blockEnd(s, open)
			body := s[open+1 : end-1]
			i = end
			switch {
			case strings.HasPrefix(sel, "@media"):
				walk(body)
			case strings.HasPrefix(sel, "@"):
			default:
				out = append(out, parseCSSRule(sel, body))
			}
		}
	}
	walk(reCSSComment.ReplaceAllString(src, ""))

	return out
}

// blockEnd returns the index just past the brace that closes the block
// opened at s[open].
func blockEnd(s string, open int) int {
	depth, j := 1, open+1
	for ; j < len(s) && depth > 0; j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
		}
	}

	return j
}

// parseCSSRule splits a rule's selector list and declarations.
func parseCSSRule(sel, body string) cssRule {
	r := cssRule{}
	for _, s := range strings.Split(sel, ",") {
		if s = reCSSSpace.ReplaceAllString(strings.TrimSpace(s), " "); s != "" {
			r.selectors = append(r.selectors, s)
		}
	}
	for _, d := range strings.Split(body, ";") {
		if k, v, ok := strings.Cut(d, ":"); ok {
			r.decls = append(r.decls, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}

	return r
}

// lufoxSelector is the selector of the preset's override for an app.css
// selector: the same selector with the brand attribute on :root.
func lufoxSelector(s string) string {
	switch {
	case strings.HasPrefix(s, cssDarkRoot):
		return cssLufoxRoot + `[data-theme="dark"]` + s[len(cssDarkRoot):]
	case strings.HasPrefix(s, ":root"):
		return cssLufoxRoot + s[len(":root"):]
	default:
		return cssLufoxRoot + " " + s
	}
}

// fixedRadiusChanges reports whether the preset maps a literal radius to
// 4 px: round shapes (50%), square corners (0) and the 1 px "recent" square
// keep theirs.
func fixedRadiusChanges(v string) bool {
	return !strings.HasPrefix(v, "var(") && v != "50%" && v != "0" && v != "1px"
}

// needsLufoxOverride reports whether a declaration in app.css is one the
// Lufox preset replaces: the dark theme's monospace chrome, lowercase labels,
// prompt glyphs and caret blink, non-inset shadows, and fixed radii.
func needsLufoxOverride(r cssRule, dark bool, prop, val string) bool {
	switch {
	case prop == "box-shadow":
		return val != "none" && !strings.Contains(val, "inset")
	case prop == "animation":
		return strings.Contains(val, "caret-blink")
	case prop == "border-radius" && dark:
		return !strings.HasPrefix(val, "var(")
	case prop == "border-radius", reCorner.MatchString(prop) && !dark:
		return fixedRadiusChanges(val)
	case !dark:
		return false
	case prop == "text-transform":
		return val == "lowercase"
	case prop == "font-family", prop == "--pico-font-family":
		return strings.Contains(val, "--font-mono")
	case prop == "content":
		for _, s := range r.selectors {
			if !rePseudoEnd.MatchString(s) {
				return false
			}
		}

		return strings.HasPrefix(val, `"`) && !strings.HasPrefix(val, `""`)
	}

	return false
}

// TestBrandCSSOverridesAppCSS keeps brand.css in step with app.css: every
// app.css rule that sets something the Lufox preset replaces needs an
// override of the same property in brand.css for each of its selectors. Without it a new
// lowercase label, prompt glyph, shadow or fixed radius in app.css would
// show up in the preset unnoticed.
func TestBrandCSSOverridesAppCSS(t *testing.T) {
	app, err := os.ReadFile(filepath.Join("static", "app.css"))
	if err != nil {
		t.Fatalf("read app.css: %v", err)
	}
	brand, err := os.ReadFile(filepath.Join("static", "brand", "lufox", "brand.css"))
	if err != nil {
		t.Fatalf("read brand.css: %v", err)
	}

	have := selectorProperties(string(brand))

	checked := 0
	for _, r := range cssRules(string(app)) {
		dark := isDarkRule(r)
		for _, d := range r.decls {
			if !needsLufoxOverride(r, dark, d[0], d[1]) {
				continue
			}
			for _, s := range r.selectors {
				checked++
				if !have[lufoxSelector(s)+"|"+d[0]] {
					t.Errorf("app.css %q sets %s: %s, but brand.css has no %s rule for %q", s, d[0], d[1], d[0], lufoxSelector(s))
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no app.css rule needed an override; the parser no longer reads app.css")
	}
}

// selectorProperties keys each selector + "|" + property a stylesheet sets:
// an override counts only when it sets the same property, so a brand.css
// rule for the same selector that sets something else does not hide a
// missing one.
func selectorProperties(css string) map[string]bool {
	have := map[string]bool{}
	for _, r := range cssRules(css) {
		for _, s := range r.selectors {
			for _, d := range r.decls {
				have[s+"|"+d[0]] = true
			}
		}
	}

	return have
}

// isDarkRule reports whether any selector of r is scoped to the dark theme.
func isDarkRule(r cssRule) bool {
	for _, s := range r.selectors {
		if strings.HasPrefix(s, cssDarkRoot) {
			return true
		}
	}

	return false
}
