package templates

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/a-h/templ"

	"github.com/netresearch/ldap-manager/internal/web/static"
)

func renderBrand(t *testing.T, b Brand, c templ.Component) string {
	t.Helper()
	var buf bytes.Buffer
	if err := c.Render(WithBrand(context.Background(), b), &buf); err != nil {
		t.Fatalf("render: %v", err)
	}

	return buf.String()
}

// TestLufoxPreset checks both directions of UI_BRAND: the default keeps
// the stock look (mascot, stock icons, no footer), and the Lufox preset
// replaces exactly those parts.
func TestLufoxPreset(t *testing.T) {
	lufoxOnly := []string{
		`data-brand="lufox"`,
		`href="` + static.URL("brand/lufox/brand.css") + `"`,
		`src="` + static.URL("brand/lufox/lufox_horizontal_schwarz-blau.svg") + `"`,
		`src="` + static.URL("brand/lufox/lufox_horizontal_blau-weiss.svg") + `"`,
		`href="` + static.URL("brand/lufox/lufox_kopf_blau-favicon.svg") + `"`,
		`<footer class="brand-footer">`,
		`href="` + lufoxImprintURL + `"`,
		`href="` + lufoxPrivacyURL + `"`,
		// Server-rendered icons that v2-palette.js and v2-recents.js clone.
		`<template data-entity-icon="user">`,
		`<template data-entity-icon="group">`,
		`<template data-entity-icon="computer">`,
	}
	defaultOnly := []string{
		"login-companion",
		`href="` + static.URL("companion/avatar.css") + `"`,
		`src="` + static.URL("companion/wizard-login.js") + `"`,
	}

	login := func(b Brand) string { return renderBrand(t, b, LoginV2(nil, "v1", "tok", "", false)) }
	for _, s := range lufoxOnly {
		if !strings.Contains(login(BrandLufox), s) {
			t.Errorf("lufox login page lacks %s", s)
		}
		if strings.Contains(login(BrandDefault), s) {
			t.Errorf("default login page contains %s", s)
		}
	}
	for _, s := range defaultOnly {
		if !strings.Contains(login(BrandDefault), s) {
			t.Errorf("default login page lacks %s", s)
		}
		if strings.Contains(login(BrandLufox), s) {
			t.Errorf("lufox login page contains %s", s)
		}
	}

	// Signed-in pages: the top bar uses Material Symbols (viewBox
	// 0 -960 960 960) only with the preset, and shows the footer.
	page := func(b Brand) string { return renderBrand(t, b, FourOhFour("/x", true)) }
	const symbolBox = `viewBox="0 -960 960 960"`
	if !strings.Contains(page(BrandLufox), symbolBox) {
		t.Error("lufox top bar lacks Material Symbols icons")
	}
	// The mobile menu toggle in topnav_v2.templ, which is not an icons.templ
	// component and so is outside TestIconsFollowTheBrand.
	menuIcon := regexp.MustCompile(`(?s)topnav-secondary__summary-icon.*?</span>`)
	if m := menuIcon.FindString(page(BrandLufox)); !strings.Contains(m, symbolBox) {
		t.Errorf("lufox menu toggle lacks the Material Symbol: %.200q", m)
	}
	if m := menuIcon.FindString(page(BrandDefault)); !strings.Contains(m, `viewBox="0 0 16 16"`) {
		t.Errorf("default menu toggle lacks the stock glyph: %.200q", m)
	}
	if strings.Contains(page(BrandDefault), symbolBox) {
		t.Error("default top bar uses Material Symbols icons")
	}
	if !strings.Contains(page(BrandLufox), `<footer class="brand-footer">`) {
		t.Error("lufox page lacks the legal footer")
	}
}

// TestMaterialSymbolPaths pins that every icon name icons.templ asks
// for has path data, so a typo cannot render an empty icon.
func TestMaterialSymbolPaths(t *testing.T) {
	files, err := filepath.Glob("*.templ")
	if err != nil || len(files) == 0 {
		t.Fatalf("list templ files: %v", err)
	}
	var src []byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		src = append(src, b...)
	}
	names := regexp.MustCompile(`@materialSymbol\("([a-z_]+)"\)`).FindAllStringSubmatch(string(src), -1)
	if len(names) == 0 {
		t.Fatal("no template uses Material Symbols; the pattern no longer matches")
	}
	for _, m := range names {
		d := materialSymbolPaths[m[1]]
		if !strings.ContainsAny(d[:min(1, len(d))], "Mm") || len(d) < 20 {
			t.Errorf("materialSymbolPaths[%q] = %.20q, want SVG path data", m[1], d)
		}
	}
}

// TestIconsFollowTheBrand checks each icon that has a Lufox variant in both
// directions: Material Symbols (viewBox 0 -960 960 960) with the preset, the
// stock glyph without it. The list must name every icon in icons.templ that
// branches on the brand, so a new one cannot be left out.
func TestIconsFollowTheBrand(t *testing.T) {
	icons := map[string]templ.Component{
		"iconUser": iconUser(), "iconGroup": iconGroup(), "iconComputer": iconComputer(),
		"iconServer": iconServer(), "iconStarFilled": iconStarFilled(), "iconStarOutline": iconStarOutline(),
		"iconSearch": iconSearch(), "iconTheme": iconTheme(), "iconDensity": iconDensity(),
		"iconLogout": iconLogout(), "iconPlus": iconPlus(), "iconCheck": iconCheck(),
		"iconArrowLeft": iconArrowLeft(), "iconArrowRight": iconArrowRight(), "iconList": iconList(),
		"iconOpenExternal": iconOpenExternal(), "iconLock": iconLock(), "iconShield": iconShield(),
		"iconGraph": iconGraph(),
	}

	src, err := os.ReadFile("icons.templ")
	if err != nil {
		t.Fatalf("read icons.templ: %v", err)
	}
	starts := regexp.MustCompile(`(?m)^templ (\w+)\(`).FindAllStringSubmatchIndex(string(src), -1)
	branching := 0
	for i, m := range starts {
		end := len(src)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		name := string(src[m[2]:m[3]])
		if !strings.Contains(string(src[m[0]:end]), "isLufox(ctx)") {
			continue
		}
		branching++
		if _, ok := icons[name]; !ok {
			t.Errorf("%s branches on the brand but is not in this test's list", name)
		}
	}
	if branching != len(icons) {
		t.Errorf("icons.templ has %d icons that branch on the brand, the list has %d", branching, len(icons))
	}

	const symbolBox = `viewBox="0 -960 960 960"`
	for name, c := range icons {
		if !strings.Contains(renderBrand(t, BrandLufox, c), symbolBox) {
			t.Errorf("%s: no Material Symbol with the preset", name)
		}
		if strings.Contains(renderBrand(t, BrandDefault, c), symbolBox) {
			t.Errorf("%s: Material Symbol without the preset", name)
		}
	}
}
