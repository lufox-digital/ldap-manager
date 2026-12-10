package static

import (
	"io/fs"
	"path"
	"regexp"
	"testing"
)

// TestVendorFilesEmbedded asserts that the vendored frontend files refreshed
// by scripts/vendor.sh are embedded into the binary. Prevents silent 404s at
// runtime when the //go:embed directive omits a path.
func TestVendorFilesEmbedded(t *testing.T) {
	want := []string{
		"app.css",
		"vendor/pico.min.css",
		"vendor/htmx.min.js",
		"vendor/alpine.min.js",
	}
	for _, name := range want {
		info, err := fs.Stat(Static, name)
		if err != nil {
			t.Errorf("embedded FS missing %q: %v", name, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("embedded %q is empty", name)
		}
	}
}

// TestBrandFilesEmbedded asserts that the Lufox preset ships everything it
// references: the stylesheet, each font its @font-face rules load, the
// logos the templates link, and the licence texts.
func TestBrandFilesEmbedded(t *testing.T) {
	const dir = "brand/lufox"
	css, err := fs.ReadFile(Static, dir+"/brand.css")
	if err != nil {
		t.Fatalf("embedded FS missing brand.css: %v", err)
	}

	want := []string{
		"lufox_horizontal_schwarz-blau.svg",
		"lufox_horizontal_blau-weiss.svg",
		"lufox_kopf_blau-favicon.svg",
		"licenses/Manrope-OFL.txt",
		"licenses/IBM-Plex-Sans-OFL.txt",
		"licenses/IBM-Plex-Mono-OFL.txt",
		"licenses/Material-Symbols-Apache-2.0.txt",
	}
	urls := regexp.MustCompile(`url\("([^"]+)"\)`).FindAllStringSubmatch(string(css), -1)
	if len(urls) == 0 {
		t.Fatal("brand.css references no files; the url() pattern no longer matches")
	}
	for _, m := range urls {
		want = append(want, m[1])
	}

	for _, name := range want {
		info, err := fs.Stat(Static, path.Join(dir, name))
		if err != nil {
			t.Errorf("embedded FS missing %q: %v", name, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("embedded %q is empty", name)
		}
	}
}
