package web

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// iconSourcesFromStatic returns the icon URLs that site.webmanifest and
// browserconfig.xml name. A browser resolves them against the address of the
// file that names them.
func iconSourcesFromStatic(t *testing.T) []string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("static", "site.webmanifest"))
	if err != nil {
		t.Fatalf("read site.webmanifest: %v", err)
	}

	var manifest struct {
		Icons []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse site.webmanifest: %v", err)
	}

	raw, err = os.ReadFile(filepath.Join("static", "browserconfig.xml"))
	if err != nil {
		t.Fatalf("read browserconfig.xml: %v", err)
	}

	var config struct {
		Logos []struct {
			Src string `xml:"src,attr"`
		} `xml:"msapplication>tile>square150x150logo"`
	}
	if err := xml.Unmarshal(raw, &config); err != nil {
		t.Fatalf("parse browserconfig.xml: %v", err)
	}

	srcs := make([]string, 0, len(manifest.Icons)+len(config.Logos))
	for _, icon := range manifest.Icons {
		srcs = append(srcs, resolveAgainst(t, "/static/site.webmanifest", icon.Src))
	}
	for _, logo := range config.Logos {
		srcs = append(srcs, resolveAgainst(t, "/static/browserconfig.xml", logo.Src))
	}

	if len(srcs) < 3 {
		t.Fatalf("found %d icon sources, want the two manifest icons and the tile logo", len(srcs))
	}

	return srcs
}

func resolveAgainst(t *testing.T, base, ref string) string {
	t.Helper()

	baseURL, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse %s: %v", base, err)
	}

	target, err := baseURL.Parse(ref)
	if err != nil {
		t.Fatalf("parse %s: %v", ref, err)
	}

	return target.Path
}

// Every icon the web manifest and browserconfig.xml name must be served,
// to a visitor who is not signed in too: browsers fetch these without the
// session. The files live under /static, so a root path ends at the login
// redirect or a 404.
func TestManifestIconsAreServed(t *testing.T) {
	srcs := iconSourcesFromStatic(t)

	app, _ := newAppForCoverage(t)

	for _, src := range srcs {
		t.Run(src, func(t *testing.T) {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, src, nil)

			resp, err := app.fiber.Test(req)
			if err != nil {
				t.Fatalf("GET %s: %v", src, err)
			}
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s: status %d, want 200", src, resp.StatusCode)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "image/png" {
				t.Errorf("GET %s: Content-Type %q, want image/png", src, ct)
			}
		})
	}
}
