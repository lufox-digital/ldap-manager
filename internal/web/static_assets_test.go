package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
)

// versionedAsset matches the URL of an embedded file that carries the content
// hash of the embedded files.
var versionedAsset = regexp.MustCompile(`^/static/v/[0-9a-f]{16}/.+`)

// assetRefPatterns find what a page, a stylesheet, a script or the web
// manifest loads: attributes, url(), module imports, URLs built from the
// address of a module, and the icons of the manifest.
var assetRefPatterns = map[string][]*regexp.Regexp{
	"text/html": {regexp.MustCompile(`(?:src|href)="(/static/[^"]+)"`)},
	"text/css":  {regexp.MustCompile(`url\("([^":]+)"\)`)},
	"text/javascript": {
		regexp.MustCompile(`(?m)^\s*(?:import|export)\b[^;]*?['"](\.{0,2}/[^'"]+)['"]`),
		regexp.MustCompile(`import\(\s*['"](\.{0,2}/[^'"]+)['"]`),
		regexp.MustCompile(`new URL\(\s*['"]([^'"]+)['"]\s*,\s*import\.meta\.url`),
	},
	"application/manifest+json": {regexp.MustCompile(`"src":\s*"([^"]+)"`)},
}

func getAsset(t *testing.T, app *App, target string, header http.Header) (*http.Response, string) {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	for name, values := range header {
		req.Header[name] = values
	}

	resp, err := app.fiber.Test(req)
	require.NoError(t, err, target)

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, target)

	return resp, string(body)
}

// assetRefs lists the URLs that the document at base loads.
func assetRefs(t *testing.T, base, contentType, body string) []string {
	t.Helper()

	baseURL, err := url.Parse(base)
	require.NoError(t, err)

	if strings.HasSuffix(base, ".webmanifest") {
		contentType = "application/manifest+json"
	}

	kind, _, _ := strings.Cut(contentType, ";")

	var refs []string

	for _, pattern := range assetRefPatterns[kind] {
		for _, match := range pattern.FindAllStringSubmatch(body, -1) {
			ref, err := baseURL.Parse(match[1])
			require.NoError(t, err)

			refs = append(refs, ref.Path)
		}
	}

	return refs
}

// loadedAssets lists the files that page loads, directly or through another
// file, and checks the URL and the cache header of each.
func loadedAssets(t *testing.T, app *App, page string) []string {
	t.Helper()

	resp, body := getAsset(t, app, page, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	queue := assetRefs(t, page, resp.Header.Get("Content-Type"), body)
	require.NotEmpty(t, queue)

	seen := map[string]bool{}

	for len(queue) > 0 {
		ref := queue[0]
		queue = queue[1:]

		if seen[ref] {
			continue
		}

		seen[ref] = true

		if !assert.Regexp(t, versionedAsset, ref) {
			continue
		}

		resp, body := getAsset(t, app, ref, nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, ref)
		assert.Equal(t, "public, max-age=31536000, immutable", resp.Header.Get("Cache-Control"), ref)

		queue = append(queue, assetRefs(t, ref, resp.Header.Get("Content-Type"), body)...)
	}

	paths := make([]string, 0, len(seen))
	for ref := range seen {
		paths = append(paths, ref)
	}

	return paths
}

// Everything the sign-in page loads, directly or through a stylesheet, a
// module import or the web manifest, has the content hash in its URL and may
// be kept for good. A single reference without the hash would mix the files of
// two releases in one page.
func TestStaticAssets_EveryReferenceIsVersioned(t *testing.T) {
	// The files that are reached only through another file.
	indirect := map[string][]string{
		options.UIBrandDefault: {
			"companion/login-companion.js", "companion/gopher-rigs.js", "companion/animation-random.js",
			"companion/vendor/three.module.js", "companion/vendor/three.core.js", "android-chrome-512x512.png",
		},
		options.UIBrandLufox: {"brand/lufox/fonts/manrope-latin-wght-normal.woff2", "android-chrome-512x512.png"},
	}

	for brand, wantIndirect := range indirect {
		t.Run(brand, func(t *testing.T) {
			app, _ := newAppForCoverage(t, func(o *options.Opts) { o.UIBrand = brand })

			all := strings.Join(loadedAssets(t, app, "/login"), "\n")
			for _, name := range wantIndirect {
				assert.Contains(t, all, "/"+name, "the walk must reach the files behind an import, a url() and the manifest")
			}
		})
	}
}

// A template names an embedded file through static.URL, never by its plain
// path, on the pages behind the sign-in as well.
func TestStaticAssets_TemplatesUseTheVersionedURL(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("templates", "*.templ"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	plain := regexp.MustCompile(`["'\x60]/static/`)

	for _, name := range files {
		source, err := os.ReadFile(name) //nolint:gosec // a fixed pattern below this package
		require.NoError(t, err)

		assert.False(t, plain.Match(source), "%s names a file by its plain path: use static.URL", name)
	}
}

// The plain URL and the URL of another release keep working, and the browser
// asks again each time: their content changes with the release.
func TestStaticAssets_OtherURLsAreRevalidated(t *testing.T) {
	app, _ := newAppForCoverage(t)

	for _, target := range []string{
		"/static/app.css", "/static/js/v2-directory.js", "/static/v/0123456789abcdef/app.css",
	} {
		t.Run(target, func(t *testing.T) {
			resp, body := getAsset(t, app, target, nil)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.NotEmpty(t, body)
			assert.Equal(t, "public, no-cache", resp.Header.Get("Cache-Control"))

			etag := resp.Header.Get("ETag")
			require.NotEmpty(t, etag)

			resp, body = getAsset(t, app, target, http.Header{"If-None-Match": {etag}})
			assert.Equal(t, http.StatusNotModified, resp.StatusCode)
			assert.Empty(t, body)
			assert.Equal(t, "public, no-cache", resp.Header.Get("Cache-Control"))

			resp, body = getAsset(t, app, target, http.Header{"If-None-Match": {`W/"0123456789abcdef"`}})
			assert.Equal(t, http.StatusOK, resp.StatusCode, "the file of another release is not current")
			assert.NotEmpty(t, body)
		})
	}
}

// The embedded files have no modification time, so a date says nothing about
// whether the copy of a browser is current.
func TestStaticAssets_ADateNeverConfirmsACopy(t *testing.T) {
	app, _ := newAppForCoverage(t)

	resp, _ := getAsset(t, app, "/static/app.css", nil)
	assert.Empty(t, resp.Header.Get("Last-Modified"))

	for _, date := range []string{"Mon, 01 Jan 0001 00:00:00 GMT", "Tue, 01 Dec 2026 00:00:00 GMT"} {
		resp, body := getAsset(t, app, "/static/app.css", http.Header{"If-Modified-Since": {date}})
		assert.Equal(t, http.StatusOK, resp.StatusCode, date)
		assert.NotEmpty(t, body, date)
	}
}

// A name that no embedded file has gets no caching headers, so a later release
// can add the file.
func TestStaticAssets_UnknownFileIsNotCached(t *testing.T) {
	app, _ := newAppForCoverage(t)

	for _, target := range []string{"/static/none.css", "/static/v/0123456789abcdef/none.css", "/static/v/0123456789abcdef"} {
		resp, _ := getAsset(t, app, target, nil)
		assert.NotEqual(t, http.StatusOK, resp.StatusCode, target)
		assert.Empty(t, resp.Header.Get("ETag"), target)
		assert.NotContains(t, resp.Header.Get("Cache-Control"), "max-age", target)
	}
}
