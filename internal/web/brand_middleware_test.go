package web

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	"github.com/netresearch/ldap-manager/internal/options"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// TestCreateFiberApp_AppliesUIBrand checks that the app the server builds
// passes Opts.UIBrand to the templates, so --ui-brand reaches the pages.
func TestCreateFiberApp_AppliesUIBrand(t *testing.T) {
	for _, tc := range []struct {
		brand     string
		wantLufox bool
	}{
		{options.UIBrandLufox, true},
		{options.UIBrandDefault, false},
	} {
		f := createFiberApp(&options.Opts{TrustedProxies: options.DefaultTrustedProxies, UIBrand: tc.brand})
		f.Get("/x", func(c fiber.Ctx) error {
			c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

			return templates.FourOhFour("/x", false).Render(c.Context(), c.Response().BodyWriter())
		})

		resp, err := f.Test(httptest.NewRequest("GET", "/x", nil))
		if err != nil {
			t.Fatalf("%q: request: %v", tc.brand, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if got := strings.Contains(string(body), `data-brand="lufox"`); got != tc.wantLufox {
			t.Errorf("UIBrand %q: data-brand=\"lufox\" present = %v, want %v", tc.brand, got, tc.wantLufox)
		}
	}
}

// TestBrandMiddleware checks that the operator's brand reaches the
// templates through the request context, in both directions.
func TestBrandMiddleware(t *testing.T) {
	for _, tc := range []struct {
		brand     templates.Brand
		wantLufox bool
	}{
		{templates.BrandDefault, false},
		{templates.BrandLufox, true},
		{"", false},
	} {
		f := fiber.New()
		f.Use(brandMiddleware(tc.brand))
		f.Get("/x", func(c fiber.Ctx) error {
			c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

			return templates.FourOhFour("/x", false).Render(c.Context(), c.Response().BodyWriter())
		})

		resp, err := f.Test(httptest.NewRequest("GET", "/x", nil))
		if err != nil {
			t.Fatalf("%q: request: %v", tc.brand, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		got := strings.Contains(string(body), `data-brand="lufox"`)
		if got != tc.wantLufox {
			t.Errorf("brand %q: data-brand=\"lufox\" present = %v, want %v", tc.brand, got, tc.wantLufox)
		}
	}
}
