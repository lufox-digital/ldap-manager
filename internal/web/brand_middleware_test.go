package web

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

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
