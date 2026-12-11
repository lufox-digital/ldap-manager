package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// TestEditResponseKeepsTheTargetsHeading pins which fragment an htmx edit
// gets back. An edit in the list page drawer (HX-Target: drawer) gets the
// drawer variant with its focusable h2; an edit on the full-page detail
// view, whose aside has no id, gets the variant that keeps the page's h1.
func TestEditResponseKeepsTheTargetsHeading(t *testing.T) {
	user := &ldap_cache.FullLDAPUser{User: ldap.User{SAMAccountName: "alice"}}
	group := &ldap_cache.FullLDAPGroup{}

	f := fiber.New()
	f.Get("/user", func(c fiber.Ctx) error {
		return userEditResponse(c, templates.UserDrawerVM{User: user}).Render(c.Context(), c.Response().BodyWriter())
	})
	f.Get("/group", func(c fiber.Ctx) error {
		return groupEditResponse(c, templates.GroupDrawerVM{Group: group}).Render(c.Context(), c.Response().BodyWriter())
	})

	for _, path := range []string{"/user", "/group"} {
		for _, tc := range []struct {
			name, target, want, notWant string
		}{
			{"list drawer", "drawer", `<h2 class="drawer__title" tabindex="-1">`, "<h1"},
			{"full page", "", `<h1 class="drawer__title">`, "<h2 class=\"drawer__title\""},
		} {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
				req.Header.Set("HX-Request", "true")
				if tc.target != "" {
					req.Header.Set("HX-Target", tc.target)
				}
				resp, err := f.Test(req)
				if err != nil {
					t.Fatalf("GET %s: %v", path, err)
				}
				defer func() { _ = resp.Body.Close() }()
				raw, _ := io.ReadAll(resp.Body)
				body := string(raw)
				if !strings.Contains(body, tc.want) {
					t.Errorf("want %q in the response", tc.want)
				}
				if strings.Contains(body, tc.notWant) {
					t.Errorf("did not want %q in the response", tc.notWant)
				}
			})
		}
	}
}
