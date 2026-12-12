package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// Each membership bulk handler answers a request without targets with a 303
// back to its list page; a same-origin Referer keeps its path and query
// string, panel included.
func TestBulkMembershipHandlers_RedirectKeepsListAndQuery(t *testing.T) {
	tests := []struct {
		name, target string
		form         url.Values
		referer      string
		want         string
	}{
		{
			name:   "add-to-group without Referer",
			target: "/users/bulk?action=add-to-group",
			form:   url.Values{"group_dn": {"cn=staff,ou=groups,dc=test"}},
			want:   "/users",
		},
		{
			name:    "add-to-group",
			target:  "/users/bulk?action=add-to-group",
			form:    url.Values{"group_dn": {"cn=staff,ou=groups,dc=test"}},
			referer: "http://example.com/users?q=smith&panel=uid%3Djdoe",
			want:    "/users?panel=uid%3Djdoe&q=smith",
		},
		{
			name:    "remove-from-group",
			target:  "/users/bulk?action=remove-from-group",
			form:    url.Values{"group_dn": {"cn=staff,ou=groups,dc=test"}},
			referer: "http://example.com/users?q=smith&panel=uid%3Djdoe",
			want:    "/users?panel=uid%3Djdoe&q=smith",
		},
		{
			name:    "add-members",
			target:  "/groups/bulk?action=add-members",
			form:    url.Values{"user_dn": {"uid=jdoe,ou=people,dc=test"}},
			referer: "http://example.com/groups?q=dev&panel=cn%3Ddevelopers",
			want:    "/groups?panel=cn%3Ddevelopers&q=dev",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if loc := bulkRedirectLocation(t, tt.target, tt.form, tt.referer); loc != tt.want {
				t.Errorf("Location = %q, want %q", loc, tt.want)
			}
		})
	}
}

// bulkRedirectLocation posts form to target as an authenticated user, with
// referer as the Referer when set, and returns the 303's Location header.
func bulkRedirectLocation(t *testing.T, target string, form url.Values, referer string) string {
	t.Helper()

	app, store := setupFullTestApp(t)
	cookies := createAuthSession(t, app, store)

	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if referer != "" {
		req.Header.Set("Referer", referer)
	}

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != fiber.StatusSeeOther {
		t.Fatalf("expected 303, got %d", resp.StatusCode)
	}

	return resp.Header.Get("Location")
}
