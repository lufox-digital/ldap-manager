package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// postModifyForm posts body to path on a bare app that mounts the modify
// handlers behind RequireAuth only, so no CSRF token is needed. The app's
// directory is unreachable: a request that reaches the directory gets 503.
func postModifyForm(t *testing.T, path, body string) int {
	t.Helper()

	app, _ := newAppForCoverage(t)
	swapSessionStore(app)
	cookies := simulatedSession(t, app)

	bare := fiber.New()
	bare.Post("/users/*", app.RequireAuth(), app.userModifyHandler)
	bare.Post("/groups/*", app.RequireAuth(), app.groupModifyHandler)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := bare.Test(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	return resp.StatusCode
}

// An add form whose typed name matched none of its suggestions posts an
// empty DN. The handlers must not send it to the directory, where a modify
// of "" addresses the root DSE; they answer with the entry's page instead.
func TestModifyHandlersRejectBlankChoice(t *testing.T) {
	userPath := "/users/" + url.PathEscape("cn=alice,ou=users,dc=example,dc=com")
	groupPath := "/groups/" + url.PathEscape("cn=admins,ou=groups,dc=example,dc=com")

	tests := []struct{ path, field string }{
		{userPath, "addgroup"},
		{userPath, "removegroup"},
		{groupPath, "adduser"},
		{groupPath, "removeuser"},
		{groupPath, "addchild"},
		{groupPath, "removechild"},
		{groupPath, "addparent"},
		{groupPath, "removeparent"},
	}

	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			for _, blank := range []string{"", "%20%20"} {
				if got := postModifyForm(t, tt.path, tt.field+"="+blank); got != http.StatusSeeOther {
					t.Errorf("%s=%q: status %d, want 303 without a directory call", tt.field, blank, got)
				}
			}
		})
	}
}

// removeparent is a modify action of its own: with a DN it reaches the
// directory (503 here, since the directory is unreachable) instead of
// being ignored as an empty form, which redirects with 303.
func TestGroupModifyHandlerAcceptsRemoveParent(t *testing.T) {
	path := "/groups/" + url.PathEscape("cn=child,ou=groups,dc=example,dc=com")
	body := "removeparent=" + url.QueryEscape("cn=parent,ou=groups,dc=example,dc=com")

	if got := postModifyForm(t, path, body); got != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503 from the directory call", got)
	}
}
