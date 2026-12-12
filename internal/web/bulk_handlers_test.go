package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// TestBulkHandler_UnknownAction verifies unknown bulk actions return 400
// without requiring an LDAP connection.
func TestBulkHandler_UnknownAction(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	req := httptest.NewRequest(http.MethodPost, "/users/bulk?action=wat",
		strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

// TestBulkHandler_MissingGroup verifies add-to-group without a group_dn is
// rejected as 400.
func TestBulkHandler_MissingGroup(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	form := url.Values{"target_dn": {"cn=a,dc=test", "cn=b,dc=test"}}
	req := httptest.NewRequest(http.MethodPost,
		"/users/bulk?action=add-to-group",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

// TestBulkHandler_EmptyTargets verifies a well-formed request with no
// target_dn values redirects back to /users without errors.
func TestBulkHandler_EmptyTargets(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	form := url.Values{"group_dn": {"cn=staff,ou=groups,dc=test"}}
	req := httptest.NewRequest(http.MethodPost,
		"/users/bulk?action=add-to-group",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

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

	if loc := resp.Header.Get("Location"); loc != "/users" {
		t.Fatalf("expected redirect to /users, got %q", loc)
	}
}

// TestBulkHandler_Groups_UnknownAction verifies unknown actions on the
// groups bulk endpoint return 400 before any LDAP work.
func TestBulkHandler_Groups_UnknownAction(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	req := httptest.NewRequest(http.MethodPost, "/groups/bulk?action=nope",
		strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("groups/bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

// TestBulkHandler_Groups_DeleteDispatches verifies the delete action on
// /groups/bulk is wired to bulkDeleteGroups and reaches the LDAP-bind
// path (not a 501 stub). In the mock harness getUserLDAP fails against
// the fake server, so the handler bubbles a 401 → handle500 → /login
// redirect. What we assert: NOT 501 (the old stubbed behaviour) and
// NOT 400 (well-formed request).
func TestBulkHandler_Groups_DeleteDispatches(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	form := url.Values{"target_dn": {"cn=a,dc=test", "cn=b,dc=test"}}
	req := httptest.NewRequest(http.MethodPost,
		"/groups/bulk?action=delete",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("groups/bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotImplemented {
		t.Fatalf("expected dispatch (not 501 stub); got 501 — delete groups is "+
			"no longer stubbed. Got status %d.", resp.StatusCode)
	}

	if resp.StatusCode == http.StatusBadRequest {
		t.Fatalf("unexpected 400 for well-formed delete request: %d", resp.StatusCode)
	}
}

// TestBulkHandler_Computers_DeleteDispatches mirrors
// TestBulkHandler_Groups_DeleteDispatches for the computers list.
func TestBulkHandler_Computers_DeleteDispatches(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	form := url.Values{"target_dn": {"cn=pc1,dc=test", "cn=pc2,dc=test"}}
	req := httptest.NewRequest(http.MethodPost,
		"/computers/bulk?action=delete",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("computers/bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotImplemented {
		t.Fatalf("expected dispatch (not 501 stub); got 501")
	}
	if resp.StatusCode == http.StatusBadRequest {
		t.Fatalf("unexpected 400: %d", resp.StatusCode)
	}
}

// postBulkDisable POSTs ?action=disable for one target to the bulk
// endpoint of kind ("users" or "computers") with the directory flagged as
// Active Directory or not, and returns the status and body.
func postBulkDisable(t *testing.T, kind string, isAD bool) (int, string) {
	t.Helper()

	app, store := setupFullTestApp(t)
	app.ldapConfig.IsActiveDirectory = isAD

	cookies := createAuthSession(t, app, store)

	form := url.Values{"target_dn": {"cn=t1,dc=test"}}
	req := httptest.NewRequest(http.MethodPost,
		"/"+kind+"/bulk?action=disable",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("%s/bulk POST: %v", kind, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s/bulk body: %v", kind, err)
	}

	return resp.StatusCode, string(body)
}

// TestBulkHandler_DisableActiveDirectoryOnly pins the AD gate of the bulk
// disable action (issue #796). A directory that is not Active Directory has
// no userAccountControl to flip, so the action answers 403 with an
// explanation, the status requireDirectoryWrites uses for a write the
// deployment does not allow. The body check keeps a CSRF 403 from passing
// as the refusal. On AD the request reaches bulkDisableUsers /
// bulkDisableComputers (where getUserLDAP fails against the mock server).
func TestBulkHandler_DisableActiveDirectoryOnly(t *testing.T) {
	for _, kind := range []string{"users", "computers"} {
		t.Run(kind+" refused on non-AD", func(t *testing.T) {
			status, body := postBulkDisable(t, kind, false)

			if status != http.StatusForbidden {
				t.Fatalf("expected 403, got %d", status)
			}
			if !strings.Contains(body, activeDirectoryOnlyMessage) {
				t.Fatalf("expected body to explain the AD-only limit, got %q", body)
			}
		})

		t.Run(kind+" dispatched on AD", func(t *testing.T) {
			status, body := postBulkDisable(t, kind, true)

			if status == http.StatusForbidden || strings.Contains(body, activeDirectoryOnlyMessage) {
				t.Fatalf("expected dispatch to the disable handler on AD, got %d %q", status, body)
			}
			if status == http.StatusBadRequest {
				t.Fatalf("unexpected 400 for well-formed disable on AD")
			}
		})
	}
}

// TestBulkHandler_Groups_AddMembersMissingUser verifies the add-members
// action requires user_dn.
func TestBulkHandler_Groups_AddMembersMissingUser(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	form := url.Values{"target_dn": {"cn=g1,dc=test"}}
	req := httptest.NewRequest(http.MethodPost,
		"/groups/bulk?action=add-members",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("groups/bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

// TestBulkHandler_Users_RemoveFromGroupMissingGroup verifies the
// remove-from-group action requires group_dn.
func TestBulkHandler_Users_RemoveFromGroupMissingGroup(t *testing.T) {
	app, store := setupFullTestApp(t)

	cookies := createAuthSession(t, app, store)

	form := url.Values{"target_dn": {"cn=u1,dc=test"}}
	req := httptest.NewRequest(http.MethodPost,
		"/users/bulk?action=remove-from-group",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	for _, c := range cookies {
		req.AddCookie(c)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("users/bulk POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

// TestCollectTargetDNs_URLEncoded sanity-checks the PeekMulti path which
// is not covered by the other handler tests (they always supply a full
// URL-encoded body).
func TestCollectTargetDNs_URLEncoded(t *testing.T) {
	f := fiber.New()
	var got []string

	f.Post("/x", func(c fiber.Ctx) error {
		got = collectTargetDNs(c)

		return c.SendStatus(fiber.StatusOK)
	})

	form := url.Values{}
	form.Add("target_dn", "cn=alice,dc=test")
	form.Add("target_dn", "cn=bob,dc=test")
	form.Add("target_dn", "cn=carol,dc=test")

	req := httptest.NewRequest(http.MethodPost, "/x",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := f.Test(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if len(got) != 3 {
		t.Fatalf("expected 3 DNs, got %d: %#v", len(got), got)
	}
}
