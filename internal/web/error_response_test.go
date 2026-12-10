package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/requestid"
)

// TestSendError_PicksPageOrText pins who gets which form of an error: a
// browser navigation gets the HTML page in the app shell, an htmx swap or
// a fetch without an HTML Accept header keeps the plain-text body.
func TestSendError_PicksPageOrText(t *testing.T) {
	chdirToRepoRoot(t)

	f := fiber.New()
	f.Get("/boom", func(c fiber.Ctx) error {
		return sendError(c, fiber.StatusBadRequest, "No entry selected", "missing entity")
	})

	cases := []struct {
		name     string
		headers  map[string]string
		wantHTML bool
	}{
		{"browser navigation", map[string]string{"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}, true},
		{"htmx request", map[string]string{"Accept": "text/html", "HX-Request": "true"}, false},
		{"fetch without Accept", nil, false},
		{"JSON client", map[string]string{"Accept": "application/json"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/boom", http.NoBody)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}

			resp, err := f.Test(req)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)

			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", resp.StatusCode)
			}

			checkErrorBody(t, resp.Header.Get("Content-Type"), string(body), tc.wantHTML)
		})
	}
}

// checkErrorBody asserts the form of the error TestSendError_PicksPageOrText
// expects: the HTML page in the app shell, or the plain-text message.
func checkErrorBody(t *testing.T, contentType, body string, wantHTML bool) {
	t.Helper()
	if isHTML := strings.HasPrefix(contentType, "text/html"); isHTML != wantHTML {
		t.Fatalf("Content-Type %q, want HTML=%v", contentType, wantHTML)
	}
	if !wantHTML {
		if body != "missing entity" {
			t.Errorf("text body = %q, want %q", body, "missing entity")
		}

		return
	}
	for _, want := range []string{"<html lang=", "<title>No entry selected", "<h1 class=\"error-card__title\">No entry selected</h1>", "missing entity", "href=\"/\""} {
		if !strings.Contains(body, want) {
			t.Errorf("HTML error page lacks %q", want)
		}
	}
}

// TestGraphErrorText pins the wording of the /graph error page per cause.
func TestGraphErrorText(t *testing.T) {
	cases := []struct {
		status    int
		errMsg    string
		wantTitle string
	}{
		{fiber.StatusBadRequest, "missing entity", "No entry selected"},
		{fiber.StatusBadRequest, "invalid DN", "Invalid graph link"},
		{fiber.StatusNotFound, "entity not found", "Entry not found"},
		{fiber.StatusInternalServerError, "graph build failed", "Relationships unavailable"},
	}
	for _, tc := range cases {
		title, message := graphErrorText(tc.status, tc.errMsg)
		if title != tc.wantTitle {
			t.Errorf("graphErrorText(%d, %q) title = %q, want %q", tc.status, tc.errMsg, title, tc.wantTitle)
		}
		if message == "" {
			t.Errorf("graphErrorText(%d, %q) has an empty message", tc.status, tc.errMsg)
		}
		if tc.status == fiber.StatusInternalServerError && strings.Contains(message, tc.errMsg) {
			t.Errorf("a server failure must not echo %q to the visitor", tc.errMsg)
		}
	}
}

// TestHandle500ShowsReferenceNotError pins m11 end to end: the page names
// the request id the log line carries and never the error text.
func TestHandle500ShowsReferenceNotError(t *testing.T) {
	chdirToRepoRoot(t)

	f := fiber.New(fiber.Config{ErrorHandler: handle500})
	f.Use(requestid.New())
	f.Get("/boom", func(_ fiber.Ctx) error {
		return errors.New("ldap: dial tcp 10.0.0.5:636: secret-internal-detail")
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/boom", http.NoBody)
	resp, err := f.Test(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	rid := resp.Header.Get(fiber.HeaderXRequestID)
	if rid == "" {
		t.Fatal("response has no X-Request-ID")
	}
	if !strings.Contains(string(body), "Reference: <code>"+rid+"</code>") {
		t.Errorf("500 page does not show the request id %q", rid)
	}
	if strings.Contains(string(body), "secret-internal-detail") {
		t.Error("500 page leaks the internal error")
	}
}

// TestSendError_SignedInKeepsTopBar pins M8: an error a signed-in visitor
// hits keeps the top bar, so the rest of the app stays one click away.
func TestSendError_SignedInKeepsTopBar(t *testing.T) {
	chdirToRepoRoot(t)

	f := fiber.New()
	f.Get("/boom", func(c fiber.Ctx) error {
		c.Locals("userDN", "uid=a,dc=example,dc=com")

		return sendError(c, fiber.StatusForbidden, "Access forbidden", "This page is for administrators only.")
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/boom", http.NoBody)
	req.Header.Set("Accept", "text/html")
	resp, err := f.Test(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	if !strings.Contains(string(body), `class="topnav`) {
		t.Error("signed-in error page lacks the top bar")
	}
}

// TestUnknownRouteSignedInKeepsTopBar runs the full app: a signed-in visitor
// who opens an unknown path gets the 404 page with the top bar.
func TestUnknownRouteSignedInKeepsTopBar(t *testing.T) {
	app, _ := setupFullTestApp(t)
	cookies := simulatedSession(t, app)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/no-such-page", nil)
	req.Header.Set("Accept", "text/html")
	for _, ck := range cookies {
		req.AddCookie(ck)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
	if !strings.Contains(string(body), `class="topnav`) {
		t.Error("404 page for a signed-in visitor lacks the top bar")
	}
}

// TestHandle500ShowsTheStatusSent: an error that carries a server status,
// such as 503 while the directory is unreachable, is sent and shown as that
// status, not as 500.
func TestHandle500ShowsTheStatusSent(t *testing.T) {
	f := fiber.New(fiber.Config{ErrorHandler: handle500})
	f.Get("/", func(_ fiber.Ctx) error {
		return fiber.NewError(fiber.StatusServiceUnavailable, "directory down")
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	resp, err := f.Test(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", resp.StatusCode)
	}
	if !strings.Contains(string(body), "Error 503 · Service Unavailable") {
		t.Error("the error card must name the status sent (503)")
	}
	if strings.Contains(string(body), "directory down") {
		t.Error("the error page must not show the internal error")
	}
}
