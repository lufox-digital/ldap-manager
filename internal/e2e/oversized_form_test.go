//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"
)

// TestOversizedFormShowsTheAppErrorPage submits a form far over the body
// limit as a full-page POST. The browser must show the app's 413 page. The
// server used to refuse the request while reading its headers and close
// the connection with the body unread; Chromium then lost the response and
// showed its own "This page isn't working / HTTP ERROR 413" page.
func TestOversizedFormShowsTheAppErrorPage(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)

	if err := tp.LoginAsAdmin(); err != nil {
		t.Fatalf("login as admin: %v", err)
	}
	tp.Navigate("/users")

	if _, err := page.Evaluate(`() => {
		const form = document.createElement("form");
		form.method = "post";
		form.action = "/users/" + encodeURIComponent("cn=testuser1,ou=users,dc=example,dc=com");
		const field = document.createElement("textarea");
		field.name = "addgroup";
		field.value = "x".repeat(64 * 1024);
		form.appendChild(field);
		document.body.appendChild(form);
		form.submit();
	}`); err != nil {
		t.Fatalf("submit the oversized form: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	var title string
	for time.Now().Before(deadline) {
		title, _ = page.Title()
		if strings.Contains(title, "Request not accepted") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(title, "Request not accepted") {
		text, _ := page.Locator("body").InnerText()
		t.Fatalf("page title %q, want the app's 413 page; page text: %q", title, strings.TrimSpace(text))
	}
}
