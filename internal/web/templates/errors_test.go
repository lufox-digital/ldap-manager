package templates

import (
	"strings"
	"testing"
)

// TestFiveHundredHidesInternalError pins m11: the 500 page shows a fixed
// message and the request reference, never the error itself.
func TestFiveHundredHidesInternalError(t *testing.T) {
	html := renderA11y(t, FiveHundred(500, "ref-123", false))
	for _, want := range []string{
		`<h1 class="error-card__title">Something went wrong</h1>`,
		"Error 500 · Internal Server Error",
		"Reference: <code>ref-123</code>",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("500 page lacks %q", want)
		}
	}

	if strings.Contains(renderA11y(t, FiveHundred(500, "", false)), "Reference:") {
		t.Error("without a request id the reference line must not render")
	}

	// The card names the status actually sent, for example 503 while the
	// directory is unreachable.
	if !strings.Contains(renderA11y(t, FiveHundred(503, "", false)), "Error 503 · Service Unavailable") {
		t.Error("a 503 response must say 503 on the card")
	}
	if !strings.Contains(renderA11y(t, InvalidLink("/users/%zz", false)), "Error 400 · Bad Request") {
		t.Error("a malformed detail link must say 400 on the card")
	}

	// A client error fiber raises before a handler (413 for a body that is
	// too large) reaches the same page; it must not claim a server failure.
	tooLarge := renderA11y(t, FiveHundred(413, "", false))
	if !strings.Contains(tooLarge, "Request not accepted") || strings.Contains(tooLarge, "Something went wrong") {
		t.Error("a 4xx on the server error page must read as a rejected request")
	}
}

// TestFormExpiredKeepsTopBar: the CSRF check on app routes runs after
// RequireAuth, so a signed-in visitor whose form token expired keeps the
// top bar and gets plain words instead of "CSRF".
func TestFormExpiredKeepsTopBar(t *testing.T) {
	html := renderA11y(t, FormExpired(true))
	if !strings.Contains(html, `class="topnav`) || !strings.Contains(html, "Open the form again from its page and send it once more.") {
		t.Error("expired-form page for a signed-in visitor lacks the top bar or the instruction")
	}
	if strings.Contains(html, "CSRF") {
		t.Error("expired-form page must not show the term CSRF")
	}
}

// TestErrorPagesShareTheAppCard pins m9: 404 and 403 use the shared,
// app-styled error card rather than Pico's default article.
func TestErrorPagesShareTheAppCard(t *testing.T) {
	for name, html := range map[string]string{
		"404": renderA11y(t, FourOhFour("/nope", false)),
		"403": renderA11y(t, FormExpired(false)),
	} {
		if !strings.Contains(html, `<article class="error-card">`) || !strings.Contains(html, `<a href="/">Back to home</a>`) {
			t.Errorf("%s page does not use the shared error card", name)
		}
	}
}

// TestErrorPageTopBarOnlyWhenSignedIn pins M8: a signed-in visitor keeps
// the top bar and palette; a signed-out one gets the card alone, since the
// top bar's links all need a session.
func TestErrorPageTopBarOnlyWhenSignedIn(t *testing.T) {
	in := renderA11y(t, ErrorPage(ErrorPageVM{Status: 403, Title: "Access forbidden", Message: "x", SignedIn: true}))
	if !strings.Contains(in, `class="topnav`) || !strings.Contains(in, "cmd-palette") {
		t.Error("signed-in error page lacks the top bar or the palette")
	}

	out := renderA11y(t, ErrorPage(ErrorPageVM{Status: 404, Title: "Page not found", Message: "x"}))
	if strings.Contains(out, `class="topnav`) {
		t.Error("signed-out error page must not render the top bar")
	}

	// A signed-in visitor who follows a link to a deleted entry keeps the
	// top bar on the 404 page.
	if gone := renderA11y(t, FourOhFour("/users/x", true)); !strings.Contains(gone, `class="topnav`) {
		t.Error("404 for a signed-in visitor lacks the top bar")
	}
}
