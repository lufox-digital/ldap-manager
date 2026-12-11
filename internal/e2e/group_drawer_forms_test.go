//go:build e2e

package e2e

import (
	"strings"
	"sync"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// TestRemoveParentLinkKeepsTheChildPage links viewers under developers on
// viewers' detail page, then removes the link with the parent tag's ×. The
// page must keep showing viewers: the remove form used to post to the
// parent's URL, so the swap put the parent group's page in its place.
func TestRemoveParentLinkKeepsTheChildPage(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)

	if err := tp.LoginAsAdmin(); err != nil {
		t.Fatalf("login as admin: %v", err)
	}

	tp.Navigate("/groups/cn=viewers,ou=groups,dc=example,dc=com")
	if err := tp.WaitForSelector(".drawer--full"); err != nil {
		t.Fatalf("drawer--full did not render: %v", err)
	}

	parentInput := page.Locator(`.drawer--full input[name="addparent-label"]`)
	if err := parentInput.Fill("developers"); err != nil {
		t.Fatalf("fill add-parent input: %v", err)
	}
	if err := parentInput.Press("Enter"); err != nil {
		t.Fatalf("submit add-parent form: %v", err)
	}

	removeParent := page.Locator(`.drawer--full button[aria-label="Remove parent link to developers"]`)
	if err := removeParent.WaitFor(playwright.LocatorWaitForOptions{
		State: playwright.WaitForSelectorStateVisible,
	}); err != nil {
		flash, _ := page.Locator(".drawer__flash--error").TextContent()
		t.Fatalf("developers did not appear as a parent (flash=%q): %v", strings.TrimSpace(flash), err)
	}

	if err := removeParent.Click(); err != nil {
		t.Fatalf("click remove parent: %v", err)
	}

	if err := removeParent.WaitFor(playwright.LocatorWaitForOptions{
		State: playwright.WaitForSelectorStateDetached,
	}); err != nil {
		t.Fatalf("the parent link to developers is still shown: %v", err)
	}

	title, err := page.Locator(".drawer--full h1.drawer__title").TextContent()
	if err != nil {
		t.Fatalf("read page title: %v", err)
	}
	if got := strings.TrimSpace(title); got != "viewers" {
		t.Fatalf("after removing the parent link the page shows %q, want viewers", got)
	}

	if flash, _ := page.Locator(".drawer__flash--error").Count(); flash != 0 {
		text, _ := page.Locator(".drawer__flash--error").TextContent()
		t.Fatalf("unexpected error flash: %q", strings.TrimSpace(text))
	}
}

// TestAddFormWithUnknownNameSendsNoRequest types a name that matches none
// of the add-to-group suggestions and submits. The form must mark the input
// invalid and send nothing: htmx used to post addgroup="" regardless.
func TestAddFormWithUnknownNameSendsNoRequest(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)

	if err := tp.LoginAsAdmin(); err != nil {
		t.Fatalf("login as admin: %v", err)
	}

	tp.Navigate("/users/cn=testuser1,ou=users,dc=example,dc=com")
	if err := tp.WaitForSelector(".drawer--full"); err != nil {
		t.Fatalf("drawer--full did not render: %v", err)
	}

	var (
		mu    sync.Mutex
		posts []string
	)
	page.OnRequest(func(r playwright.Request) {
		if r.Method() == "POST" {
			mu.Lock()
			posts = append(posts, r.URL())
			mu.Unlock()
		}
	})

	input := page.Locator(`.drawer--full input[name="addgroup-label"]`)
	if err := input.Fill("no-such-group"); err != nil {
		t.Fatalf("fill add input: %v", err)
	}
	if err := page.Locator(`.drawer--full form:has(input[name="addgroup-label"]) button[type="submit"]`).Click(); err != nil {
		t.Fatalf("click add: %v", err)
	}

	if _, err := page.WaitForFunction(
		`() => document.querySelector('.drawer--full input[name="addgroup-label"]')?.getAttribute("aria-invalid") === "true"`,
		nil,
	); err != nil {
		t.Fatalf("the input was not marked invalid: %v", err)
	}

	// A request htmx sends from the submit event is issued before this
	// round trip, so its request event reaches the listener first.
	if _, err := page.Evaluate(`() => fetch("/health/live").then(r => r.status)`); err != nil {
		t.Fatalf("round trip after the submit: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(posts) != 0 {
		t.Fatalf("submitting an unknown name sent %d POST request(s): %v", len(posts), posts)
	}
}
