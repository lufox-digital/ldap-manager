//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/mxschmitt/playwright-go"
)

const (
	unlockLockedDN   = "cn=locked-e2e,ou=users," + bootstrapBaseDN
	unlockRefusedDN  = "cn=locked-refused-e2e,ou=users," + bootstrapBaseDN
	unlockPolicyDN   = "cn=lockout-e2e,ou=policies," + bootstrapBaseDN
	unlockLockedTime = "20260101000000Z"
)

// enablePpolicy loads the ppolicy overlay into the e2e directory and adds two
// locked accounts. The admin user of the suite may write them (see aclLDIF),
// testuser1 may not.
func enablePpolicy(t *testing.T) {
	t.Helper()

	ppolicyOnce.Do(func() { setupPpolicy(t) })
}

var ppolicyOnce sync.Once

func setupPpolicy(t *testing.T) {
	t.Helper()

	if containerForSeed == nil {
		t.Skip("no OpenLDAP container")
	}

	dial := ppolicyDialer(t)

	cfg := dial(bootstrapConfigDN, bootstrapAdminPass)

	mod := goldap.NewModifyRequest("cn=module{0},cn=config", nil)
	mod.Add("olcModuleLoad", []string{"ppolicy.so"})

	if err := cfg.Modify(mod); err != nil {
		t.Fatalf("load ppolicy: %v", err)
	}

	overlay := goldap.NewAddRequest("olcOverlay=ppolicy,olcDatabase={1}mdb,cn=config", nil)
	overlay.Attribute("objectClass", []string{"olcOverlayConfig", "olcPPolicyConfig"})
	overlay.Attribute("olcOverlay", []string{"ppolicy"})
	overlay.Attribute("olcPPolicyDefault", []string{unlockPolicyDN})

	if err := cfg.Add(overlay); err != nil {
		t.Fatalf("enable ppolicy: %v", err)
	}

	root := dial(bootstrapAdminDN, bootstrapAdminPass)

	ou := goldap.NewAddRequest("ou=policies,"+bootstrapBaseDN, nil)
	ou.Attribute("objectClass", []string{"organizationalUnit", "top"})
	ou.Attribute("ou", []string{"policies"})

	if err := root.Add(ou); err != nil {
		t.Fatalf("add policies: %v", err)
	}

	policy := goldap.NewAddRequest(unlockPolicyDN, nil)
	policy.Attribute("objectClass", []string{"top", "device", "pwdPolicy"})
	policy.Attribute("cn", []string{"lockout-e2e"})
	policy.Attribute("pwdAttribute", []string{"2.5.4.35"})
	policy.Attribute("pwdLockout", []string{"TRUE"})
	policy.Attribute("pwdLockoutDuration", []string{"0"})
	policy.Attribute("pwdMaxFailure", []string{"5"})

	if err := root.Add(policy); err != nil {
		t.Fatalf("add policy: %v", err)
	}

	for _, dn := range []string{unlockLockedDN, unlockRefusedDN} {
		addLockedUser(t, root, dn)
	}
}

// ppolicyDialer returns a function that opens a connection to the e2e
// directory and binds it as the given identity. The connections close with the
// test.
func ppolicyDialer(t *testing.T) func(dn, pass string) *goldap.Conn {
	t.Helper()

	ctx := context.Background()

	host, err := containerForSeed.Host(ctx)
	if err != nil {
		t.Fatalf("container host: %v", err)
	}

	if host == "localhost" {
		host = "127.0.0.1"
	}

	mapped, err := containerForSeed.MappedPort(ctx, "389")
	if err != nil {
		t.Fatalf("mapped port: %v", err)
	}

	return func(dn, pass string) *goldap.Conn {
		l, dialErr := goldap.DialURL(fmt.Sprintf("ldap://%s:%s", host, mapped.Port()))
		if dialErr != nil {
			t.Fatalf("dial: %v", dialErr)
		}

		t.Cleanup(func() { _ = l.Close() })

		if bindErr := l.Bind(dn, pass); bindErr != nil {
			t.Fatalf("bind %s: %v", dn, bindErr)
		}

		return l
	}
}

// addLockedUser adds the account dn with the lockout policy and a lock stamp.
func addLockedUser(t *testing.T, root *goldap.Conn, dn string) {
	t.Helper()

	cn := strings.TrimPrefix(strings.SplitN(dn, ",", 2)[0], "cn=")

	user := goldap.NewAddRequest(dn, nil)
	user.Attribute("objectClass", []string{"inetOrgPerson", "organizationalPerson", "person", "top"})
	user.Attribute("cn", []string{cn})
	user.Attribute("sn", []string{cn})
	user.Attribute("uid", []string{cn})
	user.Attribute("userPassword", []string{"pw"})

	if err := root.Add(user); err != nil {
		t.Fatalf("add %s: %v", dn, err)
	}

	for attr, value := range map[string]string{"pwdPolicySubentry": unlockPolicyDN, "pwdAccountLockedTime": unlockLockedTime} {
		set := goldap.NewModifyRequest(dn, []goldap.Control{goldap.NewControlManageDsaIT(false)})
		set.Replace(attr, []string{value})

		if err := root.Modify(set); err != nil {
			t.Fatalf("set %s on %s: %v", attr, dn, err)
		}
	}
}

// openUnlockUser opens the user page and waits for the unlock form. The app
// lists users from its cache, which the harness refreshes every 30 seconds, so
// a user added just before may be missing from the first answers.
func openUnlockUser(t *testing.T, tp *TestPage, page playwright.Page, dn string) {
	t.Helper()

	deadline := time.Now().Add(50 * time.Second)

	for {
		tp.Navigate("/users/" + dn)

		if err := page.Locator("[data-unlock-form]").First().WaitFor(playwright.LocatorWaitForOptions{
			Timeout: playwright.Float(3000),
		}); err == nil {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("the user page of %s does not offer the unlock", dn)
		}
	}
}

// relockUnlockTarget sets the lock of unlockLockedDN again, so that a second
// execution of the keyboard test (-count=2) finds the account locked.
func relockUnlockTarget(t *testing.T) {
	t.Helper()

	ctx := context.Background()
	host, _ := containerForSeed.Host(ctx)

	if host == "localhost" {
		host = "127.0.0.1"
	}

	mapped, _ := containerForSeed.MappedPort(ctx, "389")

	l, err := goldap.DialURL(fmt.Sprintf("ldap://%s:%s", host, mapped.Port()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = l.Close() }()

	if err := l.Bind(bootstrapAdminDN, bootstrapAdminPass); err != nil {
		t.Fatalf("bind: %v", err)
	}

	set := goldap.NewModifyRequest(unlockLockedDN, []goldap.Control{goldap.NewControlManageDsaIT(false)})
	set.Replace("pwdAccountLockedTime", []string{unlockLockedTime})

	if err := l.Modify(set); err != nil {
		t.Fatalf("lock %s again: %v", unlockLockedDN, err)
	}
}

func lockedTimeOf(t *testing.T, dn string) []string {
	t.Helper()

	ctx := context.Background()
	host, _ := containerForSeed.Host(ctx)

	if host == "localhost" {
		host = "127.0.0.1"
	}

	mapped, _ := containerForSeed.MappedPort(ctx, "389")

	l, err := goldap.DialURL(fmt.Sprintf("ldap://%s:%s", host, mapped.Port()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = l.Close() }()

	if err := l.Bind(bootstrapAdminDN, bootstrapAdminPass); err != nil {
		t.Fatalf("bind: %v", err)
	}

	res, err := l.Search(goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, 5, false,
		"(objectClass=*)", []string{"pwdAccountLockedTime"}, nil))
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("read %s: %v", dn, err)
	}

	return res.Entries[0].GetAttributeValues("pwdAccountLockedTime")
}

func unlockRequests(page playwright.Page) *[]string {
	var seen []string

	page.On("request", func(req playwright.Request) {
		if req.Method() == "POST" && strings.HasSuffix(req.URL(), "/users/unlock") {
			seen = append(seen, req.URL())
		}
	})

	return &seen
}

func activeElementMatches(t *testing.T, page playwright.Page, selector string) {
	t.Helper()

	expr := fmt.Sprintf(`() => document.activeElement && document.activeElement.matches(%q)`, selector)
	if _, err := page.WaitForFunction(expr, nil); err != nil {
		t.Fatalf("focus is not on %s: %v", selector, err)
	}
}

// TestUnlockAccount_Keyboard unlocks a locked account from the user page with
// the keyboard only: the confirmation opens and closes without a request, and
// the confirmed unlock removes the lock, shows the state read afterwards and
// moves focus to the result.
func TestUnlockAccount_Keyboard(t *testing.T) {
	enablePpolicy(t)
	relockUnlockTarget(t)

	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	requests := unlockRequests(page)

	if err := tp.LoginAsAdmin(); err != nil {
		t.Fatalf("login as admin: %v", err)
	}

	openUnlockUser(t, tp, page, unlockLockedDN)

	section := page.Locator("[data-account-security]")

	text, err := section.TextContent()
	if err != nil {
		t.Fatalf("section text: %v", err)
	}

	for _, want := range []string{"Locked", "Yes", "Failed sign-in attempts:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("section lacks %q:\n%s", want, text)
		}
	}

	confirm := page.Locator("[data-unlock-form] button[type=submit]")

	if visible, _ := confirm.IsVisible(); visible {
		t.Fatalf("the confirm button is visible before the confirmation is opened")
	}

	// Open and close the confirmation: no request.
	if err := page.Locator("[data-unlock-form] summary").Focus(); err != nil {
		t.Fatalf("focus summary: %v", err)
	}

	for _, wantVisible := range []bool{true, false} {
		pressKey(t, page, "Enter")

		if visible, _ := confirm.IsVisible(); visible != wantVisible {
			t.Fatalf("confirm visible = %v, want %v", visible, wantVisible)
		}
	}

	if len(*requests) != 0 {
		t.Fatalf("opening and closing the confirmation sent %v", *requests)
	}

	// Open again, Tab to the confirm button, Enter.
	pressKey(t, page, "Enter")
	requireNoAxeViolations(t, page, "user page with the unlock confirmation open")
	pressKey(t, page, "Tab")
	activeElementMatches(t, page, "[data-unlock-form] button[type=submit]")
	pressKey(t, page, "Enter")
	activeElementMatches(t, page, "#account-unlock-result")

	result, _ := page.Locator("#account-unlock-result").InnerText()
	if !strings.Contains(result, "Unlock sent.") || !strings.Contains(result, "The state read afterwards is shown below.") {
		t.Fatalf("result = %q", result)
	}

	requireNoAxeViolations(t, page, "user page after the unlock")
	requireUnlockedAfterwards(t, page, section, requests)
}

// pressKey presses a key and fails the test when that is not possible.
func pressKey(t *testing.T, page playwright.Page, key string) {
	t.Helper()

	if err := page.Keyboard().Press(key); err != nil {
		t.Fatalf("press %s: %v", key, err)
	}
}

// requireUnlockedAfterwards checks the page, the requests and the directory
// after the confirmed unlock.
func requireUnlockedAfterwards(t *testing.T, page playwright.Page, section playwright.Locator, requests *[]string) {
	t.Helper()

	after, _ := section.TextContent()
	if !strings.Contains(after, "No lock recorded") {
		t.Fatalf("the section after the unlock does not read unlocked:\n%s", after)
	}

	if count, _ := page.Locator("[data-unlock-form]").Count(); count != 0 {
		t.Fatalf("the form is still offered after the unlock")
	}

	if len(*requests) != 1 {
		t.Fatalf("expected one unlock request, got %v", *requests)
	}

	if got := lockedTimeOf(t, unlockLockedDN); len(got) != 0 {
		t.Fatalf("the lock is still in the directory: %v", got)
	}

	// The result is a status region that a screen reader announces.
	if role, _ := page.Locator("#account-unlock-result").GetAttribute("role"); role != "status" {
		t.Fatalf("result role = %q", role)
	}
}

// TestUnlockAccount_DirectoryRefusal shows the refusal of the directory for a
// user who may not write the lock, and leaves the lock in place.
func TestUnlockAccount_DirectoryRefusal(t *testing.T) {
	enablePpolicy(t)

	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	requests := unlockRequests(page)

	if err := tp.LoginAsTestUser(); err != nil {
		t.Fatalf("login as test user: %v", err)
	}

	openUnlockUser(t, tp, page, unlockRefusedDN)

	if err := page.Locator("[data-unlock-form] summary").Click(); err != nil {
		t.Fatalf("open confirmation: %v", err)
	}

	if err := page.Locator("[data-unlock-form] button[type=submit]").Click(); err != nil {
		t.Fatalf("confirm: %v", err)
	}

	activeElementMatches(t, page, "#account-unlock-result")

	result, _ := page.Locator("#account-unlock-result").InnerText()
	for _, want := range []string{"Not unlocked.", "directory refused"} {
		if !strings.Contains(result, want) {
			t.Fatalf("result lacks %q: %q", want, result)
		}
	}

	requireNoAxeViolations(t, page, "user page after a refused unlock")

	if len(*requests) != 1 {
		t.Fatalf("a refusal must not be retried: %v", *requests)
	}

	if got := lockedTimeOf(t, unlockRefusedDN); len(got) != 1 {
		t.Fatalf("the lock must stay: %v", got)
	}
}

// confirmUnlock opens the confirmation of the unlock form and presses Confirm.
func confirmUnlock(t *testing.T, page playwright.Page) {
	t.Helper()

	if err := page.Locator("[data-unlock-form] summary").Click(); err != nil {
		t.Fatalf("open confirmation: %v", err)
	}

	if err := page.Locator("[data-unlock-form] button[type=submit]").Click(); err != nil {
		t.Fatalf("confirm: %v", err)
	}
}

// htmx drops the body of a 403, so an expired CSRF token must still show a
// reason in the section, and the form must not be offered again with it.
func TestUnlockAccount_ExpiredCSRFToken(t *testing.T) {
	enablePpolicy(t)

	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	requests := unlockRequests(page)

	if err := tp.LoginAsTestUser(); err != nil {
		t.Fatalf("login as test user: %v", err)
	}

	openUnlockUser(t, tp, page, unlockRefusedDN)

	if _, err := page.Evaluate(`() => { document.querySelector('[data-unlock-form] input[name=csrf_token]').value = 'expired' }`); err != nil {
		t.Fatalf("stale token: %v", err)
	}

	confirmUnlock(t, page)

	if err := page.Locator("#account-unlock-result").WaitFor(); err != nil {
		t.Fatalf("no result in the section: %v", err)
	}

	result, _ := page.Locator("#account-unlock-result").TextContent()
	for _, want := range []string{"Not unlocked.", "Reload the page"} {
		if !strings.Contains(result, want) {
			t.Fatalf("result lacks %q: %q", want, result)
		}
	}

	if n, _ := page.Locator("[data-unlock-form]").Count(); n != 0 {
		t.Fatalf("the form with the expired token is offered again")
	}

	requireNoAxeViolations(t, page, "user page after an expired token")

	if len(*requests) != 1 {
		t.Fatalf("one request expected: %v", *requests)
	}

	if got := lockedTimeOf(t, unlockRefusedDN); len(got) != 1 {
		t.Fatalf("the lock must stay: %v", got)
	}
}

// An ended session must lead to the sign-in page, where htmx would otherwise
// follow the redirect and swap the login page into the section.
func TestUnlockAccount_ExpiredSession(t *testing.T) {
	enablePpolicy(t)

	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	tp := NewTestPage(t, page, cfg)
	requests := unlockRequests(page)

	if err := tp.LoginAsTestUser(); err != nil {
		t.Fatalf("login as test user: %v", err)
	}

	openUnlockUser(t, tp, page, unlockRefusedDN)

	if err := page.Context().ClearCookies(); err != nil {
		t.Fatalf("end the session: %v", err)
	}

	confirmUnlock(t, page)

	if err := page.WaitForURL("**/login**"); err != nil {
		t.Fatalf("not taken to the sign-in page (at %s): %v", page.URL(), err)
	}

	if n, _ := page.Locator("#account-unlock-result").Count(); n != 0 {
		t.Fatalf("a result was swapped in instead of the redirect")
	}

	if len(*requests) != 1 {
		t.Fatalf("one request expected: %v", *requests)
	}

	if got := lockedTimeOf(t, unlockRefusedDN); len(got) != 1 {
		t.Fatalf("the lock must stay: %v", got)
	}
}
