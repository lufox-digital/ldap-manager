package templates

import (
	"strings"
	"testing"
)

func TestAccountSecuritySection(t *testing.T) {
	vm := &AccountSecurityVM{Rows: []AccountSecurityRow{
		{Label: "Locked", Value: "Yes", Detail: "Locked since 2026-12-18 09:00 UTC.", Level: SecurityAlert},
		{Label: "Failed sign-in attempts", Value: "3 recorded", Level: SecurityWarn},
		{Label: "Password expires", Value: "Unknown", Level: SecurityUnknown},
		{Label: "Last password change", Value: "2026-12-16 12:00 UTC"},
	}, Note: "The directory did not answer in time."}

	html := renderA11y(t, accountSecuritySection(vm))

	for _, want := range []string{
		`<section class="drawer__section" aria-labelledby="account-security-title" data-account-security>`,
		`id="account-security-title">Account security</h3>`,
		"<dl", "<dt>Locked</dt>", "drawer__badge--danger", "drawer__badge--warn",
		"Locked since 2026-12-18 09:00 UTC.", "The directory did not answer in time.",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("section lacks %q", want)
		}
	}

	// A state is never carried by the badge colour alone: every value is text.
	for _, value := range []string{">Yes<", ">3 recorded<", ">Unknown<"} {
		if !strings.Contains(html, value) {
			t.Errorf("section lacks the text %q", value)
		}
	}
}

func TestAccountSecuritySectionNilRendersNothing(t *testing.T) {
	if html := renderA11y(t, accountSecuritySection(nil)); strings.TrimSpace(html) != "" {
		t.Errorf("a nil view model must render nothing, got %q", html)
	}
}
