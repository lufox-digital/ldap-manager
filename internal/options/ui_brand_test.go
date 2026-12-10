package options

import (
	"errors"
	"testing"
)

// TestParse_UIBrand checks that Parse carries UI_BRAND into Opts.UIBrand and
// refuses an unknown value, so the setting cannot be silently dropped.
func TestParse_UIBrand(t *testing.T) {
	for _, tc := range []struct {
		env, want string
	}{
		{"lufox", UIBrandLufox},
		{"default", UIBrandDefault},
	} {
		resetFlags()
		vars := validEnvVarsForParse()
		vars["UI_BRAND"] = tc.env
		cleanup := setEnvVars(t, vars)
		opts, err := Parse()
		cleanup()
		if err != nil {
			t.Errorf("UI_BRAND=%q: %v", tc.env, err)

			continue
		}
		if opts.UIBrand != tc.want {
			t.Errorf("UI_BRAND=%q: UIBrand = %q, want %q", tc.env, opts.UIBrand, tc.want)
		}
	}

	resetFlags()
	vars := validEnvVarsForParse()
	vars["UI_BRAND"] = "bogus"
	defer setEnvVars(t, vars)()
	var verr ValidationError
	if _, err := Parse(); !errors.As(err, &verr) || verr.Field != "ui-brand" {
		t.Errorf("UI_BRAND=bogus: error = %v, want a ValidationError for ui-brand", err)
	}
}

func TestParseUIBrand(t *testing.T) {
	for _, tc := range []struct {
		raw, want string
	}{
		{"", UIBrandDefault},
		{"default", UIBrandDefault},
		{"lufox", UIBrandLufox},
		{"  Lufox ", UIBrandLufox},
	} {
		got, err := parseUIBrand(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("parseUIBrand(%q) = %q, %v; want %q, nil", tc.raw, got, err, tc.want)
		}
	}

	for _, raw := range []string{"netresearch", "lufox-dark", "1"} {
		_, err := parseUIBrand(raw)
		var verr ValidationError
		if !errors.As(err, &verr) || verr.Field != "ui-brand" {
			t.Errorf("parseUIBrand(%q) error = %v, want a ValidationError for ui-brand", raw, err)
		}
	}
}
